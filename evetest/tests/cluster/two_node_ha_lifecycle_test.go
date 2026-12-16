// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package cluster_test

import (
	"fmt"
	"testing"
	"time"

	// revive:disable:dot-imports
	. "github.com/onsi/gomega"

	eveconfig "github.com/lf-edge/eve-api/go/config"
	"github.com/lf-edge/eve-api/go/evecommon"
	eveinfo "github.com/lf-edge/eve-api/go/info"
	"github.com/lf-edge/eve/evetest"
	"github.com/lf-edge/eve/evetest/matchers"
	"github.com/lf-edge/eve/evetest/netmodels"
)

// twoDeviceLifecycleRequirements returns the requirements shared by the
// 2-node HA lifecycle tests: two Kubevirt devices with the given names and a
// dedicated cluster port on each. No applications are deployed by these
// tests, so the devices keep the default per-node floor.
func twoDeviceLifecycleRequirements(devName [2]string, withTPM bool,
	filesystem evetest.Filesystem) []evetest.Requirement {
	var requirements []evetest.Requirement
	for i := range devName {
		req := clusterDeviceRequirements(devName[i], withTPM, filesystem, false)
		requirements = append(requirements, req)
	}
	return append(requirements, evetest.RequireNetworkModel{
		NetworkModel: netmodels.SeparateClusterPort(devName[:]...),
	})
}

// lifecycleNodes returns the two cluster nodes of the lifecycle tests: the
// first device is the seed (bootstrap) node.
func lifecycleNodes(devName [2]string) [2]evetest.ClusterNode {
	return [2]evetest.ClusterNode{
		{
			DevName:          devName[0],
			ClusterIP:        evetest.IPAddressWithPrefix("10.244.244.2/24"),
			ClusterInterface: "ethernet1",
			BootstrapNode:    true,
		},
		{
			DevName:          devName[1],
			ClusterIP:        evetest.IPAddressWithPrefix("10.244.244.3/24"),
			ClusterInterface: "ethernet1",
		},
	}
}

// addLifecycleNetworks adds to every device of the cluster the management
// port (DHCP) and the cluster port (no IP) used by the lifecycle tests.
func addLifecycleNetworks(clusterConfig *evetest.EdgeClusterConfig) {
	dhcpNet := clusterConfig.AddNetwork(
		evetest.DHCPNetworkConfig{
			NetworkType: evecommon.NetworkType_V4Only,
		})
	noIPNet := clusterConfig.AddNetwork(evetest.NoIPNetworkConfig{})
	clusterConfig.AddNetworkAdapter(
		evetest.NetworkAdapterConfig{
			LogicalLabel:  "ethernet0",
			PhysicalLabel: "eth0",
			InterfaceName: "eth0",
			NetworkUUID:   dhcpNet,
			Usage:         evecommon.PhyIoMemberUsage_PhyIoUsageMgmtAndApps,
		})
	clusterConfig.AddNetworkAdapter(
		evetest.NetworkAdapterConfig{
			LogicalLabel:  "ethernet1",
			PhysicalLabel: "eth1",
			InterfaceName: "eth1",
			NetworkUUID:   noIPNet,
			Usage:         evecommon.PhyIoMemberUsage_PhyIoUsageShared,
		})
}

// TestClusterDeletedWhileJoining verifies that a node whose cluster config is
// withdrawn while it is still joining the cluster goes back to a standalone
// node right away, and does not disturb the next cluster it is added to.
//
// The node is made to wait in the middle of the join by leaving its seed
// without any cluster config, so no join server ever comes up. Withdrawing
// the cluster config then has to cancel the join and run the same clean-up
// as for a member that left an established cluster. If it does not, the
// device is left with the old cluster's join state, which it applies to the
// next cluster it is added to: the node first joins it, and then restarts for
// the clean-up that was never run and fails to rejoin.
//
// Network model
// -------------
//   - netmodels.SeparateClusterPort, as in TestTwoNodeHACluster.
//
// Device configuration
// --------------------
//   - Two Kubevirt devices. A cluster config with both is created, but only
//     the second (non-seed) device receives it first, so the join can never
//     progress.
//
// Test parameters
// ---------------
//   - TPM via evetest.TPMParameter().
//   - FILESYSTEM (ext4|zfs, defaults to ext4) via evetest.FilesystemParameter().
//
// Phases
// ------
//  1. node-standalone-before-join: the non-seed device finishes its first
//     boot and reports itself as a lone Ready node. A join starts only after
//     that.
//  2. join-in-progress: the device gets the cluster config and is given time
//     to start joining.
//  3. cluster-config-withdrawn: the config is withdrawn from it again.
//  4. cleanup-reboot-observed / node-standalone: the device reboots for the
//     clean-up, before anything else happens, and reports itself as a lone
//     Ready node again.
//  5. new-cluster-applied / nodes-are-ready: both devices are configured as
//     a new cluster and become Ready.
//
// Suite placement
// ---------------
//   - TestTwoNodeHAClusterSuite, together with the other 2-node HA tests.
func TestClusterDeletedWhileJoining(test *testing.T) {
	evetestT := evetest.Init(test)
	t := NewGomegaWithT(evetestT)
	defer evetest.Close()

	evetest.DefineTestParameters(
		evetest.TPMParameter(),
		evetest.FilesystemParameter(),
	)
	withTPM := evetest.GetTPMParameterValue()
	filesystem := evetest.GetFilesystemParameterValue()

	devName := [2]string{"edge-dev1", "edge-dev2"}
	evetest.Setup(twoDeviceLifecycleRequirements(devName, withTPM, filesystem)...)
	evetest.Checkpoint("setup-done")
	log := evetest.Logger()

	nodes := lifecycleNodes(devName)
	clusterConfig := evetest.NewEdgeClusterConfig(
		eveconfig.ClusterType_CLUSTER_TYPE_REPLICATED_STORAGE, nodes[:]...)
	addLifecycleNetworks(clusterConfig)

	joiner := evetest.GetEdgeDevice(devName[1])
	joinerCfg := clusterConfig.GetDeviceConfig(devName[1])
	joinerCluster := joinerCfg.Cluster

	// Phase 1. A cluster join starts only once the node has finished its
	// first boot as a standalone node, so let it get there first.
	joinerCfg.Cluster = nil
	joiner.ApplyConfig(joinerCfg, true, true)
	t.Eventually(func() bool {
		info, _ := joiner.GetClusterInfo()
		return info != nil && soleNodeReady(info, devName[1])
	}, 20*time.Minute, 10*time.Second).Should(BeTrue(),
		"%q never reported itself as the only ready node", devName[1])
	evetest.Checkpoint("node-standalone-before-join")

	// Phase 2. Only the non-seed receives the cluster config, so its join
	// waits for a join server that never appears.
	joinerCfg.Cluster = joinerCluster
	joiner.ApplyConfig(joinerCfg, true, true)
	evetest.Checkpoint("join-in-progress")
	// EVE reports no cluster state that tells a joining node apart from an
	// idle one, so give kube-init time to start the transition, which it
	// does within seconds of the config arriving.
	time.Sleep(2 * time.Minute)

	// Phase 3. Withdraw the cluster. The node cleans up by rebooting.
	bootBefore := joiner.BootTime()
	joinerCfg.Cluster = nil
	joiner.ExpectAdditionalReboots(1)
	joiner.ApplyConfig(joinerCfg, true, true)
	evetest.Checkpoint("cluster-config-withdrawn")

	// Phase 4. The reboot must follow the withdrawal itself, not whatever
	// the node does next: a node that waits for a join to finish first
	// reboots only once it has joined another cluster, if ever.
	log.Infof("Waiting for %q to reboot for the clean-up...", devName[1])
	t.Eventually(func() bool {
		return joiner.BootTime().After(bootBefore)
	}, 10*time.Minute, 10*time.Second).Should(BeTrue(),
		"%q did not reboot after its cluster config was withdrawn", devName[1])
	evetest.Checkpoint("cleanup-reboot-observed")

	joinerUpdates, stopWatch := joiner.WatchClusterInfo()
	defer stopWatch()
	log.Infof("Waiting for %q to come back as a standalone node...", devName[1])
	t.Eventually(joinerUpdates, 15*time.Minute).Should(Receive(
		matchers.SatisfyPredicate(
			fmt.Sprintf("Device %q reports itself as the only ready node", devName[1]),
			func(info *eveinfo.ZInfoKubeCluster) bool {
				return soleNodeReady(info, devName[1])
			})))
	evetest.Checkpoint("node-standalone")

	// Phase 5. The device must be usable for a new cluster.
	newConfig := evetest.NewEdgeClusterConfig(
		eveconfig.ClusterType_CLUSTER_TYPE_REPLICATED_STORAGE, nodes[:]...)
	addLifecycleNetworks(newConfig)
	cluster := evetest.NewEdgeCluster("test-cluster-deleted-while-joining")
	cluster.ApplyConfig(newConfig, true, true)
	evetest.Checkpoint("new-cluster-applied")
	cluster.WaitUntilNodesAreReady(30 * time.Minute)
	evetest.Checkpoint("nodes-are-ready")
}
