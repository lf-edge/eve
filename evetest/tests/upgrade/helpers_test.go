// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package upgrade_test

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	// revive:disable:dot-imports
	. "github.com/onsi/gomega"

	eveconfig "github.com/lf-edge/eve-api/go/config"
	"github.com/lf-edge/eve-api/go/evecommon"
	eveinfo "github.com/lf-edge/eve-api/go/info"
	"github.com/lf-edge/eve/evetest"
	uuid "github.com/satori/go.uuid"
)

// newClusterConfig returns the replicated-storage cluster config of the
// tests/cluster cluster tests: devNames[0] bootstraps, eth0 is DHCP
// mgmt+apps, and eth1 carries the cluster network, with 10.244.244.2/24,
// .3, ... given to the devices in order.
func newClusterConfig(devNames ...string) *evetest.EdgeClusterConfig {
	nodes := make([]evetest.ClusterNode, len(devNames))
	for i, devName := range devNames {
		nodes[i] = evetest.ClusterNode{
			DevName: devName,
			ClusterIP: evetest.IPAddressWithPrefix(
				fmt.Sprintf("10.244.244.%d/24", i+2)),
			ClusterInterface: "ethernet1",
			BootstrapNode:    i == 0,
		}
	}
	clusterConfig := evetest.NewEdgeClusterConfig(
		eveconfig.ClusterType_CLUSTER_TYPE_REPLICATED_STORAGE,
		nodes...,
	)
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
	return clusterConfig
}

// witnessJoined returns a predicate checking that the cluster report shows
// the 2-node HA witness JOINED at witnessIP.
func witnessJoined(witnessIP string) func(*eveinfo.ZInfoKubeCluster) bool {
	return func(info *eveinfo.ZInfoKubeCluster) bool {
		w := info.GetWitness()
		return w != nil && w.GetWitnessIp() == witnessIP &&
			w.GetState() == eveinfo.WitnessEtcdState_WITNESS_ETCD_STATE_JOINED
	}
}

// nodeIsReady reports whether the cluster report lists the named node with
// its Ready condition set.
func nodeIsReady(info *eveinfo.ZInfoKubeCluster, nodeName string) bool {
	for _, node := range info.GetNodes() {
		if node.GetName() != nodeName {
			continue
		}
		for _, cond := range node.GetConditions() {
			if cond.GetType() == eveinfo.KubeNodeConditionType_KUBE_NODE_CONDITION_TYPE_READY &&
				cond.GetSet() {
				return true
			}
		}
	}
	return false
}

// appNodeName returns the node the cluster report places the app on, matched
// by display name allowing for Kubernetes' suffix, or "" if not reported.
func appNodeName(info *eveinfo.ZInfoKubeCluster, appDisplayName string) string {
	prefix := appDisplayName + "-"
	matches := func(name string) bool {
		return name == appDisplayName || strings.HasPrefix(name, prefix)
	}
	for _, app := range info.GetEveApps() {
		if matches(app.GetName()) && app.GetNodeName() != "" {
			return app.GetNodeName()
		}
	}
	for _, vm := range info.GetEveVmApps() {
		if matches(vm.GetName()) && vm.GetNodeName() != "" {
			return vm.GetNodeName()
		}
	}
	return ""
}

// appStartTimeScript prints when the app's PID 1 started, in seconds since
// the epoch: it changes exactly when the app restarts.
const appStartTimeScript = `btime=$(awk '/^btime/{print $2}' /proc/stat)
ticks=$(sed 's/.*) //' /proc/1/stat | awk '{print $20}')
echo $((btime + ticks / $(getconf CLK_TCK)))`

// getAppStartTime returns when the app last started (see appStartTimeScript).
// Retried briefly, so that an SSH hiccup right after a node reboots is not
// mistaken for a restart.
func getAppStartTime(t *WithT, cluster *evetest.EdgeCluster, appUUID uuid.UUID,
	auth evetest.AuthMethod) int64 {
	var startTime int64
	t.Eventually(func(t Gomega) {
		output, _, err := cluster.RunShellScriptInsideApp(appUUID, auth,
			appStartTimeScript, 20*time.Second, 0)
		t.Expect(err).ToNot(HaveOccurred())
		parsed, parseErr := strconv.ParseInt(strings.TrimSpace(output), 10, 64)
		t.Expect(parseErr).ToNot(HaveOccurred())
		startTime = parsed
	}, time.Minute, 3*time.Second).Should(Succeed())
	return startTime
}
