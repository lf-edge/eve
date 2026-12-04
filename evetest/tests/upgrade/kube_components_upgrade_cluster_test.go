// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package upgrade_test

import (
	"fmt"
	"testing"
	"time"

	// revive:disable:dot-imports
	. "github.com/onsi/gomega"

	eveconfig "github.com/lf-edge/eve-api/go/config"
	"github.com/lf-edge/eve/evetest"
	"github.com/lf-edge/eve/evetest/constants"
	"github.com/lf-edge/eve/evetest/netmodels"
	"github.com/lf-edge/eve/pkg/pillar/types"
)

const (
	// tieBreakerParamKey selects whether node 3 is the cluster's tie-breaker.
	tieBreakerParamKey = "TIE_BREAKER"
	// clusterNodesReadyTimeout bounds the wait for the cluster nodes to be
	// ready, after forming the cluster and after each node's upgrade. Three
	// eve-k nodes starting k3s, Longhorn and KubeVirt at once on one host
	// can take well over half an hour.
	clusterNodesReadyTimeout = 60 * time.Minute
	// clusterAppDeployTimeout bounds the app's first deployment, image
	// download included. On the initial release volumemgr on the app's
	// node can still be in its 30-minute startup wait for cluster storage
	// when the app arrives, and takes no volume before that wait ends.
	clusterAppDeployTimeout = 45 * time.Minute
	// instanceManagerTimeout bounds the wait for a node's Longhorn
	// instance manager, long enough to repair a stuck one by hand.
	instanceManagerTimeout = 30 * time.Minute
	// clusterPassTimeout bounds the wait for the components to converge
	// after the last node's upgrade: the pass starts up to kube-init's
	// 10-minute retry after that node's commit and waits up to 60
	// minutes for the live engine upgrade of every attached Longhorn
	// volume.
	clusterPassTimeout = 80 * time.Minute
	// clusterRecordTimeout bounds the wait for a node upgraded earlier
	// to record the applied kube version, on its next retry after the
	// pass.
	clusterRecordTimeout = 20 * time.Minute
)

// expectInstanceManagerRunning waits until the node's Longhorn instance
// manager is running: without one the node serves no volume, and the
// cluster storage health does not show it. Longhorn before v1.9.2 can
// create the instance manager ahead of its own webhooks, which leaves it
// in deletion for good (longhorn/longhorn#11654); the wait logs that, so
// it can be repaired by hand while the test waits.
func expectInstanceManagerRunning(t *WithT, device *evetest.EdgeDevice,
	timeout time.Duration) {
	var ims struct {
		Items []struct {
			Metadata struct {
				Name              string `json:"name"`
				DeletionTimestamp string `json:"deletionTimestamp"`
			} `json:"metadata"`
			Spec struct {
				NodeID string `json:"nodeID"`
			} `json:"spec"`
			Status struct {
				CurrentState string `json:"currentState"`
			} `json:"status"`
		} `json:"items"`
	}
	log := evetest.Logger()
	lastSeen := ""
	t.Eventually(func(g Gomega) {
		g.Expect(kubectlJSON(device,
			"-n longhorn-system get instancemanagers.longhorn.io", &ims)).
			To(Succeed())
		seen := "none"
		for _, im := range ims.Items {
			if im.Spec.NodeID != device.Name() {
				continue
			}
			if im.Status.CurrentState == "running" {
				return
			}
			seen = fmt.Sprintf("%s is %q", im.Metadata.Name,
				im.Status.CurrentState)
			if im.Metadata.DeletionTimestamp != "" {
				seen += ", in deletion since " + im.Metadata.DeletionTimestamp
			}
		}
		if seen != lastSeen {
			log.Warnf("Longhorn instance manager on %s: %s",
				device.Name(), seen)
			lastSeen = seen
		}
		g.Expect(seen).To(BeEmpty(),
			"no running Longhorn instance manager on %s", device.Name())
	}, timeout, 15*time.Second).Should(Succeed())
	log.Infof("Longhorn instance manager on %s is running", device.Name())
}

// expectKubeComponentsDeferred checks, through a node that runs the new
// build while another node still runs the initial one, that the component
// pass has not run: every component runs the version it ran before the
// upgrade and the node's applied kube version is unchanged.
func expectKubeComponentsDeferred(t *WithT, device *evetest.EdgeDevice,
	appliedBefore int, initial map[string]string) {
	var installed map[string]string
	var applied int
	t.Eventually(func(g Gomega) {
		var err error
		installed, err = installedKubeVersions(device)
		g.Expect(err).ToNot(HaveOccurred())
		applied, err = appliedKubeVersion(device)
		g.Expect(err).ToNot(HaveOccurred())
	}, 5*time.Minute, 10*time.Second).Should(Succeed())
	t.Expect(installed).To(Equal(initial),
		"kube components changed before the last node ran the new build")
	t.Expect(applied).To(Equal(appliedBefore),
		"applied kube version changed before the last node ran the new build")
	evetest.Logger().Infof("Component pass deferred on %s: components %v, "+
		"applied kube version %d", device.Name(), installed, applied)
}

// TestKubeComponentsUpgradeCluster forms a three-node EVE-k cluster on the
// most recent EVE release, runs an app with a data volume, and upgrades the
// nodes one at a time to the build under test. Only the last node to boot
// the new build runs the cluster-wide component upgrade pass, after its
// commit, so no node runs the initial build against new components. The
// nodes upgraded before it must keep the initial components and their
// applied kube version, with cluster storage healthy. After the last
// upgrade each kube component the pass covers (Multus, KubeVirt, CDI,
// Longhorn) must run the version the new build targets, with every Longhorn
// volume on the target engine image, every node must record the new applied
// kube version, cluster storage must be healthy, and the data written before
// the upgrade must still be there.
//
// kube-init runs the pass only when its build carries a higher kube version
// than the node has applied, and each node records its own. The test logs
// every node's applied kube version before and after its upgrade. See
// TestKubeComponentsUpgradeSingleNode for what that tells about a run.
//
// Network model
// -------------
//   - netmodels.SeparateClusterPort, as in TestThreeNodesUpgrade.
//
// Device configuration
// --------------------
//   - The devices and cluster config of TestThreeNodesUpgrade, installed
//     from scratch with the initial EVE version. With TIE_BREAKER, node 3
//     is the tie-breaker: it holds no Longhorn replica and runs no
//     longhorn-manager.
//   - The container app of TestThreeNodesUpgrade (port-fwd 2222->22),
//     preferring node 1, plus a blank, clear-text data volume with the same
//     designated node, written to as a raw disk. Clear-text keeps vault
//     readiness out of a test about the kube components.
//
// Test parameters
// ---------------
//   - INITIAL_EVE_VERSION: EVE-k version the cluster forms on (default
//     initialEVEVersionForKubeUpgrade).
//   - INITIAL_EVE_REPO: repository INITIAL_EVE_VERSION is pulled from
//     (default lfedge/eve).
//   - EVE_VERSION: version to upgrade to, via evetest.EVEVersionParameter()
//     (default: the HEAD of the checked-out EVE repo).
//   - TPM (bool) via evetest.TPMParameter().
//   - FILESYSTEM (ext4|zfs, defaults to ext4) via evetest.FilesystemParameter().
//   - TIE_BREAKER (bool, default true): make node 3 the tie-breaker.
//
// Phases
// ------
//  1. cluster-config-applied: every node has fetched and confirmed the
//     cluster config.
//  2. nodes-are-ready: the cluster forms on the initial version
//     (clusterNodesReadyTimeout) and every node records its applied kube
//     version.
//  3. instance-managers-running: the Longhorn instance manager of every
//     node that runs longhorn-manager, so not the tie-breaker, is running
//     (instanceManagerTimeout per node). The cluster's storage health does
//     not cover it, and a node without one serves no volume.
//  4. app-config-applied: every node has fetched and confirmed the config
//     with the app, its data volume and its network instance.
//  5. app-deployed: the app runs (clusterAppDeployTimeout) and a marker is
//     written to its data volume.
//  6. node-<name>-upgraded, once per node, bootstrap node last: UpgradeEVE
//     waits up to kubeUpgradeTimeout for the node's new partition to be
//     marked active, then a fresh cluster report must show all three nodes
//     Ready with healthy storage. For the first two nodes, the components
//     still run the initial versions and the node's applied kube version
//     is unchanged: the pass waits for the last node.
//  7. kube-components-converged: read through each node, every component
//     runs its target version and every Longhorn volume the target engine
//     image, with no failed component update and the node's applied kube
//     version raised; clusterPassTimeout for the bootstrap node, which
//     runs the pass, clusterRecordTimeout for the others.
//  8. cluster-storage-healthy: the cluster reports all nodes Ready with
//     healthy storage on the new components. Then
//     app-verified-post-upgrade: the app answers and the marker is intact.
//
// Suite placement
// ---------------
//   - TestUpgradeSuite.
func TestKubeComponentsUpgradeCluster(test *testing.T) {
	evetestT := evetest.Init(test)
	t := NewGomegaWithT(evetestT)
	defer evetest.Close()

	evetest.DefineTestParameters(
		evetest.EVEVersionParameter(),
		evetest.TPMParameter(),
		evetest.FilesystemParameter(),
		evetest.TestParameterDefinition{
			Key:          initialEVEVersionParamKey,
			DefaultValue: initialEVEVersionForKubeUpgrade,
			Description: evetest.TestParameterDescription{
				Summary: "EVE-k version the cluster forms on before the upgrade",
				Default: initialEVEVersionForKubeUpgrade,
			},
		},
		evetest.TestParameterDefinition{
			// Hardcoded, not constants.DefaultEVERepo: list-tests can't
			// resolve cross-package constants.
			Key:          initialEVERepoParamKey,
			DefaultValue: "lfedge/eve",
			Description: evetest.TestParameterDescription{
				Summary: "Container image repository for the initial EVE version",
				Default: "lfedge/eve",
			},
		},
		evetest.TestParameterDefinition{
			Key:          tieBreakerParamKey,
			DefaultValue: true,
			Description: evetest.TestParameterDescription{
				Summary: "Make the third node the cluster's tie-breaker",
				Default: "true",
			},
		},
	)
	withTPM := evetest.GetTPMParameterValue()
	filesystem := evetest.GetFilesystemParameterValue()
	tieBreaker := evetest.GetTestParameter[bool](tieBreakerParamKey)
	initialVersion := evetest.GetTestParameter[string](initialEVEVersionParamKey)
	if initialVersion == "" {
		evetestT.Fatalf("%s%s is required for TestKubeComponentsUpgradeCluster",
			constants.EnvPrefix, initialEVEVersionParamKey)
	}
	initialRepo := evetest.GetTestParameter[string](initialEVERepoParamKey)
	targetVersion := evetest.GetEVEVersionParameterValue()

	log := evetest.Logger()
	log.Infof("Forming the cluster on %s:%s (tie-breaker: %t) and upgrading it to %q",
		initialRepo, initialVersion, tieBreaker, targetVersion)

	var devName [3]string
	var requirements []evetest.Requirement
	for i := range devName {
		devName[i] = fmt.Sprintf("edge-dev%d", i+1)
		requirements = append(requirements, evetest.RequireEdgeDevice{
			Name:              devName[i],
			WithTPM:           withTPM,
			WithHypervisor:    evetest.HypervisorKubevirt,
			WithFilesystem:    filesystem,
			WithEVEVersion:    initialVersion,
			WithEVERepo:       initialRepo,
			DeviceReusePolicy: evetest.CreateFromScratchWithInstaller,
		})
	}
	requirements = append(requirements, evetest.RequireNetworkModel{
		NetworkModel: netmodels.SeparateClusterPort(devName[:]...),
	})
	evetest.Setup(requirements...)
	evetest.Checkpoint("setup-done")

	clusterConfig := newThreeNodeClusterConfig(devName, tieBreaker)
	cluster := evetest.NewEdgeCluster("test-cluster")
	cluster.ApplyConfig(clusterConfig, true, true)
	evetest.Checkpoint("cluster-config-applied")

	cluster.WaitUntilNodesAreReady(clusterNodesReadyTimeout)
	var appliedBefore [3]int
	for i := range devName {
		appliedBefore[i] = expectAppliedKubeVersion(t,
			evetest.GetEdgeDevice(devName[i]), 10*time.Minute)
		log.Infof("Applied kube version on %s (%s): %d",
			devName[i], initialVersion, appliedBefore[i])
	}
	evetest.Checkpoint("nodes-are-ready")

	// One node at a time: gomega's Eventually must not run in parallel
	// workers, and a healthy node passes on its first poll. The
	// tie-breaker runs no longhorn-manager, so it has no instance manager
	// to wait for.
	storageNodes := devName[:]
	if tieBreaker {
		storageNodes = devName[:2]
	}
	for _, name := range storageNodes {
		expectInstanceManagerRunning(t, evetest.GetEdgeDevice(name),
			instanceManagerTimeout)
	}
	evetest.Checkpoint("instance-managers-running")

	niUUID := clusterConfig.AddNetworkInstance(evetest.LocalNetworkInstanceConfig{
		DisplayName: "local-ni",
		Port:        "ethernet0",
		Subnet:      evetest.IPSubnet("10.11.12.0/24"),
		DHCPRange: types.IPRange{
			Start: evetest.IPAddress("10.11.12.2"),
			End:   evetest.IPAddress("10.11.12.254"),
		},
		Gateway: evetest.IPAddress("10.11.12.1"),
		MTU:     1500,
	})
	dataVolUUID := clusterConfig.AddBlankVolume(evetest.ClusterBlankVolumeConfig{
		DisplayName:        "kube-upgrade-data",
		SizeBytes:          dataVolumeSize,
		ClearText:          true,
		DesignatedNodeName: devName[0],
	})
	appUUID := clusterConfig.AddApplication(evetest.ClusterApplicationInstanceConfig{
		ApplicationInstanceConfig: evetest.ApplicationInstanceConfig{
			DisplayName: "kube-upgrade-app",
			Activate:    true,
			Image: evetest.DockerContainer{
				ImageName: "lfedge/evetest-ubuntu-ctr",
				Tag:       "1.0",
			},
			CPUs:        1,
			MemoryBytes: 500 * evetest.MiB,
			Mounts: []evetest.MountConfig{
				{VolumeUUID: dataVolUUID, MountDir: dataMountDir},
			},
			NetworkAdapters: []evetest.AppNetworkAdapter{
				evetest.VirtualNetworkAdapter{
					LogicalLabel:        "vif0",
					NetworkInstanceUUID: niUUID,
					PortFwdRules: []evetest.PortFwdRule{
						{
							Protocol:     evetest.NetworkProtocolTCP,
							EdgeNodePort: appSSHFwdPort,
							AppPort:      22,
						},
					},
					ACLAllowRules: []evetest.ACLAllowRule{
						{
							Protocol:     evetest.NetworkProtocolAny,
							RemoteSubnet: evetest.IPSubnet("0.0.0.0/0"),
						},
					},
				},
			},
		},
		DesignatedNodeName: devName[0],
		Affinity:           eveconfig.AffinityType_AFFINITY_TYPE_PREFERRED,
	})
	cluster.ApplyConfig(clusterConfig, true, true)
	evetest.Checkpoint("app-config-applied")
	cluster.WaitUntilAppIsRunning(appUUID, clusterAppDeployTimeout)

	appAuth := evetest.UsernamePasswordAuth{Username: appSSHUser, Password: appSSHPassword}
	writeDataMarker(t, cluster, appUUID, appAuth)
	evetest.Checkpoint("app-deployed")

	initialComponents, err := installedKubeVersions(evetest.GetEdgeDevice(devName[0]))
	t.Expect(err).ToNot(HaveOccurred())
	log.Infof("Kube components on %s: %v", initialVersion, initialComponents)

	// The bootstrap node goes last, so the node that runs the component
	// upgrade pass is one that joined through it.
	for i := len(devName) - 1; i >= 0; i-- {
		device := evetest.GetEdgeDevice(devName[i])
		log.Infof("Upgrading %s to %q", devName[i], targetVersion)
		device.UpgradeEVE(targetVersion, evetest.HypervisorKubevirt,
			evetest.BaseOSDatastoreHTTP, true, false, kubeUpgradeTimeout)
		cluster.WaitForNodesReadySince(clusterNodesReadyTimeout, device.BootTime())
		evetest.Checkpoint(fmt.Sprintf("node-%s-upgraded", devName[i]))
		if i > 0 {
			expectKubeComponentsDeferred(t, device, appliedBefore[i],
				initialComponents)
		}
	}

	for i := range devName {
		timeout := clusterRecordTimeout
		if i == 0 {
			timeout = clusterPassTimeout
		}
		applied := expectKubeComponentsConverged(t,
			evetest.GetEdgeDevice(devName[i]), appliedBefore[i], timeout)
		log.Infof("Applied kube version on %s: %d -> %d",
			devName[i], appliedBefore[i], applied)
	}
	evetest.Checkpoint("kube-components-converged")

	// Longhorn v1.13 marks the tie-breaker's disk unschedulable, since it
	// runs no longhorn-manager; storage must be reported healthy anyway.
	cluster.WaitUntilNodesAreReady(clusterNodesReadyTimeout)
	evetest.Checkpoint("cluster-storage-healthy")

	// Budget above pillar's 600 s timer.boot.retry, which a VMIRS create
	// refused while kubevirt's webhook is still starting has to wait out.
	expectDataMarker(t, cluster, appUUID, appAuth, 15*time.Minute)
	evetest.Checkpoint("app-verified-post-upgrade")
}
