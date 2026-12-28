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
	eveinfo "github.com/lf-edge/eve-api/go/info"
	"github.com/lf-edge/eve/evetest"
	"github.com/lf-edge/eve/evetest/constants"
	"github.com/lf-edge/eve/evetest/netmodels"
	"github.com/lf-edge/eve/pkg/pillar/types"
)

// placementSettleKey shortens how long the designated node waits before it
// pulls an app back. Referred to by its string until a pillar version
// defining it is vendored here.
const placementSettleKey = types.GlobalSettingKey("kubernetes.vmi.deschedule.periodic.settle")

// TestTwoNodeHAUpgrade upgrades a 2-node HA cluster (two EVE-k nodes plus the
// etcd witness on the seed) one node at a time, the non-seed first, and
// checks that the apps survive it: they may move while the node they run on
// reboots, and upgrading the seed, which takes the witness and with it the
// cluster's quorum down for the length of its reboot, must leave them
// running on the non-seed. This is the upgrade order docs/EVE-K-2-NODE-HA.md
// recommends.
//
// The app is not checked for a restart across the seed upgrade: when the
// quorum is lost for minutes, KubeVirt can mark the non-seed unschedulable
// and its restarted kubelet then stops the app (see "Limitations" in
// docs/EVE-K-2-NODE-HA.md).
//
// Network model
// -------------
//   - netmodels.SeparateClusterPort, as in tests/cluster TestTwoNodeHACluster.
//
// Device configuration
// --------------------
//   - Two EVE-k devices installed from scratch with the initial EVE version,
//     with the 8 vCPU/16 GiB of TestTwoNodeHACluster. With ZFS the installer
//     gets eve_install_k3s_witness, so the witness gets its own zvol.
//   - The cluster config of tests/cluster, edge-dev1 the seed, with the
//     witness at 10.244.244.5.
//   - One container app (in a shim VM, port-fwd 2222->22), designated to
//     edge-dev2, the non-seed, with preferred affinity.
//
// Test parameters
// ---------------
//   - INITIAL_EVE_VERSION: EVE-k version the cluster forms on (default
//     initialEVEVersionForTwoNodeHA, the first master build with the witness
//     and the container root volume fix).
//   - INITIAL_EVE_REPO: repository INITIAL_EVE_VERSION is pulled from
//     (default lfedge/eve).
//   - EVE_VERSION: version to upgrade to, via evetest.EVEVersionParameter(), as
//     in TestThreeNodesUpgrade.
//   - TPM (bool) via evetest.TPMParameter().
//   - FILESYSTEM (ext4|zfs, defaults to ext4) via evetest.FilesystemParameter().
//
// Phases
// ------
//  1. initial-config-applied -> nodes-are-ready -> witness-is-ready: the
//     cluster forms on the initial version, with the witness JOINED.
//  2. app-is-deployed: the app runs on the non-seed and answers `hostname`.
//  3. non-seed-upgraded: UpgradeEVE on edge-dev2. While it reboots, the seed
//     and the witness keep quorum and the app moves to the seed; once the
//     non-seed is back on the target version, all nodes are Ready, the
//     witness is JOINED, and the non-seed has pulled the app back.
//  4. seed-upgraded: UpgradeEVE on edge-dev1. Once the seed is back, all
//     nodes are Ready, the witness is JOINED again, and the app runs on the
//     non-seed and answers `hostname`.
//
// Suite placement
// ---------------
//   - TestClusterUpgradeSuite.
func TestTwoNodeHAUpgrade(test *testing.T) {
	evetestT := evetest.Init(test)
	t := NewGomegaWithT(evetestT)
	defer evetest.Close()

	evetest.DefineTestParameters(
		evetest.EVEVersionParameter(),
		evetest.TPMParameter(),
		evetest.FilesystemParameter(),
		evetest.TestParameterDefinition{
			Key:          initialEVEVersionParamKey,
			DefaultValue: initialEVEVersionForTwoNodeHA,
			Description: evetest.TestParameterDescription{
				Summary: "EVE-k version the 2-node HA cluster forms on before the upgrade",
				Default: initialEVEVersionForTwoNodeHA,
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
	)
	withTPM := evetest.GetTPMParameterValue()
	filesystem := evetest.GetFilesystemParameterValue()
	initialVersion := evetest.GetTestParameter[string](initialEVEVersionParamKey)
	if initialVersion == "" {
		evetestT.Fatalf("%s%s is required for TestTwoNodeHAUpgrade",
			constants.EnvPrefix, initialEVEVersionParamKey)
	}
	initialRepo := evetest.GetTestParameter[string](initialEVERepoParamKey)
	targetVersion := evetest.GetEVEVersionParameterValue()

	log := evetest.Logger()
	log.Infof("Forming the 2-node HA cluster on %s:%s and upgrading it to %q",
		initialRepo, initialVersion, targetVersion)

	devName := [2]string{"edge-dev1", "edge-dev2"}
	seed, nonSeed := devName[0], devName[1]
	var requirements []evetest.Requirement
	for _, name := range devName {
		req := evetest.RequireEdgeDevice{
			Name:              name,
			WithTPM:           withTPM,
			WithHypervisor:    evetest.HypervisorKubevirt,
			WithFilesystem:    filesystem,
			WithEVEVersion:    initialVersion,
			WithEVERepo:       initialRepo,
			DeviceReusePolicy: evetest.CreateFromScratchWithInstaller,
			MinCPUs:           8,
			MinRAMInMiB:       16384,
		}
		if filesystem == evetest.FilesystemZFS {
			req.WithGrubOptions = append(req.WithGrubOptions,
				`set_global dom0_extra_args "$dom0_extra_args eve_install_k3s_witness "`)
		}
		requirements = append(requirements, req)
	}
	requirements = append(requirements, evetest.RequireNetworkModel{
		NetworkModel: netmodels.SeparateClusterPort(devName[:]...),
	})
	evetest.Setup(requirements...)
	evetest.Checkpoint("setup-done")

	const witnessIP = "10.244.244.5"
	clusterConfig := newClusterConfig(devName[:]...)
	clusterConfig.SetWitness(evetest.IPAddress(witnessIP))
	// Ignored by the initial version, which predates it.
	configProps := types.NewConfigItemValueMap()
	configProps.SetGlobalValueInt(placementSettleKey, 30)
	clusterConfig.SetConfigProperties(configProps)

	cluster := evetest.NewEdgeCluster("test-two-node-ha-cluster")
	cluster.ApplyConfig(clusterConfig, true, true)
	evetest.Checkpoint("initial-config-applied")

	cluster.WaitUntilNodesAreReady(30 * time.Minute)
	evetest.Checkpoint("nodes-are-ready")

	cluster.WaitUntilClusterInfoSatisfies(5*time.Minute, false,
		fmt.Sprintf("witness to join at %s", witnessIP), witnessJoined(witnessIP))
	evetest.Checkpoint("witness-is-ready")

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
	const appName = "upgrade-ha-app"
	appUUID := clusterConfig.AddApplication(evetest.ClusterApplicationInstanceConfig{
		ApplicationInstanceConfig: evetest.ApplicationInstanceConfig{
			DisplayName: appName,
			Activate:    true,
			Image: evetest.DockerContainer{
				ImageName: "lfedge/evetest-ubuntu-ctr",
				Tag:       "1.3",
			},
			CPUs:        1,
			MemoryBytes: 500 * evetest.MiB,
			NetworkAdapters: []evetest.AppNetworkAdapter{
				evetest.VirtualNetworkAdapter{
					LogicalLabel:        "vif0",
					NetworkInstanceUUID: niUUID,
					PortFwdRules: []evetest.PortFwdRule{
						{
							Protocol:     evetest.NetworkProtocolTCP,
							EdgeNodePort: 2222,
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
		DesignatedNodeName: nonSeed,
		Affinity:           eveconfig.AffinityType_AFFINITY_TYPE_PREFERRED,
	})
	cluster.ApplyConfig(clusterConfig, true, true)
	cluster.WaitUntilAppIsRunning(appUUID, 10*time.Minute)

	appAuth := evetest.UsernamePasswordAuth{Username: "root", Password: "testpassword"}
	expectAppAnswers := func(timeout time.Duration) {
		t.Eventually(func(t Gomega) {
			out, _, err := cluster.RunShellScriptInsideApp(appUUID, appAuth,
				"hostname", 20*time.Second, 0)
			t.Expect(err).ToNot(HaveOccurred())
			t.Expect(out).To(ContainSubstring(appUUID.String()))
		}, timeout, 5*time.Second).Should(Succeed())
	}
	appOnNonSeed := func(info *eveinfo.ZInfoKubeCluster) bool {
		return appNodeName(info, appName) == nonSeed
	}
	// The cluster report is sent only when it changes. Each wait after an
	// upgrade therefore checks the whole end state in one fresh report: one
	// that came before the upgrade would pass it without proof, and separate
	// waits could each miss a report that arrived before they started.
	waitUntilHealthy := func(timeout time.Duration, what string) {
		cluster.WaitUntilClusterInfoSatisfies(timeout, true,
			fmt.Sprintf("both nodes Ready, the witness JOINED at %s and the app on "+
				"non-seed %q, %s", witnessIP, nonSeed, what),
			func(info *eveinfo.ZInfoKubeCluster) bool {
				return nodeIsReady(info, seed) && nodeIsReady(info, nonSeed) &&
					witnessJoined(witnessIP)(info) && appOnNonSeed(info)
			})
	}
	// No report from before the app existed can name its node.
	cluster.WaitUntilClusterInfoSatisfies(5*time.Minute, false,
		fmt.Sprintf("app to run on non-seed %q", nonSeed), appOnNonSeed)
	expectAppAnswers(3 * time.Minute)
	evetest.Checkpoint("app-is-deployed")

	// The non-seed first: while it reboots, the seed and the witness keep
	// the quorum, and the app runs on the seed in the meantime.
	log.Infof("Upgrading non-seed %s to %q", nonSeed, targetVersion)
	evetest.GetEdgeDevice(nonSeed).UpgradeEVE(targetVersion, evetest.HypervisorKubevirt,
		evetest.BaseOSDatastoreHTTP, true, false)
	// Boot, the settle period, and the move back, which restarts the app.
	waitUntilHealthy(40*time.Minute, "after the non-seed upgrade")
	// Budget above pillar's 600 s timer.boot.retry, which a VMIRS create
	// refused while kubevirt's webhook is still starting has to wait out.
	expectAppAnswers(15 * time.Minute)
	evetest.Checkpoint("non-seed-upgraded")

	// Then the seed: its reboot takes the witness, and with it the quorum,
	// down.
	log.Infof("Upgrading seed %s to %q", seed, targetVersion)
	evetest.GetEdgeDevice(seed).UpgradeEVE(targetVersion, evetest.HypervisorKubevirt,
		evetest.BaseOSDatastoreHTTP, true, false)
	waitUntilHealthy(30*time.Minute, "after the seed upgrade")
	// The app may have restarted once (see the limitation above), and may
	// briefly run on the seed until the non-seed pulls it back.
	expectAppAnswers(15 * time.Minute)
	evetest.Checkpoint("seed-upgraded")
}
