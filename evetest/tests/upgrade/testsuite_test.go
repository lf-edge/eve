// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package upgrade_test

import (
	"testing"

	"github.com/lf-edge/eve/evetest"
)

// EVE-K (k3s/kubevirt-based EVE) is officially supported starting from 17.0.0.
// However, currently 17.0-stable does not include github.com/lf-edge/eve/pull/6209,
// which is needed for reliable app deployment.
// For the time being, we will use EVE version from the master, at the commit just
// before the big rewrite of kube-init from shell scripts to Go.
const initialEVEVersionForKubevirt = "0.0.0-master-66475696"

// initialEVEVersionForTwoNodeHA is the master build a 2-node HA cluster forms
// on before it is upgraded: the first published one with the etcd witness and
// with the EVE-k container root volume build that does not stall in
// CREATING_VOLUME (github.com/lf-edge/eve/pull/7294).
const initialEVEVersionForTwoNodeHA = "0.0.0-master-fcdfb911"

// initialEVEVersionForKubeUpgrade is the build the kube component upgrade
// tests install before upgrading to the build under test. It is the most
// recent EVE release whose kube version (KubeVersion in
// pkg/kube/kube-init/update/version.go) differs from the one at HEAD, or
// the most recent release when none differs yet. kube-init runs the
// component upgrade pass only across such a difference, so this pairing is
// what makes the tests exercise it. Revisit it whenever KubeVersion is
// raised.
const initialEVEVersionForKubeUpgrade = "17.12.0"

// TestSnapshotterUpgrade starts from a release, the upgrade devices in the
// field take. 17.0.1-lts is the only EVE-K release that still runs the shell
// kube service (Go kube-init came with 17.3.0, and to 17.0-stable after
// 17.0.1) and carries github.com/lf-edge/eve/pull/6209 (backported to
// 17.0-stable); its images are on the overlayfs snapshotter.
const initialEVEVersionForSnapshotter = "17.0.1-lts"

// Package layout
// --------------
//   - *_upgrade_test.go and upgrade_test.go: one test each.
//   - snapshotter_helpers_test.go: helpers observing the containerd
//     snapshotter stores and the /persist free space they compete for, and
//     kube-init's log of the commit wait and the migration, plus the shared
//     k3sNodeIsReady predicate and the app/NI fixtures.
//   - update_helpers_test.go: helpers observing a base OS update as the
//     controller sees it, and cutting the device off from the controller.
//
// The tests are split into three suites so that each stays well within the CI
// job timeout.
//
// TestUpgradeSuite runs TestEVEUpgrade across multiple hypervisor combinations,
// then TestDeviceAddressesAcrossUpgrade.
// Heavy: the Kubevirt variant needs an EVE-k device.
func TestUpgradeSuite(test *testing.T) {
	evetest.Init(test, evetest.WithTags(evetest.TagHeavyTest))
	defer evetest.Close()

	const (
		initialEVEVersionForKVM = "16.0.0-lts"

		// The OCI-datastore variant points EVE at evetest's own embedded OCI
		// registry (see PushDockerImageToLocalRegistry), which is fronted by
		// the harness's self-signed CA. Resolving an OCI tag against a
		// custom-CA registry only started honoring the datastore's trusted
		// certificates in pillar commit 90fb8664 ("downloader: ds custom
		// certs when resolving OCI"); before that, tag resolution opened the
		// registry without them and failed TLS verification even though the
		// certs were (and still are) applied correctly for the subsequent
		// download. That fix is included in 17.0.0-lts (but not in 16.0.0-lts).
		initialEVEVersionForOCIDatastore = "17.0.0-lts"
	)

	// Define configurable parameters available for the test suite.
	evetest.DefineTestParameters(
		evetest.TPMParameter(),
	)

	evetest.RunTestSuite(
		evetest.TestCase{
			Test: TestEVEUpgrade,
			// Target EVE version is common to all variants: set via EVETEST_EVE_VERSION.
			Variants: []evetest.TestVariant{
				{
					Name: "TestEVEUpgradeKVMtoKVM",
					Parameters: []evetest.TestParameterValue{
						// Initial
						{Key: initialEVEVersionParamKey, Value: initialEVEVersionForKVM},
						{Key: initialHypervisorParamKey, Value: evetest.HypervisorKVM},
						// Target
						{Key: evetest.HypervisorParameterKey, Value: evetest.HypervisorKVM},
					},
				},
				{
					Name: "TestEVEUpgradeKVMtoKVMWithOCIDatastore",
					Parameters: []evetest.TestParameterValue{
						// Initial
						{Key: initialEVEVersionParamKey, Value: initialEVEVersionForOCIDatastore},
						{Key: initialHypervisorParamKey, Value: evetest.HypervisorKVM},
						// Target
						{Key: evetest.HypervisorParameterKey, Value: evetest.HypervisorKVM},
						// Have EVE pull the target rootfs directly from its OCI registry
						// instead of the default evetest-hosted HTTP datastore.
						{Key: datastoreTypeParamKey, Value: evetest.BaseOSDatastoreOCI},
					},
				},
				{
					Name: "TestEVEUpgradeKubevirtToKubevirt",
					Parameters: []evetest.TestParameterValue{
						// Initial
						{Key: initialEVEVersionParamKey, Value: initialEVEVersionForKubevirt},
						{Key: initialHypervisorParamKey, Value: evetest.HypervisorKubevirt},
						// Target
						{Key: evetest.HypervisorParameterKey, Value: evetest.HypervisorKubevirt},
					},
				},
			},
		},
		evetest.TestCase{
			Test: TestDeviceAddressesAcrossUpgrade,
		},
	)
}

// TestClusterUpgradeSuite runs the EVE-k cluster upgrades, then the kube
// component upgrade tests for a single node and a three-node cluster.
// Heavy: the clusters need EVE-k devices.
func TestClusterUpgradeSuite(test *testing.T) {
	evetest.Init(test, evetest.WithTags(evetest.TagHeavyTest))
	defer evetest.Close()

	// Define configurable parameters available for the test suite.
	evetest.DefineTestParameters(
		evetest.TPMParameter(),
	)

	evetest.RunTestSuite(
		evetest.TestCase{
			Test: TestThreeNodesUpgrade,
		},
		evetest.TestCase{
			Test: TestTwoNodeHAUpgrade,
		},
		evetest.TestCase{
			Test: TestKubeComponentsUpgradeSingleNode,
		},
		evetest.TestCase{
			Test: TestKubeComponentsUpgradeCluster,
		},
	)
}

// TestSnapshotterUpgradeSuite runs TestSnapshotterUpgrade across the two eve-k
// app modes, the forced rollback, the out-of-space path, a rollback followed by
// a second upgrade and a revert during the update test window.
// Heavy: the upgrades need EVE-k devices.
func TestSnapshotterUpgradeSuite(test *testing.T) {
	evetest.Init(test, evetest.WithTags(evetest.TagHeavyTest))
	defer evetest.Close()

	// Define configurable parameters available for the test suite.
	evetest.DefineTestParameters(
		evetest.TPMParameter(),
	)

	evetest.RunTestSuite(
		evetest.TestCase{
			Test: TestSnapshotterUpgrade,
			Variants: []evetest.TestVariant{
				{
					// The path the overlayfs->erofs switch actually changes:
					// a plain k8s pod whose image kube-init converts to EROFS
					// before k3s starts.
					Name: "TestSnapshotterUpgradeNativeContainer",
					Parameters: []evetest.TestParameterValue{
						{Key: initialEVEVersionParamKey, Value: initialEVEVersionForSnapshotter},
						{Key: evetest.HypervisorParameterKey, Value: evetest.HypervisorKubevirt},
						{Key: appVirtModeParamKey, Value: appVirtModeNoHyper},
					},
				},
				{
					// Control: a VMIRS-backed app off a PVC, which never
					// reaches the CRI snapshotter. The migration still runs
					// before k3s starts and converts the system images.
					Name: "TestSnapshotterUpgradeVMBackedApp",
					Parameters: []evetest.TestParameterValue{
						{Key: initialEVEVersionParamKey, Value: initialEVEVersionForSnapshotter},
						{Key: evetest.HypervisorParameterKey, Value: evetest.HypervisorKubevirt},
						{Key: appVirtModeParamKey, Value: appVirtModeHVM},
					},
				},
				{
					// Once kube-init has converted the images and removed the
					// overlayfs snapshots, an operator-forced rollback must
					// still land on a working app.
					Name: "TestSnapshotterUpgradeForcedRollback",
					Parameters: []evetest.TestParameterValue{
						{Key: initialEVEVersionParamKey, Value: initialEVEVersionForSnapshotter},
						{Key: evetest.HypervisorParameterKey, Value: evetest.HypervisorKubevirt},
						{Key: appVirtModeParamKey, Value: appVirtModeNoHyper},
						{Key: verifyRollbackParamKey, Value: true},
					},
				},
				{
					// The upgrade starts from a constrained /persist, 15% free
					// plus room for the two staged copies of the rootfs:
					// kubelet must not evict pods after the upgrade boot, and
					// the migration's headroom is logged. The old release's
					// 85% image GC line keeps the migration itself off full.
					Name: "TestSnapshotterUpgradeOutOfSpace",
					Parameters: []evetest.TestParameterValue{
						{Key: initialEVEVersionParamKey, Value: initialEVEVersionForSnapshotter},
						{Key: evetest.HypervisorParameterKey, Value: evetest.HypervisorKubevirt},
						{Key: appVirtModeParamKey, Value: appVirtModeNoHyper},
						{Key: constrainPersistParamKey, Value: true},
					},
				},
				{
					// After the rollback, upgrade again: the second migration
					// must leave exactly the payload's images.
					Name: "TestSnapshotterUpgradeRollbackUpgrade",
					Parameters: []evetest.TestParameterValue{
						{Key: initialEVEVersionParamKey, Value: initialEVEVersionForSnapshotter},
						{Key: evetest.HypervisorParameterKey, Value: evetest.HypervisorKubevirt},
						{Key: appVirtModeParamKey, Value: appVirtModeNoHyper},
						{Key: verifyRollbackParamKey, Value: true},
						{Key: upgradeAgainParamKey, Value: true},
					},
				},
				{
					// The new release loses its controller and EVE falls back
					// before committing it: kube-init must have held without
					// moving an image, so the initial release, apps and
					// control plane, runs on as it left them. Excludes the
					// rollback, upgrade-again and out-of-space flags, which
					// need a committed upgrade.
					Name: "TestSnapshotterUpgradeRevertBeforeCommit",
					Parameters: []evetest.TestParameterValue{
						{Key: initialEVEVersionParamKey, Value: initialEVEVersionForSnapshotter},
						{Key: evetest.HypervisorParameterKey, Value: evetest.HypervisorKubevirt},
						{Key: appVirtModeParamKey, Value: appVirtModeNoHyper},
						{Key: revertBeforeCommitParamKey, Value: true},
					},
				},
			},
		},
	)
}
