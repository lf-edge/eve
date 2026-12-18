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

// TestUpgradeSuite runs TestEVEUpgrade across multiple hypervisor combinations,
// then the EVE-k cluster upgrades, TestDeviceAddressesAcrossUpgrade, and the
// kube component upgrade tests for a single node and a three-node cluster.
// Heavy: the cluster upgrades need EVE-k devices.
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
			Test: TestThreeNodesUpgrade,
		},
		evetest.TestCase{
			Test: TestTwoNodeHAUpgrade,
		},
		evetest.TestCase{
			Test: TestDeviceAddressesAcrossUpgrade,
		},
		evetest.TestCase{
			Test: TestKubeComponentsUpgradeSingleNode,
		},
		evetest.TestCase{
			Test: TestKubeComponentsUpgradeCluster,
		},
	)
}
