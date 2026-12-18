// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package cluster_test

import (
	"testing"

	"github.com/lf-edge/eve/evetest"
)

// TestNodeClusterSuite is the top-level entry point for the functional cluster
// tests. It reuses the evetest harness (Adam controller, SDN, broker) across
// the subtests for efficiency. All subtests pin the device to the Kubevirt
// hypervisor (aka eve-k). Tests that inject faults or stress failure
// handling live in TestNodeClusterResilienceSuite.
//
// The single-node subtests run before the three-node ones. The three-node
// subtests that share device requirements and network model run back to back
// so that evetest can reuse the provisioned devices; TestClusterVMApp needs
// its own device requirements (no vCPU caps) and therefore runs after them.
// The 2-node HA tests, which request their own two-device topology, run in
// TestTwoNodeHAClusterSuite.
//
// Test parameters
// ---------------
//   - TPM (bool) via evetest.TPMParameter(). The suite passes the same
//     TPM choice to all subtests.
func TestNodeClusterSuite(test *testing.T) {
	evetest.Init(test, evetest.WithTags(evetest.TagHeavyTest))
	defer evetest.Close()

	// Define configurable parameters available for the test suite.
	evetest.DefineTestParameters(
		evetest.TPMParameter(),
	)

	evetest.RunTestSuite(
		evetest.TestCase{
			Test: TestSingleNodeCluster,
		},
		evetest.TestCase{
			Test: TestAppInstancePurge,
		},
		evetest.TestCase{
			Test: TestThreeNodesCluster,
		},
		evetest.TestCase{
			// Runs right after TestThreeNodesCluster, whose devices it reuses.
			Test: TestThreeNodesPortScan,
		},
		evetest.TestCase{
			// Its default NUM_NODES=3 device requirements and network model
			// match TestThreeNodesCluster's exactly, letting evetest reuse the
			// same already-provisioned devices.
			Test: TestMgmtProxy,
		},
		evetest.TestCase{
			Test: TestTieBreakerCluster,
		},
		evetest.TestCase{
			Test: TestClusterToSingleConversion,
		},
		evetest.TestCase{
			Test: TestClusterVMApp,
		},
	)
}

// TestTwoNodeHAClusterSuite is the entry point for the 2-node HA cluster
// tests: the seed and non-seed devices plus the witness. It requests its own
// two-device, SeparateClusterPort topology, distinct from the three-device one
// of TestNodeClusterSuite, and is a suite of its own to keep the suites short
// enough to run in parallel. TestClusterDeletedWhileJoining is lighter than
// TestTwoNodeHACluster (no apps, default per-node resources), so its devices
// are not reused from it.
//
// Test parameters
// ---------------
//   - TPM (bool) via evetest.TPMParameter(). The suite passes the same
//     TPM choice to all subtests.
func TestTwoNodeHAClusterSuite(test *testing.T) {
	evetest.Init(test, evetest.WithTags(evetest.TagHeavyTest))
	defer evetest.Close()

	// Define configurable parameters available for the test suite.
	evetest.DefineTestParameters(
		evetest.TPMParameter(),
	)

	evetest.RunTestSuite(
		evetest.TestCase{
			Test: TestTwoNodeHACluster,
		},
		evetest.TestCase{
			Test: TestClusterDeletedWhileJoining,
		},
	)
}

// TestNativeKubeSuite is the entry point for the tests of an eve-k cluster
// that runs with native Kubernetes orchestration, where workloads are applied
// directly to the cluster alongside the ones scheduled through the EVE API. It
// is separate from TestNodeClusterSuite to keep that suite's run time down. It
// reuses the evetest harness (Adam controller, SDN, broker) across the
// subtests for efficiency. All subtests pin the device to the Kubevirt
// hypervisor (aka eve-k).
//
// All subtests use a single-node cluster. TestKubeServiceNetworking and
// TestNativeKubeAppNetworking share device requirements and network model, so
// the framework can reuse a device between them. TestKubeLoadBalancerNetworking
// needs its own cluster configuration (a kube-vip address pool) and a network
// model with a restricted DHCP range.
//
// TestNativeKubeAppNetworking runs last. It removes an EVE app whose image is
// also used by its native pods, and this leaves that image without its content
// in the containerd of the cluster, so the pods of a test that follows on the
// same device cannot start.
//
// Test parameters
// ---------------
//   - TPM (bool) via evetest.TPMParameter(). The suite passes the same
//     TPM choice to all subtests.
func TestNativeKubeSuite(test *testing.T) {
	evetest.Init(test, evetest.WithTags(evetest.TagHeavyTest))
	defer evetest.Close()

	// Define configurable parameters available for the test suite.
	evetest.DefineTestParameters(
		evetest.TPMParameter(),
	)

	evetest.RunTestSuite(
		evetest.TestCase{
			Test: TestKubeServiceNetworking,
			Variants: []evetest.TestVariant{
				{
					Name: "TestKubeServiceNetworkingWithoutFlowLogging",
					Parameters: []evetest.TestParameterValue{
						{Key: kubeSvcFlowLoggingKey, Value: false},
					},
				},
				{
					Name: "TestKubeServiceNetworkingWithFlowLogging",
					Parameters: []evetest.TestParameterValue{
						{Key: kubeSvcFlowLoggingKey, Value: true},
					},
				},
			},
		},
		evetest.TestCase{
			Test: TestKubeLoadBalancerNetworking,
			Variants: []evetest.TestVariant{
				{
					Name: "TestKubeLoadBalancerNetworkingWithoutFlowLogging",
					Parameters: []evetest.TestParameterValue{
						{Key: kubeSvcFlowLoggingKey, Value: false},
					},
				},
				{
					Name: "TestKubeLoadBalancerNetworkingWithFlowLogging",
					Parameters: []evetest.TestParameterValue{
						{Key: kubeSvcFlowLoggingKey, Value: true},
					},
				},
			},
		},
		evetest.TestCase{
			Test: TestNativeKubeAppNetworking,
		},
	)
}

// TestNodeClusterResilienceSuite is the entry point for the cluster tests that
// inject faults or stress failure handling, as opposed to the functional tests
// in TestNodeClusterSuite. It reuses the evetest harness (Adam controller,
// SDN, broker) across the subtests for efficiency. All subtests pin the device
// to the Kubevirt hypervisor (aka eve-k).
//
// The single-node subtest runs first, then the three-node ones from the least
// to the most disruptive. TestVMAppPurgeDuringFailover builds its cluster from
// scratch rather than resetting the device config, and TestClusterPVCRedownload
// power-cycles every node and cuts off the datastore, so they go last.
//
// Test parameters
// ---------------
//   - TPM (bool) via evetest.TPMParameter(). The suite passes the same
//     TPM choice to all subtests.
func TestNodeClusterResilienceSuite(test *testing.T) {
	evetest.Init(test, evetest.WithTags(evetest.TagHeavyTest))
	defer evetest.Close()

	// Define configurable parameters available for the test suite.
	evetest.DefineTestParameters(
		evetest.TPMParameter(),
	)

	evetest.RunTestSuite(
		evetest.TestCase{
			Test: TestVMIRSStrandedReplicasRecovery,
		},
		evetest.TestCase{
			Test: TestDNIDandBackupDNID,
		},
		evetest.TestCase{
			// Same device requirements and network model as
			// TestDNIDandBackupDNID, and like it powers one node off.
			Test: TestClusterPVCGCDeletesOnlyOrphans,
		},
		evetest.TestCase{
			Test: TestVMAppPurgeDuringFailover,
		},
		evetest.TestCase{
			Test: TestClusterPVCRedownload,
		},
	)
}
