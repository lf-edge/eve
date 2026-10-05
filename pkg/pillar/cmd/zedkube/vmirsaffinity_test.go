// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

//go:build k

package zedkube

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/lf-edge/eve/pkg/pillar/base"
	"github.com/lf-edge/eve/pkg/pillar/hypervisor"
	"github.com/lf-edge/eve/pkg/pillar/types"
	uuid "github.com/satori/go.uuid"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	gomock "go.uber.org/mock/gomock"
	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8sapitypes "k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/fake"
	virtv1 "kubevirt.io/api/core/v1"
	"kubevirt.io/client-go/kubecli"
)

const testNodeName = "this-node"

func mkAppInstanceConfig(displayName string, isDesignated bool, virtMode types.VmMode) types.AppInstanceConfig {
	return types.AppInstanceConfig{
		UUIDandVersion:     types.UUIDandVersion{UUID: uuid.Must(uuid.NewV4())},
		DisplayName:        displayName,
		IsDesignatedNodeID: isDesignated,
		AffinityType:       types.PreferredDuringScheduling,
		FixedResources:     types.VmConfig{VirtualizationMode: virtMode},
	}
}

func vmirsNameFor(aiconfig types.AppInstanceConfig) string {
	return base.GetAppKubeNameWithPurge(aiconfig.DisplayName, aiconfig.UUIDandVersion.UUID,
		aiconfig.PurgeCmd.Counter+aiconfig.LocalPurgeCmd.Counter)
}

// expectAffinityPatch expects a single JSON patch of vmiRsName that sets
// the template affinity to want and nothing else.
func expectAffinityPatch(t *testing.T, mockRS *kubecli.MockReplicaSetInterface,
	vmiRsName string, want *corev1.Affinity) {
	mockRS.EXPECT().Patch(gomock.Any(), vmiRsName, k8sapitypes.JSONPatchType, gomock.Any(),
		metav1.PatchOptions{}).DoAndReturn(
		func(_ context.Context, _ string, _ k8sapitypes.PatchType, data []byte,
			_ metav1.PatchOptions, _ ...string) (*virtv1.VirtualMachineInstanceReplicaSet, error) {
			var ops []struct {
				Op    string           `json:"op"`
				Path  string           `json:"path"`
				Value *corev1.Affinity `json:"value"`
			}
			assert.NoError(t, json.Unmarshal(data, &ops))
			if assert.Len(t, ops, 1) {
				assert.Equal(t, "add", ops[0].Op)
				assert.Equal(t, "/spec/template/spec/affinity", ops[0].Path)
				assert.Equal(t, want, ops[0].Value)
			}
			return &virtv1.VirtualMachineInstanceReplicaSet{}, nil
		})
}

func TestPatchVMIRSAffinity_AlreadyCorrectSkipsUpdate(t *testing.T) {
	log = base.NewSourceLogObject(logrus.StandardLogger(), "test-zedkube", 0)

	aiconfig := mkAppInstanceConfig("app1", true, types.PV)
	name := vmirsNameFor(aiconfig)
	correct := hypervisor.SetKubeAffinity(testNodeName, aiconfig.AffinityType)

	ctrl := gomock.NewController(t)
	mockClient := kubecli.NewMockKubevirtClient(ctrl)
	mockRS := kubecli.NewMockReplicaSetInterface(ctrl)

	mockClient.EXPECT().ReplicaSet(gomock.Any()).Return(mockRS)
	mockRS.EXPECT().Get(gomock.Any(), name, metav1.GetOptions{}).Return(
		&virtv1.VirtualMachineInstanceReplicaSet{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Spec: virtv1.VirtualMachineInstanceReplicaSetSpec{
				Template: &virtv1.VirtualMachineInstanceTemplateSpec{
					Spec: virtv1.VirtualMachineInstanceSpec{Affinity: correct},
				},
			},
		}, nil)
	// No Patch expectation: gomock fails the test if Patch is called.

	patched, err := patchVMIRSAffinity(mockClient, testNodeName, name, aiconfig.AffinityType)
	assert.NoError(t, err)
	assert.False(t, patched)
}

func TestPatchVMIRSAffinity_StaleUpdatesToThisNode(t *testing.T) {
	log = base.NewSourceLogObject(logrus.StandardLogger(), "test-zedkube", 0)

	aiconfig := mkAppInstanceConfig("app2", true, types.PV)
	name := vmirsNameFor(aiconfig)
	stale := hypervisor.SetKubeAffinity("other-node", aiconfig.AffinityType)

	ctrl := gomock.NewController(t)
	mockClient := kubecli.NewMockKubevirtClient(ctrl)
	mockRS := kubecli.NewMockReplicaSetInterface(ctrl)

	mockClient.EXPECT().ReplicaSet(gomock.Any()).Return(mockRS).Times(2)
	mockRS.EXPECT().Get(gomock.Any(), name, metav1.GetOptions{}).Return(
		&virtv1.VirtualMachineInstanceReplicaSet{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Spec: virtv1.VirtualMachineInstanceReplicaSetSpec{
				Template: &virtv1.VirtualMachineInstanceTemplateSpec{
					Spec: virtv1.VirtualMachineInstanceSpec{Affinity: stale},
				},
			},
		}, nil)
	expectAffinityPatch(t, mockRS, name,
		hypervisor.SetKubeAffinity(testNodeName, aiconfig.AffinityType))

	// The join event is the sole trigger and sole authorization for this
	// call: unlike the earlier per-tick design, there is no separate
	// staleness/liveness gate to satisfy here.
	patched, err := patchVMIRSAffinity(mockClient, testNodeName, name, aiconfig.AffinityType)
	assert.NoError(t, err)
	assert.True(t, patched)
}

func TestPatchVMIRSAffinity_NotFoundIsSwallowed(t *testing.T) {
	log = base.NewSourceLogObject(logrus.StandardLogger(), "test-zedkube", 0)

	aiconfig := mkAppInstanceConfig("app3", true, types.PV)
	name := vmirsNameFor(aiconfig)

	ctrl := gomock.NewController(t)
	mockClient := kubecli.NewMockKubevirtClient(ctrl)
	mockRS := kubecli.NewMockReplicaSetInterface(ctrl)

	mockClient.EXPECT().ReplicaSet(gomock.Any()).Return(mockRS)
	mockRS.EXPECT().Get(gomock.Any(), name, metav1.GetOptions{}).Return(nil,
		k8serrors.NewNotFound(schema.GroupResource{Resource: "virtualmachineinstancereplicasets"}, name))
	// No Patch expectation.

	patched, err := patchVMIRSAffinity(mockClient, testNodeName, name, aiconfig.AffinityType)
	assert.NoError(t, err)
	assert.False(t, patched)
}

func TestReconcileVMIRSAffinityWithClient_SkipsWhenStaleNodeStillExists(t *testing.T) {
	log = base.NewSourceLogObject(logrus.StandardLogger(), "test-zedkube", 0)

	aiconfig := mkAppInstanceConfig("app6", true, types.PV)
	name := vmirsNameFor(aiconfig)
	stale := hypervisor.SetKubeAffinity("other-node", aiconfig.AffinityType)

	ctrl := gomock.NewController(t)
	mockClient := kubecli.NewMockKubevirtClient(ctrl)
	mockRS := kubecli.NewMockReplicaSetInterface(ctrl)

	mockClient.EXPECT().ReplicaSet(gomock.Any()).Return(mockRS)
	mockRS.EXPECT().Get(gomock.Any(), name, metav1.GetOptions{}).Return(
		&virtv1.VirtualMachineInstanceReplicaSet{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Spec: virtv1.VirtualMachineInstanceReplicaSetSpec{
				Template: &virtv1.VirtualMachineInstanceTemplateSpec{
					Spec: virtv1.VirtualMachineInstanceSpec{Affinity: stale},
				},
			},
		}, nil)
	// No Update expectation: "other-node" is still a registered Node, so this
	// must read as a live failover in progress, not a permanent
	// reassignment, and the affinity must be left alone. The join event is
	// the only thing authorized to override that.

	nodeClient := fake.NewSimpleClientset(&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: "other-node"}})
	reconcileVMIRSAffinityWithClient(testNodeName, mockClient, nodeClient,
		map[string]interface{}{aiconfig.Key(): aiconfig}, func() {})
}

func TestReconcileVMIRSAffinityWithClient_UpdatesWhenStaleNodeGone(t *testing.T) {
	log = base.NewSourceLogObject(logrus.StandardLogger(), "test-zedkube", 0)

	aiconfig := mkAppInstanceConfig("app7", true, types.PV)
	name := vmirsNameFor(aiconfig)
	stale := hypervisor.SetKubeAffinity("other-node", aiconfig.AffinityType)

	ctrl := gomock.NewController(t)
	mockClient := kubecli.NewMockKubevirtClient(ctrl)
	mockRS := kubecli.NewMockReplicaSetInterface(ctrl)

	mockClient.EXPECT().ReplicaSet(gomock.Any()).Return(mockRS).Times(2)
	mockRS.EXPECT().Get(gomock.Any(), name, metav1.GetOptions{}).Return(
		&virtv1.VirtualMachineInstanceReplicaSet{
			ObjectMeta: metav1.ObjectMeta{Name: name},
			Spec: virtv1.VirtualMachineInstanceReplicaSetSpec{
				Template: &virtv1.VirtualMachineInstanceTemplateSpec{
					Spec: virtv1.VirtualMachineInstanceSpec{Affinity: stale},
				},
			},
		}, nil)
	mockRS.EXPECT().Update(gomock.Any(), gomock.Any(), metav1.UpdateOptions{}).DoAndReturn(
		func(_ context.Context, obj *virtv1.VirtualMachineInstanceReplicaSet, _ metav1.UpdateOptions) (*virtv1.VirtualMachineInstanceReplicaSet, error) {
			assert.Equal(t, hypervisor.SetKubeAffinity(testNodeName, aiconfig.AffinityType), obj.Spec.Template.Spec.Affinity)
			return obj, nil
		})

	// "other-node" is not a registered Node: the mismatch is a permanent
	// reassignment (e.g. hardware replaced), not a peer merely
	// reconnecting, so the patch is expected without any join event.
	reconcileVMIRSAffinityWithClient(testNodeName, mockClient, fake.NewSimpleClientset(),
		map[string]interface{}{aiconfig.Key(): aiconfig}, func() {})
}

func TestReconcileVMIRSAffinityWithClient_SkipsNonDNIDAndNOHYPER(t *testing.T) {
	log = base.NewSourceLogObject(logrus.StandardLogger(), "test-zedkube", 0)

	notDesignated := mkAppInstanceConfig("app8", false, types.PV)
	nohyper := mkAppInstanceConfig("app9", true, types.NOHYPER)

	ctrl := gomock.NewController(t)
	mockClient := kubecli.NewMockKubevirtClient(ctrl)
	// No ReplicaSet() expectation at all: gomock fails the test if it's called.

	wdCalls := 0
	reconcileVMIRSAffinityWithClient(testNodeName, mockClient, fake.NewSimpleClientset(),
		map[string]interface{}{
			notDesignated.Key(): notDesignated,
			nohyper.Key():       nohyper,
		}, func() { wdCalls++ })

	assert.Equal(t, 2, wdCalls)
}
