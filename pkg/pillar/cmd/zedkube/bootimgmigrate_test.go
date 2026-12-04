// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

//go:build k

package zedkube

import (
	"errors"
	"os"
	"testing"

	"github.com/lf-edge/eve/pkg/pillar/base"
	"github.com/sirupsen/logrus"
	gomock "go.uber.org/mock/gomock"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	virtv1 "kubevirt.io/api/core/v1"
	"kubevirt.io/client-go/kubecli"
)

func TestMain(m *testing.M) {
	l := logrus.New()
	l.SetLevel(logrus.DebugLevel)
	log = base.NewSourceLogObject(l, "test", 0)
	os.Exit(m.Run())
}

// --- helpers -----------------------------------------------------------------

const (
	testNode = "node-a"
	testNS   = "eve-kube-app"
)

// vmirsPreferred builds a VMIRS with the standard EVE preferred-scheduling
// node affinity and a KernelBoot container image.
func vmirsPreferred(nodeName, image string) virtv1.VirtualMachineInstanceReplicaSet {
	return virtv1.VirtualMachineInstanceReplicaSet{
		ObjectMeta: metav1.ObjectMeta{Name: "vmirs-" + nodeName},
		Spec: virtv1.VirtualMachineInstanceReplicaSetSpec{
			Template: &virtv1.VirtualMachineInstanceTemplateSpec{
				Spec: virtv1.VirtualMachineInstanceSpec{
					Affinity: &corev1.Affinity{
						NodeAffinity: &corev1.NodeAffinity{
							PreferredDuringSchedulingIgnoredDuringExecution: []corev1.PreferredSchedulingTerm{
								{
									Preference: corev1.NodeSelectorTerm{
										MatchExpressions: []corev1.NodeSelectorRequirement{
											{Key: "kubernetes.io/hostname", Values: []string{nodeName}},
										},
									},
								},
							},
						},
					},
					Domain: virtv1.DomainSpec{
						Firmware: &virtv1.Firmware{
							KernelBoot: &virtv1.KernelBoot{
								Container: &virtv1.KernelBootContainer{Image: image},
							},
						},
					},
				},
			},
		},
	}
}

// vmirsRequired builds a VMIRS with required-scheduling node affinity.
func vmirsRequired(nodeName, image string) virtv1.VirtualMachineInstanceReplicaSet {
	return virtv1.VirtualMachineInstanceReplicaSet{
		ObjectMeta: metav1.ObjectMeta{Name: "vmirs-req-" + nodeName},
		Spec: virtv1.VirtualMachineInstanceReplicaSetSpec{
			Template: &virtv1.VirtualMachineInstanceTemplateSpec{
				Spec: virtv1.VirtualMachineInstanceSpec{
					Affinity: &corev1.Affinity{
						NodeAffinity: &corev1.NodeAffinity{
							RequiredDuringSchedulingIgnoredDuringExecution: &corev1.NodeSelector{
								NodeSelectorTerms: []corev1.NodeSelectorTerm{
									{
										MatchExpressions: []corev1.NodeSelectorRequirement{
											{Key: "kubernetes.io/hostname", Values: []string{nodeName}},
										},
									},
								},
							},
						},
					},
					Domain: virtv1.DomainSpec{
						Firmware: &virtv1.Firmware{
							KernelBoot: &virtv1.KernelBoot{
								Container: &virtv1.KernelBootContainer{Image: image},
							},
						},
					},
				},
			},
		},
	}
}

func mockClientWithRS(ctrl *gomock.Controller, ns string) (*kubecli.MockKubevirtClient, *kubecli.MockReplicaSetInterface) {
	mc := kubecli.NewMockKubevirtClient(ctrl)
	mrs := kubecli.NewMockReplicaSetInterface(ctrl)
	mc.EXPECT().ReplicaSet(ns).Return(mrs).AnyTimes()
	return mc, mrs
}

// expectVMIList wires VirtualMachineInstance(ns) and a single List returning the
// given VMIs. migrateLocalVMIRSBootImages lists VMIs (to replace stale ones)
// whenever at least one VMIRS is scheduled to this node.
func expectVMIList(ctrl *gomock.Controller, mc *kubecli.MockKubevirtClient, ns string,
	items []virtv1.VirtualMachineInstance) *kubecli.MockVirtualMachineInstanceInterface {
	mvmi := kubecli.NewMockVirtualMachineInstanceInterface(ctrl)
	mc.EXPECT().VirtualMachineInstance(ns).Return(mvmi).AnyTimes()
	mvmi.EXPECT().List(gomock.Any(), metav1.ListOptions{}).Return(
		&virtv1.VirtualMachineInstanceList{Items: items}, nil)
	return mvmi
}

// vmiOwnedBy builds a VMI owned by vmirsName, running on testNode, with a
// KernelBoot container image. Where the VMI runs is what marks its VMIRS
// as this node's, so every local fixture needs one.
func vmiOwnedBy(name, vmirsName, image string) virtv1.VirtualMachineInstance {
	return vmiOwnedByOn(name, vmirsName, testNode, image)
}

// vmiOwnedByOn is vmiOwnedBy with the node spelled out.
func vmiOwnedByOn(name, vmirsName, nodeName, image string) virtv1.VirtualMachineInstance {
	return virtv1.VirtualMachineInstance{
		ObjectMeta: metav1.ObjectMeta{
			Name:            name,
			Namespace:       testNS,
			OwnerReferences: []metav1.OwnerReference{{Name: vmirsName}},
		},
		Status: virtv1.VirtualMachineInstanceStatus{NodeName: nodeName},
		Spec: virtv1.VirtualMachineInstanceSpec{
			Domain: virtv1.DomainSpec{
				Firmware: &virtv1.Firmware{
					KernelBoot: &virtv1.KernelBoot{
						Container: &virtv1.KernelBootContainer{Image: image},
					},
				},
			},
		},
	}
}

// --- vmirsScheduledHere ------------------------------------------------------

func TestVMIRSScheduledHere_ByPlacement(t *testing.T) {
	vmis := []virtv1.VirtualMachineInstance{
		vmiOwnedByOn("vmi-a", "vmirs-a", testNode, extBootImgLatest),
		vmiOwnedByOn("vmi-b", "vmirs-b", "other-node", extBootImgLatest),
	}
	got := vmirsScheduledHere(vmis, testNode)
	if _, ok := got["vmirs-a"]; !ok {
		t.Error("vmirs-a runs here and was not claimed")
	}
	if _, ok := got["vmirs-b"]; ok {
		t.Error("vmirs-b runs elsewhere and was claimed")
	}
}

// A label-placed app names no node in its affinity, which is the case
// that made reading affinity useless for ownership.
func TestVMIRSScheduledHere_IgnoresAffinity(t *testing.T) {
	vmi := vmiOwnedByOn("vmi-a", "vmirs-a", testNode, extBootImgLatest)
	vmi.Spec.Affinity = nil
	got := vmirsScheduledHere([]virtv1.VirtualMachineInstance{vmi}, testNode)
	if _, ok := got["vmirs-a"]; !ok {
		t.Error("a VMI with no affinity at all still runs here")
	}
}

func TestVMIRSScheduledHere_UnscheduledVMI(t *testing.T) {
	vmi := vmiOwnedByOn("vmi-a", "vmirs-a", "", extBootImgLatest)
	if got := vmirsScheduledHere([]virtv1.VirtualMachineInstance{vmi}, testNode); len(got) != 0 {
		t.Errorf("got %v, want nothing claimed for an unscheduled VMI", got)
	}
}

func TestVMIRSScheduledHere_NoOwner(t *testing.T) {
	vmi := vmiOwnedByOn("vmi-a", "vmirs-a", testNode, extBootImgLatest)
	vmi.OwnerReferences = nil
	if got := vmirsScheduledHere([]virtv1.VirtualMachineInstance{vmi}, testNode); len(got) != 0 {
		t.Errorf("got %v, want nothing claimed for an unowned VMI", got)
	}
}

func TestKubeVirtCondAvailable_True(t *testing.T) {
	ctrl := gomock.NewController(t)
	mc := kubecli.NewMockKubevirtClient(ctrl)
	mkv := kubecli.NewMockKubeVirtInterface(ctrl)
	mc.EXPECT().KubeVirt("kubevirt").Return(mkv)
	mkv.EXPECT().Get(gomock.Any(), "kubevirt", metav1.GetOptions{}).Return(&virtv1.KubeVirt{
		Status: virtv1.KubeVirtStatus{
			Conditions: []virtv1.KubeVirtCondition{
				{Type: virtv1.KubeVirtConditionAvailable, Status: corev1.ConditionTrue},
			},
		},
	}, nil)
	if !kubeVirtCondAvailable(mc) {
		t.Fatal("expected true")
	}
}

func TestKubeVirtCondAvailable_ConditionFalse(t *testing.T) {
	ctrl := gomock.NewController(t)
	mc := kubecli.NewMockKubevirtClient(ctrl)
	mkv := kubecli.NewMockKubeVirtInterface(ctrl)
	mc.EXPECT().KubeVirt("kubevirt").Return(mkv)
	mkv.EXPECT().Get(gomock.Any(), "kubevirt", metav1.GetOptions{}).Return(&virtv1.KubeVirt{
		Status: virtv1.KubeVirtStatus{
			Conditions: []virtv1.KubeVirtCondition{
				{Type: virtv1.KubeVirtConditionAvailable, Status: corev1.ConditionFalse},
			},
		},
	}, nil)
	if kubeVirtCondAvailable(mc) {
		t.Fatal("expected false")
	}
}

func TestKubeVirtCondAvailable_GetError(t *testing.T) {
	ctrl := gomock.NewController(t)
	mc := kubecli.NewMockKubevirtClient(ctrl)
	mkv := kubecli.NewMockKubeVirtInterface(ctrl)
	mc.EXPECT().KubeVirt("kubevirt").Return(mkv)
	mkv.EXPECT().Get(gomock.Any(), "kubevirt", metav1.GetOptions{}).Return(nil, errors.New("not found"))
	if kubeVirtCondAvailable(mc) {
		t.Fatal("expected false on Get error")
	}
}

// --- migrateLocalVMIRSBootImages ---------------------------------------------

func TestMigrateLocalVMIRS_AlreadyLatest(t *testing.T) {
	ctrl := gomock.NewController(t)
	mc, mrs := mockClientWithRS(ctrl, testNS)
	v := vmirsPreferred(testNode, extBootImgLatest)
	mrs.EXPECT().List(gomock.Any(), metav1.ListOptions{}).Return(
		&virtv1.VirtualMachineInstanceReplicaSetList{Items: []virtv1.VirtualMachineInstanceReplicaSet{v}}, nil)
	// No Patch expectation — gomock fails on unexpected calls.
	expectVMIList(ctrl, mc, testNS, []virtv1.VirtualMachineInstance{
		vmiOwnedBy("vmi-1", v.Name, extBootImgLatest)})
	done, err := migrateLocalVMIRSBootImages(testNode, testNS, mc)
	if err != nil || !done {
		t.Fatalf("got done=%v err=%v, want done=true err=nil", done, err)
	}
}

func TestMigrateLocalVMIRS_ScheduledElsewhere(t *testing.T) {
	ctrl := gomock.NewController(t)
	mc, mrs := mockClientWithRS(ctrl, testNS)
	v := vmirsPreferred("other-node", "docker.io/lfedge/eve-external-boot-image:1.2.3")
	mrs.EXPECT().List(gomock.Any(), metav1.ListOptions{}).Return(
		&virtv1.VirtualMachineInstanceReplicaSetList{Items: []virtv1.VirtualMachineInstanceReplicaSet{v}}, nil)
	// The VMI runs on the other node, so this VMIRS is that node's to migrate:
	// no Patch and no delete here.
	expectVMIList(ctrl, mc, testNS, []virtv1.VirtualMachineInstance{
		vmiOwnedByOn("vmi-1", v.Name, "other-node", "docker.io/lfedge/eve-external-boot-image:1.2.3")})
	done, err := migrateLocalVMIRSBootImages(testNode, testNS, mc)
	if err != nil || !done {
		t.Fatalf("got done=%v err=%v, want done=true err=nil", done, err)
	}
}

// TestMigrateLocalVMIRS_UnscheduledIsPatched covers a VMIRS whose VMI runs on
// no node, e.g. pending mid-failover when the migration runs: no node claims
// it by placement, so each patches its template, or it would keep the
// versioned tag once every node is Done.
func TestMigrateLocalVMIRS_UnscheduledIsPatched(t *testing.T) {
	ctrl := gomock.NewController(t)
	mc, mrs := mockClientWithRS(ctrl, testNS)
	v := vmirsPreferred("other-node", "docker.io/lfedge/eve-external-boot-image:1.2.3")
	mrs.EXPECT().List(gomock.Any(), metav1.ListOptions{}).Return(
		&virtv1.VirtualMachineInstanceReplicaSetList{Items: []virtv1.VirtualMachineInstanceReplicaSet{v}}, nil)
	mrs.EXPECT().Patch(gomock.Any(), v.Name, gomock.Any(), gomock.Any(), gomock.Any()).Return(&v, nil)
	expectVMIList(ctrl, mc, testNS, []virtv1.VirtualMachineInstance{
		vmiOwnedByOn("vmi-1", v.Name, "", "docker.io/lfedge/eve-external-boot-image:1.2.3")})
	done, err := migrateLocalVMIRSBootImages(testNode, testNS, mc)
	if err != nil || !done {
		t.Fatalf("got done=%v err=%v, want done=true err=nil", done, err)
	}
}

func TestMigrateLocalVMIRS_NoKernelBoot(t *testing.T) {
	ctrl := gomock.NewController(t)
	mc, mrs := mockClientWithRS(ctrl, testNS)
	v := virtv1.VirtualMachineInstanceReplicaSet{
		ObjectMeta: metav1.ObjectMeta{Name: "vmirs-no-kb"},
		Spec: virtv1.VirtualMachineInstanceReplicaSetSpec{
			Template: &virtv1.VirtualMachineInstanceTemplateSpec{
				Spec: virtv1.VirtualMachineInstanceSpec{
					Affinity: &corev1.Affinity{
						NodeAffinity: &corev1.NodeAffinity{
							PreferredDuringSchedulingIgnoredDuringExecution: []corev1.PreferredSchedulingTerm{
								{Preference: corev1.NodeSelectorTerm{MatchExpressions: []corev1.NodeSelectorRequirement{
									{Key: "kubernetes.io/hostname", Values: []string{testNode}},
								}}},
							},
						},
					},
					Domain: virtv1.DomainSpec{}, // no Firmware/KernelBoot
				},
			},
		},
	}
	mrs.EXPECT().List(gomock.Any(), metav1.ListOptions{}).Return(
		&virtv1.VirtualMachineInstanceReplicaSetList{Items: []virtv1.VirtualMachineInstanceReplicaSet{v}}, nil)
	expectVMIList(ctrl, mc, testNS, []virtv1.VirtualMachineInstance{
		vmiOwnedBy("vmi-1", v.Name, extBootImgLatest)})
	done, err := migrateLocalVMIRSBootImages(testNode, testNS, mc)
	if err != nil || !done {
		t.Fatalf("got done=%v err=%v, want done=true err=nil", done, err)
	}
}

func TestMigrateLocalVMIRS_Success(t *testing.T) {
	ctrl := gomock.NewController(t)
	mc, mrs := mockClientWithRS(ctrl, testNS)
	v := vmirsPreferred(testNode, "docker.io/lfedge/eve-external-boot-image:1.2.3")
	mrs.EXPECT().List(gomock.Any(), metav1.ListOptions{}).Return(
		&virtv1.VirtualMachineInstanceReplicaSetList{Items: []virtv1.VirtualMachineInstanceReplicaSet{v}}, nil)
	mrs.EXPECT().Patch(gomock.Any(), v.Name, gomock.Any(), gomock.Any(), gomock.Any()).Return(&v, nil)
	// The VMI is already on :latest, so the stale sweep has nothing to do and
	// this stays a test of the template patch.
	expectVMIList(ctrl, mc, testNS, []virtv1.VirtualMachineInstance{
		vmiOwnedBy("vmi-1", v.Name, extBootImgLatest)})
	done, err := migrateLocalVMIRSBootImages(testNode, testNS, mc)
	if err != nil || !done {
		t.Fatalf("got done=%v err=%v, want done=true err=nil", done, err)
	}
}

func TestMigrateLocalVMIRS_RequiredAffinitySuccess(t *testing.T) {
	ctrl := gomock.NewController(t)
	mc, mrs := mockClientWithRS(ctrl, testNS)
	v := vmirsRequired(testNode, "docker.io/lfedge/eve-external-boot-image:1.2.3")
	mrs.EXPECT().List(gomock.Any(), metav1.ListOptions{}).Return(
		&virtv1.VirtualMachineInstanceReplicaSetList{Items: []virtv1.VirtualMachineInstanceReplicaSet{v}}, nil)
	mrs.EXPECT().Patch(gomock.Any(), v.Name, gomock.Any(), gomock.Any(), gomock.Any()).Return(&v, nil)
	// The VMI is already on :latest, so the stale sweep has nothing to do and
	// this stays a test of the template patch.
	expectVMIList(ctrl, mc, testNS, []virtv1.VirtualMachineInstance{
		vmiOwnedBy("vmi-1", v.Name, extBootImgLatest)})
	done, err := migrateLocalVMIRSBootImages(testNode, testNS, mc)
	if err != nil || !done {
		t.Fatalf("got done=%v err=%v, want done=true err=nil", done, err)
	}
}

func TestMigrateLocalVMIRS_PatchFails(t *testing.T) {
	ctrl := gomock.NewController(t)
	mc, mrs := mockClientWithRS(ctrl, testNS)
	v := vmirsPreferred(testNode, "docker.io/lfedge/eve-external-boot-image:1.2.3")
	mrs.EXPECT().List(gomock.Any(), metav1.ListOptions{}).Return(
		&virtv1.VirtualMachineInstanceReplicaSetList{Items: []virtv1.VirtualMachineInstanceReplicaSet{v}}, nil)
	mrs.EXPECT().Patch(gomock.Any(), v.Name, gomock.Any(), gomock.Any(), gomock.Any()).Return(nil, errors.New("conflict"))
	// Stale-VMI sweep still runs after a failed patch; no stale VMIs here.
	expectVMIList(ctrl, mc, testNS, []virtv1.VirtualMachineInstance{
		vmiOwnedBy("vmi-1", v.Name, extBootImgLatest)})
	done, err := migrateLocalVMIRSBootImages(testNode, testNS, mc)
	if err != nil || done {
		t.Fatalf("got done=%v err=%v, want done=false err=nil", done, err)
	}
}

func TestMigrateLocalVMIRS_ListError(t *testing.T) {
	ctrl := gomock.NewController(t)
	mc, mrs := mockClientWithRS(ctrl, testNS)
	mrs.EXPECT().List(gomock.Any(), metav1.ListOptions{}).Return(nil, errors.New("api unavailable"))
	_, err := migrateLocalVMIRSBootImages(testNode, testNS, mc)
	if err == nil {
		t.Fatal("expected error from List failure")
	}
}

// --- deleteStaleBootImgVMIs (via migrateLocalVMIRSBootImages) ----------------

// A VMIRS template already migrated to :latest, but one of its VMIs still runs a
// versioned tag (patching the template does not roll existing VMIs). The stale
// VMI must be force-deleted so the ReplicaSet recreates it, and migration must
// not report done until then.
func TestMigrateLocalVMIRS_DeletesStaleVMI(t *testing.T) {
	ctrl := gomock.NewController(t)
	mc, mrs := mockClientWithRS(ctrl, testNS)
	v := vmirsPreferred(testNode, extBootImgLatest)
	mrs.EXPECT().List(gomock.Any(), metav1.ListOptions{}).Return(
		&virtv1.VirtualMachineInstanceReplicaSetList{Items: []virtv1.VirtualMachineInstanceReplicaSet{v}}, nil)
	// No Patch — template is already :latest.

	stale := vmiOwnedBy("vmi-old", v.Name, "docker.io/lfedge/eve-external-boot-image:1.2.3")
	mvmi := expectVMIList(ctrl, mc, testNS, []virtv1.VirtualMachineInstance{stale})
	// TryFastDeleteVmi: Get, then clear-finalizers Update, then Delete.
	mvmi.EXPECT().Get(gomock.Any(), "vmi-old", metav1.GetOptions{}).Return(&stale, nil)
	mvmi.EXPECT().Update(gomock.Any(), gomock.Any(), metav1.UpdateOptions{}).Return(&stale, nil)
	mvmi.EXPECT().Delete(gomock.Any(), "vmi-old", gomock.Any()).Return(nil)

	done, err := migrateLocalVMIRSBootImages(testNode, testNS, mc)
	if err != nil || done {
		t.Fatalf("got done=%v err=%v, want done=false err=nil", done, err)
	}
}

// A VMI already recreated from the migrated template (:latest) must be left
// alone, and migration reports done.
func TestMigrateLocalVMIRS_LeavesMigratedVMI(t *testing.T) {
	ctrl := gomock.NewController(t)
	mc, mrs := mockClientWithRS(ctrl, testNS)
	v := vmirsPreferred(testNode, extBootImgLatest)
	mrs.EXPECT().List(gomock.Any(), metav1.ListOptions{}).Return(
		&virtv1.VirtualMachineInstanceReplicaSetList{Items: []virtv1.VirtualMachineInstanceReplicaSet{v}}, nil)
	fresh := vmiOwnedBy("vmi-new", v.Name, extBootImgLatest)
	// List returns only a :latest VMI; no Get/Update/Delete expected.
	expectVMIList(ctrl, mc, testNS, []virtv1.VirtualMachineInstance{fresh})

	done, err := migrateLocalVMIRSBootImages(testNode, testNS, mc)
	if err != nil || !done {
		t.Fatalf("got done=%v err=%v, want done=true err=nil", done, err)
	}
}

// A stale VMI owned by a VMIRS on another node must not be touched.
func TestMigrateLocalVMIRS_IgnoresForeignVMI(t *testing.T) {
	ctrl := gomock.NewController(t)
	mc, mrs := mockClientWithRS(ctrl, testNS)
	v := vmirsPreferred(testNode, extBootImgLatest)
	mrs.EXPECT().List(gomock.Any(), metav1.ListOptions{}).Return(
		&virtv1.VirtualMachineInstanceReplicaSetList{Items: []virtv1.VirtualMachineInstanceReplicaSet{v}}, nil)
	// Stale VMI, but running on the other node, so it is that node's to delete.
	foreign := vmiOwnedByOn("vmi-foreign", "vmirs-other-node", "other-node",
		"docker.io/lfedge/eve-external-boot-image:1.2.3")
	expectVMIList(ctrl, mc, testNS, []virtv1.VirtualMachineInstance{foreign})

	done, err := migrateLocalVMIRSBootImages(testNode, testNS, mc)
	if err != nil || !done {
		t.Fatalf("got done=%v err=%v, want done=true err=nil", done, err)
	}
}

// A VMI list failure surfaces as an error so the caller retries.
func TestMigrateLocalVMIRS_VMIListError(t *testing.T) {
	ctrl := gomock.NewController(t)
	mc, mrs := mockClientWithRS(ctrl, testNS)
	v := vmirsPreferred(testNode, extBootImgLatest)
	mrs.EXPECT().List(gomock.Any(), metav1.ListOptions{}).Return(
		&virtv1.VirtualMachineInstanceReplicaSetList{Items: []virtv1.VirtualMachineInstanceReplicaSet{v}}, nil)
	mvmi := kubecli.NewMockVirtualMachineInstanceInterface(ctrl)
	mc.EXPECT().VirtualMachineInstance(testNS).Return(mvmi).AnyTimes()
	mvmi.EXPECT().List(gomock.Any(), metav1.ListOptions{}).Return(nil, errors.New("api unavailable"))

	_, err := migrateLocalVMIRSBootImages(testNode, testNS, mc)
	if err == nil {
		t.Fatal("expected error from VMI List failure")
	}
}

// --- bootImgMigrator.step ----------------------------------------------------

// kvClientAlwaysFalse returns a mock KubevirtClient whose KubeVirt.Get reports
// Available=False, keeping the migrator in WaitReady.
func kvClientAlwaysFalse(ctrl *gomock.Controller) kubecli.KubevirtClient {
	mc := kubecli.NewMockKubevirtClient(ctrl)
	mkv := kubecli.NewMockKubeVirtInterface(ctrl)
	mc.EXPECT().KubeVirt("kubevirt").Return(mkv).AnyTimes()
	mkv.EXPECT().Get(gomock.Any(), "kubevirt", metav1.GetOptions{}).Return(&virtv1.KubeVirt{}, nil).AnyTimes()
	return mc
}

func TestBootImgMigratorStep_WaitReadyNeitherReady(t *testing.T) {
	ctrl := gomock.NewController(t)
	// extBootImgLatestPresent() will return false (no real containerd socket in tests).
	// kubeVirtCondAvailable returns false.
	m := bootImgMigrator{}
	m.step(testNode, testNS, kvClientAlwaysFalse(ctrl))
	if m.state != bootImgStateWaitReady {
		t.Fatalf("state=%v, want WaitReady", m.state)
	}
}

func TestBootImgMigratorStep_WaitReadyKubeVirtNotReady(t *testing.T) {
	ctrl := gomock.NewController(t)
	// Simulate image already confirmed ready from a prior tick.
	m := bootImgMigrator{imageReady: true}
	m.step(testNode, testNS, kvClientAlwaysFalse(ctrl))
	if m.state != bootImgStateWaitReady {
		t.Fatalf("state=%v, want WaitReady", m.state)
	}
}

func TestBootImgMigratorStep_EmptyNodeNameStaysWaitReady(t *testing.T) {
	ctrl := gomock.NewController(t)
	// nodeName unknown (EdgeNodeInfo not yet received): must not advance, even
	// with image already confirmed ready, or it would latch to Done having
	// skipped every VMIRS. No KubeVirt/ReplicaSet calls are expected.
	mc := kubecli.NewMockKubevirtClient(ctrl)
	m := bootImgMigrator{imageReady: true}
	m.step("", testNS, mc)
	if m.state != bootImgStateWaitReady {
		t.Fatalf("state=%v, want WaitReady", m.state)
	}
}

func TestBootImgMigratorStep_WaitReadyBothReady_CollapsesToDone(t *testing.T) {
	ctrl := gomock.NewController(t)
	// When both readiness conditions are met, step() collapses
	// WaitReady → Migrate → Done in a single tick (empty VMIRS list, nothing to
	// patch) rather than spending a tick per transition. This keeps the window
	// where the descheduler could reschedule an app onto this node before the
	// VMIRS is patched as small as possible.
	mc := kubecli.NewMockKubevirtClient(ctrl)
	mkv := kubecli.NewMockKubeVirtInterface(ctrl)
	mrs := kubecli.NewMockReplicaSetInterface(ctrl)
	mc.EXPECT().KubeVirt("kubevirt").Return(mkv).AnyTimes()
	mkv.EXPECT().Get(gomock.Any(), "kubevirt", metav1.GetOptions{}).Return(&virtv1.KubeVirt{
		Status: virtv1.KubeVirtStatus{Conditions: []virtv1.KubeVirtCondition{
			{Type: virtv1.KubeVirtConditionAvailable, Status: corev1.ConditionTrue},
		}},
	}, nil).AnyTimes()
	mc.EXPECT().ReplicaSet(testNS).Return(mrs).AnyTimes()
	mrs.EXPECT().List(gomock.Any(), metav1.ListOptions{}).Return(
		&virtv1.VirtualMachineInstanceReplicaSetList{}, nil)
	expectVMIList(ctrl, mc, testNS, nil)

	m := bootImgMigrator{imageReady: true}
	m.step(testNode, testNS, mc)
	if m.state != bootImgStateDone {
		t.Fatalf("state=%v, want Done", m.state)
	}
}

func TestBootImgMigratorStep_MigrateNothingToDo(t *testing.T) {
	ctrl := gomock.NewController(t)
	mc, mrs := mockClientWithRS(ctrl, testNS)
	mrs.EXPECT().List(gomock.Any(), metav1.ListOptions{}).Return(
		&virtv1.VirtualMachineInstanceReplicaSetList{}, nil)
	expectVMIList(ctrl, mc, testNS, nil)

	m := bootImgMigrator{state: bootImgStateMigrate}
	m.step(testNode, testNS, mc)
	if m.state != bootImgStateDone {
		t.Fatalf("state=%v, want Done", m.state)
	}
}

func TestBootImgMigratorStep_MigratePatchFails_StaysMigrate(t *testing.T) {
	ctrl := gomock.NewController(t)
	mc, mrs := mockClientWithRS(ctrl, testNS)
	v := vmirsPreferred(testNode, "docker.io/lfedge/eve-external-boot-image:1.2.3")
	mrs.EXPECT().List(gomock.Any(), metav1.ListOptions{}).Return(
		&virtv1.VirtualMachineInstanceReplicaSetList{Items: []virtv1.VirtualMachineInstanceReplicaSet{v}}, nil)
	mrs.EXPECT().Patch(gomock.Any(), v.Name, gomock.Any(), gomock.Any(), gomock.Any()).Return(nil, errors.New("conflict"))
	expectVMIList(ctrl, mc, testNS, []virtv1.VirtualMachineInstance{
		vmiOwnedBy("vmi-1", v.Name, extBootImgLatest)})

	m := bootImgMigrator{state: bootImgStateMigrate}
	m.step(testNode, testNS, mc)
	if m.state != bootImgStateMigrate {
		t.Fatalf("state=%v, want Migrate", m.state)
	}
}

func TestBootImgMigratorStep_DoneIsNoop(t *testing.T) {
	// No mock expectations — any unexpected call fails the test.
	ctrl := gomock.NewController(t)
	mc := kubecli.NewMockKubevirtClient(ctrl)
	m := bootImgMigrator{state: bootImgStateDone}
	m.step(testNode, testNS, mc)
	if m.state != bootImgStateDone {
		t.Fatalf("state=%v, want Done", m.state)
	}
}
