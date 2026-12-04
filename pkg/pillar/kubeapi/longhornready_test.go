// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

//go:build k

package kubeapi

import (
	"context"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
)

const lhTestNode = "test-node"

func lhDaemonset(name string) *appsv1.DaemonSet {
	return &appsv1.DaemonSet{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "longhorn-system"},
		Spec: appsv1.DaemonSetSpec{
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": name}},
			},
		},
	}
}

func lhPod(dsName string, ready bool) *corev1.Pod {
	phase := corev1.PodRunning
	if !ready {
		phase = corev1.PodPending
	}
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      dsName + "-pod",
			Namespace: "longhorn-system",
			Labels:    map[string]string{"app": dsName},
		},
		Spec: corev1.PodSpec{NodeName: lhTestNode},
		Status: corev1.PodStatus{
			Phase:             phase,
			ContainerStatuses: []corev1.ContainerStatus{{Ready: ready}},
		},
	}
}

// healthyLonghornObjects returns the three daemonsets checkLonghornReady
// expects, each with a Running-and-Ready pod on lhTestNode.
func healthyLonghornObjects() []runtime.Object {
	names := []string{"longhorn-manager", "longhorn-csi-plugin", "engine-image-ei-abcdef12"}
	objs := make([]runtime.Object, 0, len(names)*2)
	for _, n := range names {
		objs = append(objs, lhDaemonset(n), lhPod(n, true))
	}
	return objs
}

// stubLonghornGates satisfies the instance-manager and disk-status gates
// for the tests that exercise the daemonset sweep. Both real gates build
// a Longhorn client from the on-device kubeconfig, which a fake
// clientset cannot supply, so a test that wants to reach a positive
// verdict has to substitute them.
func stubLonghornGates(t *testing.T) {
	savedIM, savedDisk := instanceManagerReady, diskStatusReady
	t.Cleanup(func() {
		instanceManagerReady = savedIM
		diskStatusReady = savedDisk
	})
	instanceManagerReady = func(context.Context, string) error { return nil }
	diskStatusReady = func(context.Context, string) error { return nil }
}

func TestCheckLonghornReadyHealthy(t *testing.T) {
	stubLonghornGates(t)
	client := fake.NewSimpleClientset(healthyLonghornObjects()...)
	if err := checkLonghornReady(client, lhTestNode); err != nil {
		t.Fatalf("expected ready, got %v", err)
	}
}

// A daemonset that is not one of longhorn's own must not gate storage. EVE's
// collect-info leaves a SupportBundle agent daemonset behind in this namespace
// which never becomes ready, and it used to block every volume on the node.
func TestCheckLonghornReadyIgnoresStrayDaemonset(t *testing.T) {
	stubLonghornGates(t)
	objs := healthyLonghornObjects()
	objs = append(objs, lhDaemonset("longhorn-support-bundle-agent"))
	client := fake.NewSimpleClientset(objs...)
	if err := checkLonghornReady(client, lhTestNode); err != nil {
		t.Fatalf("stray daemonset must not gate readiness, got %v", err)
	}
}

func TestCheckLonghornReadyMissingExpectedDaemonset(t *testing.T) {
	objs := []runtime.Object{
		lhDaemonset("longhorn-manager"), lhPod("longhorn-manager", true),
		lhDaemonset("longhorn-csi-plugin"), lhPod("longhorn-csi-plugin", true),
	}
	client := fake.NewSimpleClientset(objs...)
	err := checkLonghornReady(client, lhTestNode)
	if err == nil {
		t.Fatal("expected an error when engine-image is absent")
	}
}

func TestCheckLonghornReadyExpectedDaemonsetNotReady(t *testing.T) {
	names := []string{"longhorn-manager", "longhorn-csi-plugin", "engine-image-ei-abcdef12"}
	var objs []runtime.Object
	for _, n := range names {
		objs = append(objs, lhDaemonset(n), lhPod(n, n != "longhorn-manager"))
	}
	client := fake.NewSimpleClientset(objs...)
	if err := checkLonghornReady(client, lhTestNode); err == nil {
		t.Fatal("expected an error when an expected daemonset pod is not ready")
	}
}

const lhTieBreakerSelectorValue = "false"

// tieBreakerLonghornObjects is a cluster with longhorn-manager kept off
// lhTestNode by the tie-breaker node selector: the node runs the other two
// daemonsets and no longhorn-manager pod.
func tieBreakerLonghornObjects(nodeLabels map[string]string) []runtime.Object {
	manager := lhDaemonset(lhManagerDaemonset)
	manager.Spec.Template.Spec.NodeSelector = map[string]string{
		TieBreakerNodeLbl: lhTieBreakerSelectorValue}
	return []runtime.Object{
		&corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: lhTestNode, Labels: nodeLabels}},
		manager,
		lhDaemonset("longhorn-csi-plugin"), lhPod("longhorn-csi-plugin", true),
		lhDaemonset("engine-image-ei-abcdef12"), lhPod("engine-image-ei-abcdef12", true),
	}
}

// A tie-breaker node never runs longhorn-manager, so it has no instance
// manager and no ready disk either. The check must pass without them, or
// every caller waits out its whole timeout on each boot of that node.
func TestCheckLonghornReadyOnNodeLonghornIsKeptOff(t *testing.T) {
	savedIM, savedDisk := instanceManagerReady, diskStatusReady
	t.Cleanup(func() { instanceManagerReady, diskStatusReady = savedIM, savedDisk })
	gate := func(context.Context, string) error {
		t.Error("a Longhorn gate ran on a node Longhorn is kept off")
		return nil
	}
	instanceManagerReady, diskStatusReady = gate, gate

	client := fake.NewSimpleClientset(tieBreakerLonghornObjects(
		map[string]string{TieBreakerNodeLbl: TieBreakerNodeSet})...)
	if err := checkLonghornReady(client, lhTestNode); err != nil {
		t.Fatalf("expected ready on a tie-breaker node, got %v", err)
	}
	runs, err := longhornRunsOnNode(context.Background(), client, lhTestNode)
	if err != nil || runs {
		t.Fatalf("longhornRunsOnNode = %v, %v; want false, nil", runs, err)
	}
}

// A node that does not carry the selector's label yet has just joined and is
// about to be labelled: it still waits for longhorn-manager.
func TestCheckLonghornReadyWaitsOnUnlabelledNode(t *testing.T) {
	stubLonghornGates(t)
	client := fake.NewSimpleClientset(tieBreakerLonghornObjects(nil)...)
	if err := checkLonghornReady(client, lhTestNode); err == nil {
		t.Fatal("expected an error while longhorn-manager is missing on an unlabelled node")
	}
	runs, err := longhornRunsOnNode(context.Background(), client, lhTestNode)
	if err != nil || !runs {
		t.Fatalf("longhornRunsOnNode = %v, %v; want true, nil", runs, err)
	}
}

// A node the selector matches is an ordinary Longhorn node.
func TestCheckLonghornReadyWaitsOnSelectedNode(t *testing.T) {
	stubLonghornGates(t)
	objs := tieBreakerLonghornObjects(map[string]string{
		TieBreakerNodeLbl: lhTieBreakerSelectorValue})
	client := fake.NewSimpleClientset(objs...)
	if err := checkLonghornReady(client, lhTestNode); err == nil {
		t.Fatal("expected an error while longhorn-manager is missing on a selected node")
	}
	client = fake.NewSimpleClientset(append(objs, lhPod(lhManagerDaemonset, true))...)
	if err := checkLonghornReady(client, lhTestNode); err != nil {
		t.Fatalf("expected ready once longhorn-manager runs, got %v", err)
	}
}
