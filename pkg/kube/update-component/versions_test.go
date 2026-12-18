// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestContainerEnv(t *testing.T) {
	containers := []corev1.Container{
		{Name: "a"},
		{Name: "b", Env: []corev1.EnvVar{{Name: "KUBEVIRT_VERSION", Value: "v1.8.4"}}},
	}
	if got := containerEnv(containers, "KUBEVIRT_VERSION"); got != "v1.8.4" {
		t.Errorf("got %q, want v1.8.4", got)
	}
	if got := containerEnv(containers, "OPERATOR_VERSION"); got != "" {
		t.Errorf("unset env: got %q, want empty", got)
	}
}

func TestMultusReady(t *testing.T) {
	ds := func(image string, gen, observed int64, desired, updated, ready int32) *appsv1.DaemonSet {
		return &appsv1.DaemonSet{
			ObjectMeta: metav1.ObjectMeta{Name: "kube-multus-ds", Generation: gen},
			Spec: appsv1.DaemonSetSpec{Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{
				Containers: []corev1.Container{{Image: image}},
			}}},
			Status: appsv1.DaemonSetStatus{ObservedGeneration: observed,
				DesiredNumberScheduled: desired, UpdatedNumberScheduled: updated, NumberReady: ready},
		}
	}
	const img = "ghcr.io/k8snetworkplumbingwg/multus-cni:v3.9.3"
	tests := []struct {
		name    string
		ds      *appsv1.DaemonSet
		wantErr bool
	}{
		{"ready", ds(img, 2, 2, 3, 3, 3), false},
		{"other version", ds("ghcr.io/k8snetworkplumbingwg/multus-cni:v4.0.0", 2, 2, 3, 3, 3), true},
		{"spec not observed yet", ds(img, 3, 2, 3, 3, 3), true},
		{"pods on the old spec", ds(img, 2, 2, 3, 1, 3), true},
		{"pod not ready", ds(img, 2, 2, 3, 3, 2), true},
		{"no tag", ds("multus-cni", 2, 2, 3, 3, 3), true},
	}
	for _, tc := range tests {
		if err := multusReady(tc.ds, "v3.9.3"); (err != nil) != tc.wantErr {
			t.Errorf("%s: err = %v, wantErr %v", tc.name, err, tc.wantErr)
		}
	}
	if _, err := multusVersion(&appsv1.DaemonSet{}); err == nil {
		t.Error("no containers: want an error, not a panic")
	}
}
