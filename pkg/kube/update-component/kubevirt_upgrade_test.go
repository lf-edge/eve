// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"testing"

	corev1 "k8s.io/api/core/v1"
	kvv1 "kubevirt.io/api/core/v1"
)

func TestKubevirtUpgradeAllowed(t *testing.T) {
	steps := []kubevirtUpgradeStep{{from: "v1.7.3", to: "v1.8.4"}}
	cases := []struct {
		name     string
		from, to string
		steps    []kubevirtUpgradeStep
		wantErr  bool
	}{
		{name: "same version", from: "v1.7.3", to: "v1.7.3"},
		{name: "patch up", from: "v1.7.3", to: "v1.7.4"},
		{name: "minor up without a table", from: "v1.7.3", to: "v1.8.4", wantErr: true},
		{name: "validated minor step", from: "v1.7.3", to: "v1.8.4", steps: steps},
		{name: "minor step needs the exact source", from: "v1.7.4", to: "v1.8.4",
			steps: steps, wantErr: true},
		{name: "minor step needs the exact destination", from: "v1.7.3", to: "v1.8.3",
			steps: steps, wantErr: true},
		{name: "two minors up", from: "v1.7.3", to: "v1.9.0", steps: steps, wantErr: true},
		{name: "patch down", from: "v1.8.4", to: "v1.8.3", wantErr: true},
		{name: "minor down", from: "v1.8.4", to: "v1.7.3", steps: steps, wantErr: true},
		{name: "unparsable source", from: "", to: "v1.8.4", wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := kubevirtUpgradeAllowed(tc.from, tc.to, tc.steps)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

// TestValidatedKubevirtSteps keeps the table to what it is for: exact
// pairs that the patch-only rule would refuse.
func TestValidatedKubevirtSteps(t *testing.T) {
	for _, step := range validatedKubevirtSteps {
		if err := kubevirtUpgradeAllowed(step.from, step.to, nil); err == nil {
			t.Errorf("%s -> %s is allowed without the table", step.from, step.to)
		}
		if err := kubevirtUpgradeAllowed(step.from, step.to,
			validatedKubevirtSteps); err != nil {
			t.Errorf("%s -> %s: %v", step.from, step.to, err)
		}
	}
}

// kubevirtStatus returns a KubeVirt CR as virt-operator leaves it once a
// rollout to version is complete.
func kubevirtStatus(version string) *kvv1.KubeVirt {
	return &kvv1.KubeVirt{Status: kvv1.KubeVirtStatus{
		Phase:                   kvv1.KubeVirtPhaseDeployed,
		OperatorVersion:         version,
		TargetKubeVirtVersion:   version,
		ObservedKubeVirtVersion: version,
		TargetDeploymentID:      "id-" + version,
		ObservedDeploymentID:    "id-" + version,
		Conditions: []kvv1.KubeVirtCondition{
			{Type: kvv1.KubeVirtConditionAvailable, Status: corev1.ConditionTrue, Reason: "AllComponentsReady"},
			{Type: kvv1.KubeVirtConditionProgressing, Status: corev1.ConditionFalse, Reason: "AllComponentsReady"},
			{Type: kvv1.KubeVirtConditionDegraded, Status: corev1.ConditionFalse, Reason: "AllComponentsReady"},
		},
	}}
}

func TestKubevirtReady(t *testing.T) {
	updating := func(kv *kvv1.KubeVirt) {
		kv.Status.OperatorVersion = "v1.8.4"
		kv.Status.TargetKubeVirtVersion = "v1.8.4"
		kv.Status.TargetDeploymentID = "id-v1.8.4"
		for i := range kv.Status.Conditions {
			kv.Status.Conditions[i].Reason = "UpdateInProgress"
			kv.Status.Conditions[i].Status = corev1.ConditionTrue
		}
	}
	cases := []struct {
		name    string
		from    string
		edit    func(*kvv1.KubeVirt)
		version string
		wantErr bool
	}{
		{name: "rolled out", from: "v1.8.4", version: "v1.8.4"},
		{name: "old version", from: "v1.7.3", version: "v1.8.4", wantErr: true},
		{name: "rollout under way", from: "v1.7.3", edit: updating, version: "v1.8.4", wantErr: true},
		{name: "old version during rollout", from: "v1.7.3", edit: updating, version: "v1.7.3", wantErr: true},
		{name: "deployment not observed", from: "v1.8.4", version: "v1.8.4", wantErr: true,
			edit: func(kv *kvv1.KubeVirt) { kv.Status.TargetDeploymentID = "id-new" }},
		{name: "degraded", from: "v1.8.4", version: "v1.8.4", wantErr: true,
			edit: func(kv *kvv1.KubeVirt) { kv.Status.Conditions[2].Status = corev1.ConditionTrue }},
		{name: "condition missing", from: "v1.8.4", version: "v1.8.4", wantErr: true,
			edit: func(kv *kvv1.KubeVirt) { kv.Status.Conditions = kv.Status.Conditions[:2] }},
		{name: "deploying", from: "v1.8.4", version: "v1.8.4", wantErr: true,
			edit: func(kv *kvv1.KubeVirt) { kv.Status.Phase = kvv1.KubeVirtPhaseDeploying }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kv := kubevirtStatus(tc.from)
			if tc.edit != nil {
				tc.edit(kv)
			}
			if err := kubevirtReady(kv, tc.version); (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

func TestKubevirtVersion(t *testing.T) {
	kv := kubevirtStatus("v1.7.3")
	kv.Status.OperatorVersion = "v1.8.4"
	if got := kubevirtVersion(kv); got != "v1.7.3" {
		t.Errorf("during rollout: got %s, want the observed v1.7.3", got)
	}
	kv.Status.ObservedKubeVirtVersion = ""
	if got := kubevirtVersion(kv); got != "v1.8.4" {
		t.Errorf("nothing observed: got %s, want the operator v1.8.4", got)
	}
}
