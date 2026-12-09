// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package components

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lf-edge/eve/pkg/pillar/types"
)

func TestKubeVIPConfigMap(t *testing.T) {
	cm, err := kubeVIPConfigMap("eth0", "172.20.20.240/29")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`cidr-global: "172.20.20.240/29"`,
		`interface-global: "eth0"`,
		"name: kubevip",
		"namespace: kube-system",
	} {
		if !strings.Contains(cm, want) {
			t.Errorf("rendered ConfigMap lacks %q:\n%s", want, cm)
		}
	}
	cm, err = kubeVIPConfigMap("eth0", "172.20.20.240/29,172.20.21.0/29")
	if err != nil {
		t.Fatal(err)
	}
	if want := `cidr-global: "172.20.20.240/29,172.20.21.0/29"`; !strings.Contains(cm, want) {
		t.Errorf("rendered ConfigMap lacks %q:\n%s", want, cm)
	}
	for _, tc := range []struct{ iface, cidr string }{
		{"eth 0", "172.20.20.240/29"},
		{"", "172.20.20.240/29"},
		{"eth0", "172.20.20.240"},
		{"eth0", "fd00::/64"},
		{"eth0", "172.20.20.240/29,"},
		{"eth0", "172.20.20.240/29,fd00::/64"},
	} {
		if _, err := kubeVIPConfigMap(tc.iface, tc.cidr); err == nil {
			t.Errorf("kubeVIPConfigMap(%q, %q) accepted invalid input", tc.iface, tc.cidr)
		}
	}
}

func TestReconcileKubeVIP(t *testing.T) {
	var applies [][2]string
	var deletes, restarts int
	var applyErr, deleteErr, restartErr error
	origApply, origDelete, origRestart := kubevipApply, kubevipDelete, kubevipRestart
	t.Cleanup(func() {
		kubevipApply, kubevipDelete, kubevipRestart = origApply, origDelete, origRestart
	})
	kubevipApply = func(_ context.Context, iface, cidr string) error {
		applies = append(applies, [2]string{iface, cidr})
		return applyErr
	}
	kubevipDelete = func(context.Context) error {
		deletes++
		return deleteErr
	}
	kubevipRestart = func(context.Context) error {
		restarts++
		return restartErr
	}

	stateFile := filepath.Join(t.TempDir(), "kubevip-applied")
	lb := func(iface, cidr string) types.EdgeNodeClusterStatus {
		return types.EdgeNodeClusterStatus{
			LBInterfaces: []types.LBInterfaceConfig{{Interface: iface, IPPrefix: cidr}},
		}
	}
	reconcile := func(status types.EdgeNodeClusterStatus, present bool) error {
		return reconcileKubeVIP(context.Background(), status, present, stateFile)
	}
	expect := func(step string, wantApplies, wantDeletes int) {
		t.Helper()
		if len(applies) != wantApplies || deletes != wantDeletes {
			t.Fatalf("%s: %d applies and %d deletes, want %d and %d",
				step, len(applies), deletes, wantApplies, wantDeletes)
		}
	}

	if err := reconcile(lb("eth0", "10.1.1.0/29"), false); err != nil {
		t.Fatal(err)
	}
	expect("status not delivered yet", 0, 0)

	if err := reconcile(types.EdgeNodeClusterStatus{}, true); err != nil {
		t.Fatal(err)
	}
	expect("nothing configured, nothing applied", 0, 0)

	applyErr = errors.New("api server not ready")
	if err := reconcile(lb("eth0", "10.1.1.0/29"), true); err == nil {
		t.Fatal("a failed apply was not reported")
	}
	expect("failed apply", 1, 0)
	applyErr = nil

	if err := reconcile(lb("eth0", "10.1.1.0/29"), true); err != nil {
		t.Fatal(err)
	}
	expect("retried apply", 2, 0)
	if applies[1] != [2]string{"eth0", "10.1.1.0/29"} {
		t.Fatalf("applied with %v", applies[1])
	}

	if err := reconcile(lb("eth0", "10.1.1.0/29"), true); err != nil {
		t.Fatal(err)
	}
	expect("unchanged configuration", 2, 0)
	if restarts != 0 {
		t.Fatalf("%d restarts without a change of the interface", restarts)
	}

	if err := reconcile(lb("eth0", "10.5.5.0/29"), true); err != nil {
		t.Fatal(err)
	}
	expect("changed pool", 3, 0)
	if restarts != 0 {
		t.Fatalf("%d restarts for a change of the pool only", restarts)
	}

	restartErr = errors.New("api server not ready")
	if err := reconcile(lb("eth1", "10.2.2.0/29"), true); err == nil {
		t.Fatal("a failed restart was not reported")
	}
	expect("failed restart", 4, 0)
	restartErr = nil

	if err := reconcile(lb("eth1", "10.2.2.0/29"), true); err != nil {
		t.Fatal(err)
	}
	expect("retried restart", 5, 0)
	if restarts != 2 {
		t.Fatalf("%d restarts for a change of the interface, want 2 (a failed one and its retry)",
			restarts)
	}

	multi := types.EdgeNodeClusterStatus{LBInterfaces: []types.LBInterfaceConfig{
		{Interface: "eth1", IPPrefix: "10.2.2.0/29"},
		{Interface: "eth1", IPPrefix: "10.3.3.0/29"},
		{Interface: "eth2", IPPrefix: "10.4.4.0/29"},
	}}
	if err := reconcile(multi, true); err != nil {
		t.Fatal(err)
	}
	expect("several pools", 6, 0)
	if applies[5] != [2]string{"eth1", "10.2.2.0/29,10.3.3.0/29"} {
		t.Fatalf("applied with %v", applies[5])
	}
	if restarts != 2 {
		t.Fatalf("%d restarts, the interface did not change", restarts)
	}

	unresolved := types.EdgeNodeClusterStatus{LBIPPrefixes: []string{"10.2.2.0/29", "10.3.3.0/29"}}
	if err := reconcile(unresolved, true); err != nil {
		t.Fatal(err)
	}
	expect("configured but not resolved", 6, 0)

	deleteErr = errors.New("api server not ready")
	if err := reconcile(types.EdgeNodeClusterStatus{}, true); err == nil {
		t.Fatal("a failed delete was not reported")
	}
	expect("failed delete", 6, 1)
	deleteErr = nil

	if err := reconcile(types.EdgeNodeClusterStatus{}, true); err != nil {
		t.Fatal(err)
	}
	expect("retried delete", 6, 2)
	if _, err := os.Stat(stateFile); !os.IsNotExist(err) {
		t.Fatalf("state file left behind after delete: %v", err)
	}

	if err := reconcile(types.EdgeNodeClusterStatus{}, true); err != nil {
		t.Fatal(err)
	}
	expect("already removed", 6, 2)
}
