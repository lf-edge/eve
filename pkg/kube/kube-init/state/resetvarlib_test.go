// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package state

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// seedVarLib creates files, relative to root, with their directories.
func seedVarLib(t *testing.T, root string, files []string) {
	t.Helper()
	for _, f := range files {
		p := filepath.Join(root, f)
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			t.Fatalf("mkdir %s: %v", filepath.Dir(p), err)
		}
		if err := os.WriteFile(p, []byte("x"), 0644); err != nil {
			t.Fatalf("seed %s: %v", p, err)
		}
	}
}

// checkOnlyKeptLeft fails unless root holds exactly varLibResetKeep and
// the k3s binary is still in place.
func checkOnlyKeptLeft(t *testing.T, root string) {
	t.Helper()
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatalf("read reset dir: %v", err)
	}
	var left []string
	for _, e := range entries {
		left = append(left, e.Name())
	}
	slices.Sort(left)
	want := slices.Clone(varLibResetKeep)
	slices.Sort(want)
	if !slices.Equal(left, want) {
		t.Errorf("entries left = %v, want %v", left, want)
	}
	if _, err := os.Stat(filepath.Join(root, "k3s/bin/k3s")); err != nil {
		t.Errorf("k3s binary must survive the reset: %v", err)
	}
}

// keptFiles holds one file in each varLibResetKeep entry.
var keptFiles = []string{
	"k3s/bin/k3s",
	"lost+found/.keep",
	filepath.Base(string(ConvertToSingleNode)),
}

// TestResetVarLibKeepsOnlyBinaryAndMarker seeds /var/lib as a cluster
// member leaves it and checks that only the k3s binary, lost+found and
// the convert marker survive.
func TestResetVarLibKeepsOnlyBinaryAndMarker(t *testing.T) {
	root := t.TempDir()
	seedVarLib(t, root, append(slices.Clone(keptFiles),
		filepath.Base(string(AllComponentsInitialized)),
		filepath.Base(string(LonghornInitialized)),
		"applied-kube-version",
		"k3s-node-password",
		"rancher/k3s/cluster-identity",
		"rancher/k3s/server/db/etcd/member/snap/db",
		"rancher/k3s/server/tls/server-ca.crt",
		"rancher/k3s/agent/client-kubelet.crt",
		"kubelet/cpu_manager_state",
		"cni/bin/multus",
	))
	if err := os.Symlink("k3s/bin/k3s", filepath.Join(root, "k3s-link")); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	if err := resetVarLibIn(root); err != nil {
		t.Fatalf("resetVarLibIn: %v", err)
	}
	checkOnlyKeptLeft(t, root)
}

// TestResetVarLibRepeatable covers a reset cut short by a power loss:
// the next boot runs it again over a partly emptied tree, which still
// holds some entries to remove next to the kept ones. The kept set must
// survive that run and a further one.
func TestResetVarLibRepeatable(t *testing.T) {
	root := t.TempDir()
	seedVarLib(t, root, append(slices.Clone(keptFiles),
		"rancher/k3s/server/tls/server-ca.crt",
		"kubelet/cpu_manager_state",
		"applied-kube-version",
	))
	for i := 0; i < 2; i++ {
		if err := resetVarLibIn(root); err != nil {
			t.Fatalf("reset run %d: %v", i+1, err)
		}
		checkOnlyKeptLeft(t, root)
	}
}

// TestResetVarLibMissingDir: /var/lib is mounted before the reset runs,
// so a missing directory is an error, not a no-op.
func TestResetVarLibMissingDir(t *testing.T) {
	if err := resetVarLibIn(filepath.Join(t.TempDir(), "nope")); err == nil {
		t.Error("missing dir must be an error")
	}
}
