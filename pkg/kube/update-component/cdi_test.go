// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"testing"
)

// TestCDIOperatorManifest: the shipped manifest of a version is applied
// as is; only a version the kube container does not ship is downloaded.
func TestCDIOperatorManifest(t *testing.T) {
	dir := t.TempDir()
	orig := cdiOperatorPathFmt
	cdiOperatorPathFmt = filepath.Join(dir, "cdi-operator-%s.yaml")
	t.Cleanup(func() { cdiOperatorPathFmt = orig })
	shipped := filepath.Join(dir, "cdi-operator-v1.66.1.yaml")
	if err := os.WriteFile(shipped, []byte("---\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if got := cdiOperatorManifest("v1.66.1"); got != shipped {
		t.Errorf("shipped version: got %s, want %s", got, shipped)
	}
	want := "https://github.com/kubevirt/containerized-data-importer/releases/download/v1.67.0/cdi-operator.yaml"
	if got := cdiOperatorManifest("v1.67.0"); got != want {
		t.Errorf("other version: got %s, want %s", got, want)
	}
}
