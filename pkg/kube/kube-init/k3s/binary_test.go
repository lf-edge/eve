// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package k3s

import (
	"os"
	"strings"
	"testing"
)

// TestShippedK3sVersion checks that the kube container ships the k3s
// binary of K3sVersion where kube-init installs it from.
func TestShippedK3sVersion(t *testing.T) {
	data, err := os.ReadFile("../../Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	var version, installed bool
	for _, line := range strings.Split(string(data), "\n") {
		if line == "ARG K3S_VERSION="+K3sVersion {
			version = true
		}
		if strings.Contains(line, " /out"+ShippedBinaryPath+" ") ||
			strings.HasSuffix(line, " /out"+ShippedBinaryPath) {
			installed = true
		}
	}
	if !version {
		t.Errorf("Dockerfile does not set ARG K3S_VERSION=%s", K3sVersion)
	}
	if !installed {
		t.Errorf("Dockerfile does not install k3s to /out%s", ShippedBinaryPath)
	}
}
