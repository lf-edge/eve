// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package quorum

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/lf-edge/eve/pkg/kube/kube-init/k3s"
)

// TestRunClusterResetTimesOut stands in a k3s that never exits and leaves a
// child behind, and checks that the reset gives up and kills both.
func TestRunClusterResetTimesOut(t *testing.T) {
	dir := t.TempDir()
	childPID := filepath.Join(dir, "child.pid")
	script := filepath.Join(dir, "k3s")
	body := "#!/bin/sh\nsleep 300 &\necho $! > " + childPID + "\nsleep 300\n"
	if err := os.WriteFile(script, []byte(body), 0755); err != nil {
		t.Fatalf("write fake k3s: %v", err)
	}

	origSym, origTimeout := k3s.K3sSymlink, clusterResetTimeout
	k3s.K3sSymlink, clusterResetTimeout = script, 500*time.Millisecond
	t.Cleanup(func() { k3s.K3sSymlink, clusterResetTimeout = origSym, origTimeout })

	start := time.Now()
	err := runClusterReset(context.Background(), &k3s.ClusterStatus{ClusterIP: "10.0.0.1"})
	if err == nil || !strings.Contains(err.Error(), "no exit within") {
		t.Fatalf("runClusterReset = %v, want a timeout error", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("runClusterReset took %v, want it bounded by the timeout", elapsed)
	}

	raw, err := os.ReadFile(childPID)
	if err != nil {
		t.Fatalf("read child pid: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatalf("parse child pid %q: %v", raw, err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for running(pid) {
		if time.Now().After(deadline) {
			t.Fatalf("child %d of the reset is still running", pid)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// TestRunClusterResetClearsStaleFlag stands in a k3s that, like the real
// one, refuses to reset while reset-flag exists, as an attempt cut short
// by a reboot leaves it, and checks that the retry still resets.
func TestRunClusterResetClearsStaleFlag(t *testing.T) {
	dir := t.TempDir()
	dbDir := filepath.Join(dir, "db")
	if err := os.MkdirAll(dbDir, 0700); err != nil {
		t.Fatal(err)
	}
	flag := filepath.Join(dbDir, "reset-flag")
	if err := os.WriteFile(flag, nil, 0600); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(dir, "k3s")
	body := "#!/bin/sh\n[ -e " + flag + " ] && { echo previously reset; exit 1; }\nexit 0\n"
	if err := os.WriteFile(script, []byte(body), 0755); err != nil {
		t.Fatalf("write fake k3s: %v", err)
	}
	origSym, origDB := k3s.K3sSymlink, k3s.ServerDBDir
	k3s.K3sSymlink, k3s.ServerDBDir = script, dbDir
	t.Cleanup(func() { k3s.K3sSymlink, k3s.ServerDBDir = origSym, origDB })

	if err := runClusterReset(context.Background(), &k3s.ClusterStatus{ClusterIP: "10.0.0.1"}); err != nil {
		t.Fatalf("runClusterReset with a stale reset-flag: %v", err)
	}
	if _, err := os.Stat(flag); !os.IsNotExist(err) {
		t.Errorf("reset-flag left in place (err=%v)", err)
	}
}

// running reports whether pid is alive. A zombie counts as dead: nothing
// may reap the orphaned child where the tests run.
func running(pid int) bool {
	raw, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return false
	}
	// The state follows the parenthesised command name.
	fields := strings.Fields(string(raw[strings.LastIndexByte(string(raw), ')')+1:]))
	return len(fields) > 0 && fields[0] != "Z"
}
