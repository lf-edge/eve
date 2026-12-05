// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package prereqs

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
)

// fakeProc points procRoot at a directory holding one /proc/<pid>/cmdline
// per entry of cmdlines.
func fakeProc(t *testing.T, cmdlines ...string) {
	t.Helper()
	root := t.TempDir()
	for i, cmdline := range cmdlines {
		dir := filepath.Join(root, string(rune('1'+i)))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "cmdline"), []byte(cmdline), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	saved := procRoot
	procRoot = root
	t.Cleanup(func() { procRoot = saved })
}

// fakeSocket points containerdSocket at a path short enough for a unix
// socket on every platform.
func fakeSocket(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "ctrd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	saved := containerdSocket
	containerdSocket = filepath.Join(dir, "containerd.sock")
	t.Cleanup(func() { containerdSocket = saved })
	return containerdSocket
}

// staleSocket leaves a socket file nobody listens on, as a killed
// containerd does.
func staleSocket(t *testing.T, path string) {
	t.Helper()
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = l.Close()
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("stale socket not left behind: %v", err)
	}
}

func TestContainerdUserRunning(t *testing.T) {
	bin := filepath.Join(containerdBinDir, "containerd")
	tests := []struct {
		name     string
		cmdlines []string
		want     bool
	}{
		{"title rewritten, path padded with blanks", []string{bin + "                    "}, true},
		{"title rewritten, NUL padded", []string{bin + "\x00\x00\x00"}, true},
		{"arguments intact", []string{bin + "\x00-c\x00" + containerdConfigPath + "\x00"}, true},
		{"only EVE's containerd and a shim", []string{
			"/usr/bin/containerd\x00--config\x00/etc/containerd/config.toml\x00",
			bin + "-shim-runc-v2\x00-namespace\x00k8s.io\x00",
		}, false},
		{"no processes", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fakeProc(t, tt.cmdlines...)
			if got := containerdUserRunning(); got != tt.want {
				t.Errorf("containerdUserRunning() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestContainerdAnswers(t *testing.T) {
	path := fakeSocket(t)
	if containerdAnswers() {
		t.Error("answers with no socket file")
	}
	staleSocket(t, path)
	if containerdAnswers() {
		t.Error("answers on a stale socket file")
	}
	_ = os.Remove(path)
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if !containerdAnswers() {
		t.Error("does not answer with a listener")
	}
}

// EnsureContainerd must not start a second containerd while one is
// running, even when it does not answer. Reaching StartContainerd here
// would fail on the runc symlink, so a nil error shows it was not called.
func TestEnsureContainerdLeavesRunningProcess(t *testing.T) {
	staleSocket(t, fakeSocket(t))
	fakeProc(t, filepath.Join(containerdBinDir, "containerd")+"      ")
	if err := EnsureContainerd(context.Background()); err != nil {
		t.Errorf("EnsureContainerd() = %v, want nil without a restart", err)
	}
}

func TestEnsureContainerdAnswering(t *testing.T) {
	l, err := net.Listen("unix", fakeSocket(t))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	fakeProc(t)
	if err := EnsureContainerd(context.Background()); err != nil {
		t.Errorf("EnsureContainerd() = %v, want nil without a restart", err)
	}
}
