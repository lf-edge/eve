// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package containerd

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// daemonPid is the pid of the user containerd daemon in the fake /proc.
const daemonPid = 4242

// ctrdMemoryMax is the memory.max of /eve/containerd in the fake cgroup tree.
const ctrdMemoryMax = "419430400\n"

// fakeProcCgroup writes <procRoot>/<daemonPid>/cgroup as the kernel shows it
// under cgroup v2, with the daemon in cgroup.
func fakeProcCgroup(t *testing.T, procRoot string, cgroup string) {
	t.Helper()
	dir := filepath.Join(procRoot, strconv.Itoa(daemonPid))
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	content := "0::" + cgroup + "\n"
	if err := os.WriteFile(filepath.Join(dir, "cgroup"), []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
}

func cgroupTree(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for file, content := range map[string]string{
		"cgroup.controllers":               "0\n",
		"eve-user-apps/cgroup.controllers": "memory\n",
		"eve/containerd/memory.max":        ctrdMemoryMax,
	} {
		path := filepath.Join(root, file)
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// The user containerd daemon is charged to the containerd cgroup beside the
// domains once it has joined the cgroup its configuration names, under the
// memory limit it had there.
func TestJoinUserContainerdCgroup(t *testing.T) {
	root := cgroupTree(t)
	procRoot := t.TempDir()
	fakeProcCgroup(t, procRoot, ctrdConfiguredCgroup)

	if err := joinUserContainerdCgroup(root, procRoot, daemonPid, time.Second); err != nil {
		t.Fatalf("joinUserContainerdCgroup failed: %v", err)
	}
	procs, err := os.ReadFile(filepath.Join(root, "eve-user-apps", "containerd", "cgroup.procs"))
	if err != nil {
		t.Fatalf("the containerd cgroup was not populated: %v", err)
	}
	if string(procs) != strconv.Itoa(daemonPid) {
		t.Fatalf("cgroup.procs = %q, want the daemon's pid", procs)
	}
	limit, err := os.ReadFile(filepath.Join(root, "eve-user-apps", "containerd", "memory.max"))
	if err != nil {
		t.Fatalf("the containerd cgroup got no memory limit: %v", err)
	}
	if string(limit) != ctrdMemoryMax {
		t.Fatalf("memory.max = %q, want %q", limit, ctrdMemoryMax)
	}
	enabled, err := os.ReadFile(filepath.Join(root, "eve-user-apps", "cgroup.subtree_control"))
	if err != nil || string(enabled) != "+memory" {
		t.Fatalf("the memory controller is not enabled for the containerd cgroup: %q, %v", enabled, err)
	}
}

// The daemon joins its configured cgroup on its own shortly after it starts,
// which would undo an earlier move, so the move waits for that to happen.
func TestJoinUserContainerdCgroupWaitsForTheDaemon(t *testing.T) {
	root := cgroupTree(t)
	procRoot := t.TempDir()
	fakeProcCgroup(t, procRoot, "/eve/services/pillar")
	go func() {
		time.Sleep(100 * time.Millisecond)
		fakeProcCgroup(t, procRoot, ctrdConfiguredCgroup)
	}()

	if err := joinUserContainerdCgroup(root, procRoot, daemonPid, 5*time.Second); err != nil {
		t.Fatalf("joinUserContainerdCgroup failed: %v", err)
	}
	procs, err := os.ReadFile(filepath.Join(root, "eve-user-apps", "containerd", "cgroup.procs"))
	if err != nil {
		t.Fatalf("the containerd cgroup was not populated: %v", err)
	}
	if string(procs) != strconv.Itoa(daemonPid) {
		t.Fatalf("cgroup.procs = %q, want the daemon's pid", procs)
	}
}

// A daemon that never shows up in its configured cgroup is left alone, with
// an error for the caller.
func TestJoinUserContainerdCgroupGivesUp(t *testing.T) {
	root := cgroupTree(t)
	procRoot := t.TempDir()
	fakeProcCgroup(t, procRoot, "/eve/services/pillar")

	if err := joinUserContainerdCgroup(root, procRoot, daemonPid, 100*time.Millisecond); err == nil {
		t.Fatal("joinUserContainerdCgroup succeeded although the daemon never joined its cgroup")
	}
	if _, err := os.Stat(filepath.Join(root, "eve-user-apps", "containerd", "cgroup.procs")); !os.IsNotExist(err) {
		t.Fatalf("the daemon was moved anyway: %v", err)
	}
}

// A daemon whose memory limit cannot be carried over stays where it is rather
// than run without one.
func TestJoinUserContainerdCgroupWithoutMemoryLimit(t *testing.T) {
	root := cgroupTree(t)
	if err := os.Remove(filepath.Join(root, ctrdConfiguredCgroup, "memory.max")); err != nil {
		t.Fatal(err)
	}
	procRoot := t.TempDir()
	fakeProcCgroup(t, procRoot, ctrdConfiguredCgroup)

	if err := joinUserContainerdCgroup(root, procRoot, daemonPid, time.Second); err == nil {
		t.Fatal("joinUserContainerdCgroup succeeded without a memory limit for the daemon")
	}
	if _, err := os.Stat(filepath.Join(root, "eve-user-apps", "containerd", "cgroup.procs")); !os.IsNotExist(err) {
		t.Fatalf("the daemon was moved anyway: %v", err)
	}
}

// Without a cgroup v2 tree there is nothing to move to.
func TestJoinUserContainerdCgroupWithoutCgroupTree(t *testing.T) {
	root := t.TempDir()
	procRoot := t.TempDir()
	fakeProcCgroup(t, procRoot, ctrdConfiguredCgroup)

	err := joinUserContainerdCgroup(root, procRoot, daemonPid, time.Second)
	if !errors.Is(err, ErrNoCgroupTree) {
		t.Fatalf("joinUserContainerdCgroup returned %v, want ErrNoCgroupTree", err)
	}
	if _, err := os.Stat(filepath.Join(root, "eve-user-apps")); !os.IsNotExist(err) {
		t.Fatalf("a cgroup was created without a cgroup tree: %v", err)
	}
}
