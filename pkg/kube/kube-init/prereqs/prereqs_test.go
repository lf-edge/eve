// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package prereqs

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestScanForDefaultRoute exercises /proc/net/route parsing for the
// "default route present?" question. The pure scanner is testable
// even though the production reader goes through procNetRoute.
func TestScanForDefaultRoute(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want bool
	}{
		{
			name: "default route present (8 fields, dest+mask zero)",
			in: "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\n" +
				"eth0\t00000000\t0102030A\t0003\t0\t0\t0\t00000000\n",
			want: true,
		},
		{
			name: "no default route — only host routes",
			in: "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\n" +
				"eth0\t0010A8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\n",
			want: false,
		},
		{
			name: "fewer than 8 fields per row is skipped",
			in: "Iface\tDestination\n" +
				"eth0\t00000000\n",
			want: false,
		},
		{
			name: "destination zero but mask non-zero is not a default route",
			in: "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\n" +
				"eth0\t00000000\t00000000\t0001\t0\t0\t0\t000000FF\n",
			want: false,
		},
		{
			name: "header-only input",
			in:   "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\n",
			want: false,
		},
		{
			name: "empty input",
			in:   "",
			want: false,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := scanForDefaultRoute(strings.NewReader(c.in))
			if got != c.want {
				t.Errorf("scanForDefaultRoute = %v, want %v", got, c.want)
			}
		})
	}
}

func TestScanForMountpoint(t *testing.T) {
	mounts := "rootfs / rootfs rw 0 0\n" +
		"/dev/sda1 /var/lib ext4 rw,relatime 0 0\n" +
		"tmpfs /run tmpfs rw 0 0\n"
	cases := []struct {
		mountpoint string
		want       bool
	}{
		{"/", true},
		{"/var/lib", true},
		{"/run", true},
		{"/persist", false},
		{"/var", false}, // substring of /var/lib must not match
	}
	for _, c := range cases {
		t.Run(c.mountpoint, func(t *testing.T) {
			got := scanForMountpoint(strings.NewReader(mounts), c.mountpoint)
			if got != c.want {
				t.Errorf("scanForMountpoint(%q) = %v, want %v",
					c.mountpoint, got, c.want)
			}
		})
	}
}

// TestUUIDRegexp covers the validator that gates waitForValidUUID.
// The shell exposed kube-init to a real bug where /bin/hostname
// returned literal "(none)" or the empty string before onboarding
// completed; the regexp must reject all such transient values.
func TestUUIDRegexp(t *testing.T) {
	good := []string{
		"abcdef01-2345-6789-abcd-ef0123456789",
		"ABCDEF01-2345-6789-ABCD-EF0123456789",
		"00000000-0000-0000-0000-000000000000",
	}
	bad := []string{
		"",
		"(none)",
		"abcdef01-2345-6789-abcd-ef012345678",   // one char short
		"abcdef01-2345-6789-abcd-ef01234567890", // one char long
		"abcdef0g-2345-6789-abcd-ef0123456789",  // 'g' is not hex
		"abcdef01 2345 6789 abcd ef0123456789",  // spaces instead of dashes
		"some.host.name",
	}
	for _, in := range good {
		if !uuidRegexp.MatchString(in) {
			t.Errorf("uuidRegexp rejected valid UUID %q", in)
		}
	}
	for _, in := range bad {
		if uuidRegexp.MatchString(in) {
			t.Errorf("uuidRegexp accepted invalid value %q", in)
		}
	}
}

// TestWitnessZvolReserved pins the three-way answer that decides the
// witness's backing store. A missing device node cannot distinguish
// "never reserved" from "not appeared yet", so the marker decides, and
// an unreadable marker must refuse rather than guess: starting the
// witness on the wrong store discards its etcd identity.
func TestWitnessZvolReserved(t *testing.T) {
	dir := t.TempDir()
	orig := witnessZvolMarker
	t.Cleanup(func() { witnessZvolMarker = orig })

	t.Run("absent marker means vault-backed", func(t *testing.T) {
		witnessZvolMarker = filepath.Join(dir, "absent")
		got, err := witnessZvolReserved()
		if err != nil || got {
			t.Errorf("got (%v, %v), want (false, nil)", got, err)
		}
	})

	t.Run("present marker means zvol", func(t *testing.T) {
		marker := filepath.Join(dir, "reserved")
		if err := os.WriteFile(marker, nil, 0644); err != nil {
			t.Fatalf("write marker: %v", err)
		}
		witnessZvolMarker = marker
		got, err := witnessZvolReserved()
		if err != nil || !got {
			t.Errorf("got (%v, %v), want (true, nil)", got, err)
		}
	})

	t.Run("unreadable marker is an error", func(t *testing.T) {
		notADir := filepath.Join(dir, "file")
		if err := os.WriteFile(notADir, nil, 0644); err != nil {
			t.Fatalf("write: %v", err)
		}
		witnessZvolMarker = filepath.Join(notADir, "marker")
		got, err := witnessZvolReserved()
		if err == nil {
			t.Errorf("got (%v, nil), want an error", got)
		}
	})
}

func TestAddrsContain(t *testing.T) {
	cidr := func(s string) net.Addr {
		ip, n, err := net.ParseCIDR(s)
		if err != nil {
			t.Fatal(err)
		}
		return &net.IPNet{IP: ip, Mask: n.Mask}
	}
	// What the witness netns actually holds once NIM has plugged the
	// veth: loopback, the cluster address, and a link-local v6.
	addrs := []net.Addr{
		cidr("127.0.0.1/8"),
		cidr("10.244.244.5/24"),
		cidr("fe80::4c0a:b7ff:fe38:d1c3/64"),
	}
	cases := []struct {
		name  string
		addrs []net.Addr
		ip    string
		want  bool
	}{
		{"witness address held", addrs, "10.244.244.5", true},
		{"the seed's address is not ours", addrs, "10.244.244.2", false},
		{"loopback only, no veth yet", addrs[:1], "10.244.244.5", false},
		{"empty netns", nil, "10.244.244.5", false},
		{"unparsable ip", addrs, "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := addrsContain(c.addrs, c.ip); got != c.want {
				t.Errorf("addrsContain(_, %q) = %v, want %v", c.ip, got, c.want)
			}
		})
	}
}

// fakeProc is one process of a fixture procRoot.
type fakeProc struct {
	comm  string
	state byte
	start uint64
}

// statLine renders p as /proc/<pid>/stat does: the start time is field 22.
func statLine(pid int, p fakeProc) string {
	return fmt.Sprintf("%d (%s) %c 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 %d 0 0\n",
		pid, p.comm, p.state, p.start)
}

// useContainerdFixture points containerdPidFile and procRoot at a fixture:
// the pidfile holds record, or is missing when record is "", and procs are
// the live processes.
func useContainerdFixture(t *testing.T, record string, procs map[int]fakeProc) {
	t.Helper()
	dir := t.TempDir()
	prevProcRoot, prevPidFile := procRoot, containerdPidFile
	t.Cleanup(func() { procRoot, containerdPidFile = prevProcRoot, prevPidFile })
	procRoot = filepath.Join(dir, "proc")
	containerdPidFile = filepath.Join(dir, "containerd-user.pid")
	for pid, p := range procs {
		pidDir := filepath.Join(procRoot, strconv.Itoa(pid))
		if err := os.MkdirAll(pidDir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pidDir, "stat"), []byte(statLine(pid, p)), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if record != "" {
		if err := os.WriteFile(containerdPidFile, []byte(record), 0644); err != nil {
			t.Fatal(err)
		}
	}
}

// k3s's multi-call binary blanks the user containerd's command line, so it
// is the process kube-init recorded: that PID, still a containerd, with the
// recorded start time. With pid: host, a later process given the same PID
// can be another containerd. The watchdog restarts a recorded containerd
// that is gone, but never without a record: it cannot tell then.
func TestContainerdRunningAndExited(t *testing.T) {
	live := fakeProc{comm: "containerd", state: 'S', start: 100}
	for _, tt := range []struct {
		name           string
		record         string
		procs          map[int]fakeProc
		running, exits bool
	}{
		{"live containerd", "4242 100\n", map[int]fakeProc{4242: live}, true, false},
		{"exited", "4242 100\n", map[int]fakeProc{4243: live}, false, true},
		{"zombie", "4242 100\n", map[int]fakeProc{4242: {"containerd", 'Z', 100}}, false, true},
		{"PID reused by another program", "4242 100\n", map[int]fakeProc{4242: {"sleep", 'S', 100}}, false, true},
		{"PID reused by another containerd", "4242 100\n", map[int]fakeProc{4242: {"containerd", 'S', 250}}, false, true},
		{"no pidfile", "", map[int]fakeProc{4242: live}, false, false},
		{"garbled pidfile", "42x 100\n", map[int]fakeProc{42: live}, false, false},
		{"no start time", "4242\n", map[int]fakeProc{4242: live}, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			useContainerdFixture(t, tt.record, tt.procs)
			if got := ContainerdRunning(); got != tt.running {
				t.Errorf("ContainerdRunning() = %v, want %v", got, tt.running)
			}
			if got := ContainerdExited(); got != tt.exits {
				t.Errorf("ContainerdExited() = %v, want %v", got, tt.exits)
			}
		})
	}
}

// StartContainerd launches a containerd only when the recorded one is not
// running: a second one beside a live one would fight it for the same root.
func TestEnsureContainerdLaunchesOnlyWhenNoneRuns(t *testing.T) {
	errLaunch := errors.New("launch failed")
	for _, tt := range []struct {
		name         string
		procs        map[int]fakeProc
		wantLaunches int
		wantErr      error
	}{
		{"running", map[int]fakeProc{4242: {"containerd", 'S', 100}}, 0, nil},
		{"not running", nil, 1, errLaunch},
	} {
		t.Run(tt.name, func(t *testing.T) {
			useContainerdFixture(t, "4242 100\n", tt.procs)
			launches := 0
			err := ensureContainerdLocked(func() (int, error) {
				launches++
				return 0, errLaunch
			})
			if launches != tt.wantLaunches || !errors.Is(err, tt.wantErr) {
				t.Errorf("launches = %d, err = %v; want %d, %v",
					launches, err, tt.wantLaunches, tt.wantErr)
			}
		})
	}
}

// useRealProcs points procRoot at the real /proc, and containerdPidFile and
// containerdSocket into a temporary directory, which it returns.
func useRealProcs(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	prevProcRoot, prevPidFile, prevSocket := procRoot, containerdPidFile, containerdSocket
	prevGrace, prevTimeout := containerdStopGrace, containerdTimeout
	t.Cleanup(func() {
		procRoot, containerdPidFile, containerdSocket = prevProcRoot, prevPidFile, prevSocket
		containerdStopGrace, containerdTimeout = prevGrace, prevTimeout
	})
	procRoot = "/proc"
	containerdPidFile = filepath.Join(dir, "containerd-user.pid")
	containerdSocket = filepath.Join(dir, "containerd.sock")
	containerdStopGrace = 2 * time.Second
	return dir
}

// fakeContainerd is a process standing in for the user containerd.
type fakeContainerd struct {
	pid    int
	exited <-chan syscall.WaitStatus
}

// spawnFakeContainerd starts a shell script named containerd, so its comm is
// "containerd", that blocks opening a FIFO nobody writes, ignoring SIGTERM
// if ignoreTerm. It reaps it, as kube-init does: exited yields its status.
// Safe to call from any goroutine.
func spawnFakeContainerd(t *testing.T, ignoreTerm bool) (fakeContainerd, error) {
	dir, err := os.MkdirTemp(t.TempDir(), "fake")
	if err != nil {
		return fakeContainerd{}, err
	}
	fifo, ready := filepath.Join(dir, "fifo"), filepath.Join(dir, "ready")
	if err := unix.Mkfifo(fifo, 0600); err != nil {
		return fakeContainerd{}, err
	}
	script := "#!/bin/sh\n"
	if ignoreTerm {
		script += "trap '' TERM\n"
	}
	script += ": > " + ready + "\nread -r _ < " + fifo + "\n"
	bin := filepath.Join(dir, containerdBin)
	if err := os.WriteFile(bin, []byte(script), 0755); err != nil {
		return fakeContainerd{}, err
	}
	cmd := exec.Command(bin)
	if err := cmd.Start(); err != nil {
		return fakeContainerd{}, err
	}
	exited := make(chan syscall.WaitStatus, 1)
	go func() {
		_ = cmd.Wait()
		exited <- cmd.ProcessState.Sys().(syscall.WaitStatus)
		close(exited)
	}()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		<-exited
	})
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if _, err := os.Stat(ready); err == nil {
			return fakeContainerd{pid: cmd.Process.Pid, exited: exited}, nil
		}
		if time.Now().After(deadline) {
			return fakeContainerd{}, errors.New("the fake containerd did not start")
		}
	}
}

// startFakeContainerd spawns a fake containerd and records it as kube-init
// does.
func startFakeContainerd(t *testing.T, ignoreTerm bool) fakeContainerd {
	t.Helper()
	fake, err := spawnFakeContainerd(t, ignoreTerm)
	if err != nil {
		t.Fatal(err)
	}
	if err := recordContainerd(fake.pid); err != nil {
		t.Fatal(err)
	}
	return fake
}

// fakeLauncher is a launcher that spawns a fake containerd and creates the
// socket, counting its calls. before, if set, runs first in each call.
func fakeLauncher(t *testing.T, launches *atomic.Int32, before func()) launcher {
	return func() (int, error) {
		launches.Add(1)
		if before != nil {
			before()
		}
		fake, err := spawnFakeContainerd(t, false)
		if err != nil {
			return 0, err
		}
		if err := os.WriteFile(containerdSocket, nil, 0600); err != nil {
			return 0, err
		}
		return fake.pid, nil
	}
}

// waitExit returns the exit status the reaper reports, or fails.
func waitExit(t *testing.T, exited <-chan syscall.WaitStatus) syscall.WaitStatus {
	t.Helper()
	select {
	case ws := <-exited:
		return ws
	case <-time.After(5 * time.Second):
		t.Fatal("the process has not exited")
	}
	return 0
}

// expectAlive fails if the process exits within a short while.
func expectAlive(t *testing.T, what string, exited <-chan syscall.WaitStatus) {
	t.Helper()
	select {
	case ws := <-exited:
		t.Errorf("%s exited: %v", what, ws)
	case <-time.After(200 * time.Millisecond):
	}
}

// stopContainerd runs stopContainerdLocked as the lifecycle functions do.
func stopContainerd(ctx context.Context) error {
	containerdMu.Lock()
	defer containerdMu.Unlock()
	return stopContainerdLocked(ctx)
}

// The pidfile holds the PID and the start time from /proc/<pid>/stat,
// written in one rename: no reader sees half of it, and no temporary file
// is left.
func TestRecordContainerdWritesPIDAndStartTime(t *testing.T) {
	dir := useRealProcs(t)
	fake := startFakeContainerd(t, false)

	_, _, start, err := procStat(fake.pid)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(containerdPidFile)
	if want := fmt.Sprintf("%d %d\n", fake.pid, start); err != nil || string(got) != want {
		t.Errorf("pidfile %q (err %v), want %q", got, err, want)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
		t.Errorf("%s holds %v (err %v), want only the pidfile", dir, entries, err)
	}
	if !ContainerdRunning() {
		t.Error("the recorded fake containerd is not seen as running")
	}
}

// A recorded containerd that honours SIGTERM is stopped with it, so it can
// shut down cleanly, and is then no longer running.
func TestStopContainerdTerminatesTheRecordedPID(t *testing.T) {
	useRealProcs(t)
	fake := startFakeContainerd(t, false)

	if err := stopContainerd(context.Background()); err != nil {
		t.Fatalf("stop: %v", err)
	}

	if ws := waitExit(t, fake.exited); !ws.Signaled() || ws.Signal() != syscall.SIGTERM {
		t.Errorf("exit status %v, want killed by SIGTERM", ws)
	}
	if ContainerdRunning() || ContainerdExited() {
		t.Errorf("after the stop: running %v, exited %v; want neither, the record is gone",
			ContainerdRunning(), ContainerdExited())
	}
}

// A hung containerd that ignores SIGTERM is killed after the grace period.
func TestStopContainerdKillsAfterTheGrace(t *testing.T) {
	useRealProcs(t)
	fake := startFakeContainerd(t, true)
	containerdStopGrace = 300 * time.Millisecond

	if err := stopContainerd(context.Background()); err != nil {
		t.Fatalf("stop: %v", err)
	}

	if ws := waitExit(t, fake.exited); !ws.Signaled() || ws.Signal() != syscall.SIGKILL {
		t.Errorf("exit status %v, want killed by SIGKILL", ws)
	}
}

// A recorded PID now held by another process, another program or a
// containerd started later, must not be signalled.
func TestStopContainerdLeavesAnotherProcessAlone(t *testing.T) {
	t.Run("another program", func(t *testing.T) {
		useRealProcs(t)
		cmd := exec.Command("sleep", "60")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		exited := make(chan syscall.WaitStatus, 1)
		go func() {
			_ = cmd.Wait()
			exited <- cmd.ProcessState.Sys().(syscall.WaitStatus)
		}()
		t.Cleanup(func() { _ = cmd.Process.Kill() })
		if err := recordContainerd(cmd.Process.Pid); err != nil {
			t.Fatal(err)
		}

		if err := stopContainerd(context.Background()); err != nil {
			t.Fatalf("stop: %v", err)
		}
		expectAlive(t, "the process with the reused PID", exited)
	})
	t.Run("a containerd with another start time", func(t *testing.T) {
		useRealProcs(t)
		fake := startFakeContainerd(t, false)
		_, _, start, err := procStat(fake.pid)
		if err != nil {
			t.Fatal(err)
		}
		record := fmt.Sprintf("%d %d\n", fake.pid, start+1)
		if err := os.WriteFile(containerdPidFile, []byte(record), 0644); err != nil {
			t.Fatal(err)
		}
		if ContainerdRunning() {
			t.Error("ContainerdRunning() = true for a start time that does not match")
		}

		if err := stopContainerd(context.Background()); err != nil {
			t.Fatalf("stop: %v", err)
		}
		expectAlive(t, "the containerd with another start time", fake.exited)
	})
}

// A containerd that cannot be recorded would pass for not running and get a
// second one started beside it: it is killed, and not logged as started.
func TestUnrecordedContainerdIsKilledAndNotLogged(t *testing.T) {
	dir := useRealProcs(t)
	containerdPidFile = filepath.Join(dir, "missing", "containerd-user.pid")
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	var spawned fakeContainerd
	launch := func() (int, error) {
		var err error
		spawned, err = spawnFakeContainerd(t, false)
		return spawned.pid, err
	}

	containerdMu.Lock()
	err := launchLocked(launch)
	containerdMu.Unlock()

	if err == nil {
		t.Fatal("launchLocked succeeded without a pidfile")
	}
	if ws := waitExit(t, spawned.exited); !ws.Signaled() || ws.Signal() != syscall.SIGKILL {
		t.Errorf("exit status %v, want killed by SIGKILL", ws)
	}
	if strings.Contains(buf.String(), "started user containerd") {
		t.Errorf("logged as started: %q", buf.String())
	}
}

// The watchdog restarts a containerd that lost its socket. One launched less
// than three socket waits ago may still be reconnecting its shims, so it is
// waited on, not stopped.
func TestRestartContainerdWaitsForAYoungContainerd(t *testing.T) {
	useRealProcs(t)
	containerdTimeout = 10 * time.Second
	fake := startFakeContainerd(t, false)
	if err := os.WriteFile(containerdSocket, nil, 0600); err != nil {
		t.Fatal(err)
	}
	var launches atomic.Int32

	if err := restartContainerd(context.Background(), fakeLauncher(t, &launches, nil)); err != nil {
		t.Fatalf("restart: %v", err)
	}

	if n := launches.Load(); n != 0 {
		t.Errorf("%d launches, want none", n)
	}
	expectAlive(t, "the young containerd", fake.exited)
}

// An older one is hung: it is stopped before the new one starts.
func TestRestartContainerdStopsAnOldContainerdFirst(t *testing.T) {
	useRealProcs(t)
	containerdTimeout = 20 * time.Millisecond
	old := startFakeContainerd(t, false)
	oldRec, ok := readContainerdRecord()
	if !ok {
		t.Fatal("no record")
	}
	time.Sleep(200 * time.Millisecond)
	var launches atomic.Int32
	before := func() {
		if oldRec.alive() {
			t.Error("launched while the old containerd still runs")
		}
	}

	if err := restartContainerd(context.Background(), fakeLauncher(t, &launches, before)); err != nil {
		t.Fatalf("restart: %v", err)
	}

	if n := launches.Load(); n != 1 {
		t.Errorf("%d launches, want 1", n)
	}
	if ws := waitExit(t, old.exited); !ws.Signaled() || ws.Signal() != syscall.SIGTERM {
		t.Errorf("old containerd's exit status %v, want killed by SIGTERM", ws)
	}
	if rec, ok := readContainerdRecord(); !ok || rec == oldRec || !ContainerdRunning() {
		t.Errorf("record %+v (ok %v), want the new containerd's, running", rec, ok)
	}
}

// A recorded containerd that crashed leaves its socket file; the restart
// starts a new one.
func TestRestartContainerdStartsOneThatExited(t *testing.T) {
	useRealProcs(t)
	crashed := startFakeContainerd(t, false)
	if err := unix.Kill(crashed.pid, unix.SIGKILL); err != nil {
		t.Fatal(err)
	}
	waitExit(t, crashed.exited)
	if !ContainerdExited() {
		t.Fatal("ContainerdExited() = false for a recorded containerd that was killed")
	}
	var launches atomic.Int32

	if err := restartContainerd(context.Background(), fakeLauncher(t, &launches, nil)); err != nil {
		t.Fatalf("restart: %v", err)
	}

	if n := launches.Load(); n != 1 || !ContainerdRunning() {
		t.Errorf("%d launches, running %v; want 1, true", n, ContainerdRunning())
	}
}

// The state machine and a leftover watchdog can both start containerd:
// two starts at once launch one.
func TestConcurrentStartsLaunchOnce(t *testing.T) {
	useRealProcs(t)
	var launches atomic.Int32
	launch := fakeLauncher(t, &launches, func() { time.Sleep(100 * time.Millisecond) })

	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = startContainerd(context.Background(), launch)
		}()
	}
	wg.Wait()

	if n := launches.Load(); n != 1 || errs[0] != nil || errs[1] != nil {
		t.Errorf("%d launches, errors %v; want 1 launch, no error", n, errs)
	}
}

// A restart that comes while a start is launching waits for it, and then
// finds that containerd running and young, instead of starting a second.
func TestRestartDuringStartSerializes(t *testing.T) {
	useRealProcs(t)
	containerdTimeout = 10 * time.Second
	var launches atomic.Int32
	launching := make(chan struct{})
	slow := fakeLauncher(t, &launches, func() {
		close(launching)
		time.Sleep(150 * time.Millisecond)
	})

	startErr := make(chan error, 1)
	go func() { startErr <- startContainerd(context.Background(), slow) }()
	<-launching
	restartErr := restartContainerd(context.Background(), fakeLauncher(t, &launches, nil))

	if err := <-startErr; err != nil || restartErr != nil {
		t.Errorf("start: %v, restart: %v; want no error", err, restartErr)
	}
	if n := launches.Load(); n != 1 || !ContainerdRunning() {
		t.Errorf("%d launches, running %v; want 1, true", n, ContainerdRunning())
	}
}
