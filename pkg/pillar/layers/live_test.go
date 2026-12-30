// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package layers

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// startVM runs a real QEMU without a guest on the volumes, the way EVE names
// its drives. What these tests check is what QEMU does with the images.
func startVM(t *testing.T, volumes ...string) VM {
	t.Helper()
	const qemu = "qemu-system-x86_64"
	if _, err := exec.LookPath(qemu); err != nil {
		t.Skipf("%s is needed: %v", qemu, err)
	}
	// A unix socket path has to be short.
	dir, err := os.MkdirTemp("", "vm")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	vm := VM{Socket: filepath.Join(dir, "qmp")}
	args := []string{"-machine", "none", "-nodefaults", "-display", "none", "-qmp", "unix:" + vm.Socket + ",server=on,wait=off"}
	for i, volume := range volumes {
		top := Top(volume)
		args = append(args, "-drive", fmt.Sprintf("file=%s,format=%s,if=none,id=drive-virtio-disk%d", top, format(top), i))
	}
	cmd := exec.Command(qemu, args...)
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	for start := time.Now(); !vm.Runs(); time.Sleep(50 * time.Millisecond) {
		if time.Since(start) > 10*time.Second {
			t.Fatal("QEMU does not listen")
		}
	}
	return vm
}

// guestWrite fills block n of the disk with the letter through the VM.
func guestWrite(t *testing.T, vm VM, disk, n int, letter byte) {
	t.Helper()
	// The flush is for content, which reads the files behind the VM's back.
	for _, command := range []string{fmt.Sprintf("write -P %d %d %d", letter, n*block, block), "flush"} {
		line := fmt.Sprintf("qemu-io drive-virtio-disk%d %q", disk, command)
		if err := vm.run("human-monitor-command", map[string]string{"command-line": line}, nil); err != nil {
			t.Fatal(err)
		}
	}
}

func expectContent(t *testing.T, volume, want string) {
	t.Helper()
	if got := content(t, volume); got != want {
		t.Fatalf("%s holds %q, not %q", filepath.Base(volume), got, want)
	}
}

func quit(t *testing.T, vm VM) {
	t.Helper()
	_ = vm.run("quit", nil, nil)
	for start := time.Now(); vm.Runs(); time.Sleep(50 * time.Millisecond) {
		if time.Since(start) > 10*time.Second {
			t.Fatal("QEMU does not quit")
		}
	}
}

func top(t *testing.T, vm VM, file string) string {
	t.Helper()
	_, files, err := vm.drive(file)
	if err != nil || len(files) == 0 {
		t.Fatalf("no drive with %s: %v", file, err)
	}
	return files[0]
}

func TestSnapshotOfARunningVMAndItsDeletion(t *testing.T) {
	raw, qcow2 := newImage(t, "raw"), newImage(t, "qcow2")
	write(t, raw, 0, 'a')
	write(t, qcow2, 0, 'a')
	vm := startVM(t, raw, qcow2)

	var layers []string
	for _, volume := range []string{raw, qcow2} {
		layers = append(layers, create(t, volume, "one"))
	}
	// Until the switch the VM writes below the snapshot that is being taken.
	guestWrite(t, vm, 0, 1, 'b')
	if err := Switch(testLog, vm, layers); err != nil {
		t.Fatal(err)
	}
	for disk, layer := range layers {
		if got := top(t, vm, layer); got != layer {
			t.Fatalf("disk %d writes to %s", disk, got)
		}
		guestWrite(t, vm, disk, 2, 'c')
	}
	expectContent(t, raw, "abc.")
	expectContent(t, qcow2, "a.c.")

	for _, layer := range layers {
		if err := Delete(testLog, layer, &vm); err != nil {
			t.Fatal(err)
		}
	}
	if got := files(t, raw) + ", " + files(t, qcow2); got != "base.raw, base.qcow2" {
		t.Fatalf("files after the deletion: %s", got)
	}
	if VolumePath(raw) != raw {
		t.Fatalf("the raw volume is still %s", VolumePath(raw))
	}
	var status struct {
		Running bool `json:"running"`
	}
	if err := vm.run("query-status", nil, &status); err != nil || !status.Running {
		t.Fatalf("the VM does not run after the merges: %v", err)
	}
	guestWrite(t, vm, 0, 3, 'd')
	expectContent(t, raw, "abcd")
	quit(t, vm)
	expectContent(t, raw, "abcd")
	expectContent(t, qcow2, "a.c.")
}

func TestDeletionOfAnOlderSnapshotOfARunningVM(t *testing.T) {
	volume := newImage(t, "raw")
	write(t, volume, 0, 'a')
	vm := startVM(t, volume)
	var layers []string
	for n, id := range []string{"one", "two"} {
		layer := create(t, volume, id)
		if err := Switch(testLog, vm, []string{layer}); err != nil {
			t.Fatal(err)
		}
		guestWrite(t, vm, 0, n+1, byte('b'+n))
		layers = append(layers, layer)
	}

	if err := Delete(testLog, layers[0], &vm); err != nil {
		t.Fatal(err)
	}
	if got := files(t, volume); got != "base.raw two.qcow2" {
		t.Fatalf("files after the deletion: %s", got)
	}
	expectContent(t, volume, "abc.")
	quit(t, vm)
	// Snapshot two is what the guest had written when it was taken.
	if err := Rollback(testLog, layers[1]); err != nil {
		t.Fatal(err)
	}
	expectContent(t, volume, "ab..")
}

func TestDeletionOfALayerTheVMNeverUsed(t *testing.T) {
	volume := newImage(t, "raw")
	write(t, volume, 0, 'a')
	vm := startVM(t, volume)
	layer := create(t, volume, "one")

	if err := Delete(testLog, layer, &vm); err != nil {
		t.Fatal(err)
	}
	if got := files(t, volume); got != "base.raw" || VolumePath(volume) != volume {
		t.Fatalf("files after the deletion: %s, volume %s", got, VolumePath(volume))
	}
	guestWrite(t, vm, 0, 1, 'b')
	quit(t, vm)
	expectContent(t, volume, "ab..")
}

func TestMergeThatTakesTooLongLeavesTheVMAsItWas(t *testing.T) {
	volume := newImage(t, "qcow2")
	vm := startVM(t, volume)
	layer := create(t, volume, "one")
	if err := Switch(testLog, vm, []string{layer}); err != nil {
		t.Fatal(err)
	}
	guestWrite(t, vm, 0, 0, 'a')

	limit := MergeTimeout
	MergeTimeout = -time.Second
	err := Delete(testLog, layer, &vm)
	MergeTimeout = limit
	if err == nil {
		t.Fatal("a merge past its limit counted as done")
	}
	if got := top(t, vm, layer); got != layer {
		t.Fatalf("the VM writes to %s after the failed merge", got)
	}
	guestWrite(t, vm, 0, 1, 'b')
	// The job of the failed merge must not be in the way of the next one.
	if err := Delete(testLog, layer, &vm); err != nil {
		t.Fatal(err)
	}
	expectContent(t, volume, "ab..")
}

// Whether an app runs is asked of its QEMU: a socket that takes a connection.
func TestVMRunsIfItsSocketTakesAConnection(t *testing.T) {
	vm := VM{Socket: filepath.Join(t.TempDir(), "qmp")}
	if vm.Runs() {
		t.Fatal("a VM without a socket runs")
	}
	listener, err := net.Listen("unix", vm.Socket)
	if err != nil {
		t.Fatal(err)
	}
	if !vm.Runs() {
		t.Fatal("a VM that listens does not run")
	}
	// QEMU was killed: the socket file is left behind.
	listener.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = listener.Close()
	if vm.Runs() {
		t.Fatal("a VM that nobody listens for runs")
	}
}

// fakeQEMU answers QMP like a QEMU that merges the layer its guest writes
// to. It is for what a real QEMU does not do on request: fail.
type fakeQEMU struct {
	sync.Mutex
	layer, below string
	// fail has, per command, which of its calls fails, -1 for all. The
	// command takes effect all the same: it is the answer that is lost.
	fail map[string]int
	// jobError is what the job ends with
	jobError string
	calls    map[string]int
	log      []string
	job      string
	pivoted  bool
	// endsLate makes the job outlast the wait for its end: it ends, and
	// switches the VM, when the cancel arrives.
	endsLate, ending bool
	// dieOn is the command at which the VM is gone
	dieOn string
	die   func()
}

func (q *fakeQEMU) answer(execute string) (interface{}, error) {
	q.Lock()
	defer q.Unlock()
	q.calls[execute]++
	q.log = append(q.log, execute)
	if execute == q.dieOn {
		q.die()
		return nil, errors.New("gone")
	}
	switch execute {
	case "block-commit":
		if q.job != "" {
			return nil, errors.New("the job ID is in use")
		}
		q.job = "ready"
	case "block-job-complete":
		if q.endsLate {
			q.ending = true
			break
		}
		q.job, q.pivoted = "concluded", q.jobError == ""
	case "block-job-cancel":
		if q.ending {
			q.job, q.pivoted, q.ending = "concluded", true, false
			return nil, errors.New("the job has ended")
		}
		if q.job != "ready" {
			return nil, errors.New("no job to cancel")
		}
		q.job = "concluded"
	case "job-dismiss":
		q.job = ""
	}
	if q.fail[execute] == -1 || q.fail[execute] == q.calls[execute] {
		return nil, errors.New("no " + execute)
	}
	switch execute {
	case "query-block":
		image := map[string]interface{}{"filename": q.below}
		if !q.pivoted {
			image = map[string]interface{}{"filename": q.layer, "backing-image": image}
		}
		return []interface{}{map[string]interface{}{
			"device": "drive-virtio-disk0", "inserted": map[string]interface{}{"image": image}}}, nil
	case "query-jobs":
		if q.job == "" {
			return []qmpJob{}, nil
		}
		job := qmpJob{ID: "merge-drive-virtio-disk0", Status: q.job}
		if q.job == "concluded" {
			job.Error = q.jobError
		}
		return []qmpJob{job}, nil
	case "query-status":
		return map[string]bool{"running": true}, nil
	}
	return struct{}{}, nil
}

func (q *fakeQEMU) made(command string) int {
	q.Lock()
	defer q.Unlock()
	return q.calls[command]
}

// startFakeQEMU returns a volume with a layer that the guest of a fake QEMU
// writes to.
// QEMU serves one session on its socket and lets one more wait. A third
// connect, with domainmgr on the socket at that moment, is refused.
func TestCommandWaitsForABusySocket(t *testing.T) {
	dir := t.TempDir()
	vm := VM{Socket: filepath.Join(dir, "qmp")}
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Close(fd) })
	if err := syscall.Bind(fd, &syscall.SockaddrUnix{Name: vm.Socket}); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Listen(fd, 0); err != nil {
		t.Fatal(err)
	}
	waiting, err := net.Dial("unix", vm.Socket)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := net.Dial("unix", vm.Socket); !errors.Is(err, syscall.EAGAIN) {
		t.Fatalf("the socket is not busy: %v", err)
	}
	go func() {
		// The session that was on the socket ends.
		time.Sleep(300 * time.Millisecond)
		_ = waiting.Close()
		for {
			nfd, _, err := syscall.Accept(fd)
			if err != nil {
				return
			}
			conn := os.NewFile(uintptr(nfd), "session")
			_, _ = conn.WriteString(`{"QMP":{"version":{},"capabilities":[]}}` + "\n")
			commands := json.NewDecoder(conn)
			for commands.Decode(&struct{}{}) == nil {
				_, _ = conn.WriteString(`{"return":{}}` + "\n")
			}
			_ = conn.Close()
		}
	}()
	if err := vm.run("query-status", nil, nil); err != nil {
		t.Fatalf("run() on a socket that was busy: %v", err)
	}
}

func startFakeQEMU(t *testing.T) (VM, *fakeQEMU, string) {
	t.Helper()
	volume := newImage(t, "raw")
	layer := create(t, volume, "one")
	q := &fakeQEMU{layer: layer, below: filepath.Join(Dir(volume), "base.raw"),
		fail: map[string]int{}, calls: map[string]int{}}
	dir, err := os.MkdirTemp("", "vm")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	vm := VM{Socket: filepath.Join(dir, "qmp")}
	listener, err := net.Listen("unix", vm.Socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	q.die = func() { _ = listener.Close() }
	reply := func(conn net.Conn, key string, value interface{}) {
		line, _ := json.Marshal(map[string]interface{}{key: value})
		_, _ = conn.Write(append(line, '\n'))
	}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			reply(conn, "QMP", map[string]interface{}{"version": map[string]interface{}{}, "capabilities": []string{}})
			commands := json.NewDecoder(conn)
			for {
				var command struct {
					Execute string `json:"execute"`
				}
				if commands.Decode(&command) != nil {
					break
				}
				if command.Execute == "qmp_capabilities" {
					reply(conn, "return", struct{}{})
				} else if value, err := q.answer(command.Execute); err != nil {
					reply(conn, "error", map[string]string{"class": "GenericError", "desc": err.Error()})
				} else {
					reply(conn, "return", value)
				}
			}
			_ = conn.Close()
		}
	}()
	return vm, q, volume
}

// The guest must not run with the volume path on another image than the one
// QEMU writes to, and must not be left standing.
func TestMergeOfTheLayerInUseThatGoesWrong(t *testing.T) {
	t.Run("merge that works", func(t *testing.T) {
		vm, q, volume := startFakeQEMU(t)
		if err := Delete(testLog, q.layer, &vm); err != nil {
			t.Fatal(err)
		}
		if q.made("cont") != 1 || q.made("quit") != 0 || VolumePath(volume) != volume {
			t.Fatalf("commands %v, volume %s", q.log, VolumePath(volume))
		}
	})
	t.Run("no telling what the VM writes to", func(t *testing.T) {
		vm, q, volume := startFakeQEMU(t)
		q.fail["query-block"] = 2
		if err := Delete(testLog, q.layer, &vm); err == nil {
			t.Fatal("the merge counted as done")
		}
		if q.made("cont") != 0 || q.made("quit") != 1 {
			t.Fatalf("the guest went on: %v", q.log)
		}
		if Top(volume) != q.layer {
			t.Fatalf("the volume path moved to %s", Top(volume))
		}
	})
	t.Run("job that fails at its end", func(t *testing.T) {
		vm, q, volume := startFakeQEMU(t)
		q.jobError = "I/O error"
		if err := Delete(testLog, q.layer, &vm); err == nil || !strings.Contains(err.Error(), "I/O error") {
			t.Fatalf("error of the merge: %v", err)
		}
		if q.made("cont") != 1 || q.made("quit") != 0 || Top(volume) != q.layer || q.job != "" {
			t.Fatalf("commands %v, top %s, job %q", q.log, Top(volume), q.job)
		}
	})
	t.Run("guest that may stand still after a stop that failed", func(t *testing.T) {
		vm, q, volume := startFakeQEMU(t)
		q.fail["stop"] = 1
		if err := Delete(testLog, q.layer, &vm); err == nil {
			t.Fatal("the merge counted as done")
		}
		if q.made("cont") != 1 || q.made("block-job-complete") != 0 || Top(volume) != q.layer || q.job != "" {
			t.Fatalf("commands %v, top %s, job %q", q.log, Top(volume), q.job)
		}
	})
	t.Run("guest that cannot be set going again", func(t *testing.T) {
		vm, q, volume := startFakeQEMU(t)
		q.fail["cont"] = -1
		if err := Delete(testLog, q.layer, &vm); err == nil {
			t.Fatal("the merge counted as done")
		}
		if q.made("quit") != 1 || VolumePath(volume) != volume {
			t.Fatalf("commands %v, volume %s", q.log, VolumePath(volume))
		}
	})
	t.Run("job that ends only after the wait for it", func(t *testing.T) {
		vm, q, volume := startFakeQEMU(t)
		q.endsLate = true
		limit := qmpTimeout
		qmpTimeout = time.Second
		err := Delete(testLog, q.layer, &vm)
		qmpTimeout = limit
		if err != nil {
			t.Fatal(err)
		}
		if q.made("cont") != 1 || q.made("quit") != 0 || VolumePath(volume) != volume || q.job != "" {
			t.Fatalf("commands %v, volume %s, job %q", q.log, VolumePath(volume), q.job)
		}
	})
	// All that the guest writes during the merge goes into the image
	// below as well, and there is only so much room for that.
	t.Run("guest that writes more than there is room for", func(t *testing.T) {
		vm, q, volume := startFakeQEMU(t)
		saved := sizeOnDisk
		t.Cleanup(func() { sizeOnDisk = saved })
		looks := 0
		sizeOnDisk = func(file string) uint64 {
			if file != q.layer {
				return saved(file)
			}
			looks++
			if looks == 1 {
				return 100
			}
			return 100 + mergeSlack + 1
		}
		err := Delete(testLog, q.layer, &vm)
		if !errors.Is(err, ErrNoRoom) {
			t.Fatalf("Delete() = %v, want ErrNoRoom", err)
		}
		if q.made("block-job-cancel") != 1 || q.pivoted || VolumePath(volume) == volume {
			t.Fatalf("commands %v, volume %s: the merge was not given up", q.log, VolumePath(volume))
		}
	})
	// Half of a volume is set aside for what its newest layer may hold
	// more, whatever the layer held when the merge began.
	t.Run("guest that writes a lot to a layer of a big volume", func(t *testing.T) {
		vm, q, volume := startFakeQEMU(t)
		run(t, "/usr/bin/qemu-img", "resize", "-f", "qcow2", q.layer, "4G")
		saved := sizeOnDisk
		t.Cleanup(func() { sizeOnDisk = saved })
		looks := 0
		sizeOnDisk = func(file string) uint64 {
			if file != q.layer {
				return saved(file)
			}
			looks++
			if looks == 1 {
				return 100
			}
			return 100 + mergeSlack + 1
		}
		if err := Delete(testLog, q.layer, &vm); err != nil {
			t.Fatalf("Delete() = %v", err)
		}
		if !q.pivoted || VolumePath(volume) != volume {
			t.Fatalf("commands %v, volume %s: the merge was given up", q.log, VolumePath(volume))
		}
	})
	t.Run("look at the job that fails once", func(t *testing.T) {
		vm, q, volume := startFakeQEMU(t)
		q.fail["query-jobs"] = 2
		if err := Delete(testLog, q.layer, &vm); err != nil {
			t.Fatal(err)
		}
		if VolumePath(volume) != volume {
			t.Fatalf("commands %v, volume %s", q.log, VolumePath(volume))
		}
	})
	t.Run("guest that can neither be set going again nor be quit", func(t *testing.T) {
		vm, q, _ := startFakeQEMU(t)
		q.fail["cont"], q.fail["quit"] = -1, -1
		qemu := exec.Command("sleep", "300")
		if err := qemu.Start(); err != nil {
			t.Fatal(err)
		}
		gone := make(chan error, 1)
		go func() { gone <- qemu.Wait() }()
		pidFile := filepath.Join(filepath.Dir(vm.Socket), "pid")
		if err := os.WriteFile(pidFile, []byte(strconv.Itoa(qemu.Process.Pid)), 0600); err != nil {
			t.Fatal(err)
		}
		if err := Delete(testLog, q.layer, &vm); err == nil {
			t.Fatal("the merge counted as done")
		}
		select {
		case <-gone:
		case <-time.After(5 * time.Second):
			_ = qemu.Process.Kill()
			t.Fatalf("the VM with the standing guest was left alive: %v", q.log)
		}
	})
	t.Run("job of a merge whose answer got lost", func(t *testing.T) {
		vm, q, volume := startFakeQEMU(t)
		q.fail["block-commit"] = 1
		q.fail["block-job-cancel"] = 1
		q.fail["job-dismiss"] = 1
		if err := Delete(testLog, q.layer, &vm); err == nil {
			t.Fatal("the merge counted as done")
		}
		q.job = "ready"
		if err := Delete(testLog, q.layer, &vm); err != nil {
			t.Fatal(err)
		}
		if VolumePath(volume) != volume || q.job != "" {
			t.Fatalf("volume %s, job %q, commands %v", VolumePath(volume), q.job, q.log)
		}
	})
}

// Nothing starts the VM of an app while the lock of the app is held, so a
// deletion whose VM dies goes on as for an app that is down.
func TestMergeGoesOnWithoutTheVMThatDied(t *testing.T) {
	for _, command := range []string{"query-block", "block-commit", "block-job-complete"} {
		t.Run(command, func(t *testing.T) {
			vm, q, volume := startFakeQEMU(t)
			q.dieOn = command
			if err := Delete(testLog, q.layer, &vm); err != nil {
				t.Fatal(err)
			}
			if got := files(t, volume); got != "base.raw" || VolumePath(volume) != volume {
				t.Fatalf("files after the deletion: %s, volume %s", got, VolumePath(volume))
			}
		})
	}
}

// A creation that failed before its switch leaves a layer on disk that the
// VM does not write to. The next creation must not be stopped by it.
func TestLayersTheVMNeverSwitchedToAreDropped(t *testing.T) {
	volume := newImage(t, "raw")
	write(t, volume, 0, 'a')
	vm := startVM(t, volume)
	create(t, volume, "one")
	create(t, volume, "two")

	if err := DropUnused(testLog, vm, volume); err != nil {
		t.Fatal(err)
	}
	if got := files(t, volume); got != "base.raw" || VolumePath(volume) != volume {
		t.Fatalf("files: %s, volume %s", got, VolumePath(volume))
	}
	three := create(t, volume, "three")
	if err := Switch(testLog, vm, []string{three}); err != nil {
		t.Fatal(err)
	}
	if err := DropUnused(testLog, vm, volume); err != nil {
		t.Fatal(err)
	}
	guestWrite(t, vm, 0, 1, 'b')
	quit(t, vm)
	if got := files(t, volume); got != "base.raw three.qcow2" {
		t.Fatalf("a layer in use was dropped: %s", got)
	}
	expectContent(t, volume, "ab..")
}

// The guest is frozen for the switch, so the switch is one command.
func TestSwitchAsksTheVMOnlyForTheSwitch(t *testing.T) {
	vm, q, _ := startFakeQEMU(t)
	q.pivoted = true // the VM writes to the base, the layer is new
	run, err := PrepareSwitch(testLog, vm, []string{q.layer})
	if err != nil {
		t.Fatal(err)
	}
	before := len(q.log)
	if err := run(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(q.log[before:], " "); got != "transaction" {
		t.Fatalf("commands of the switch: %s", got)
	}
}
