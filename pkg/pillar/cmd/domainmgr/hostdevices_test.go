// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package domainmgr

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	zcommon "github.com/lf-edge/eve-api/go/evecommon"
	"github.com/lf-edge/eve/pkg/pillar/hypervisor"
	"github.com/lf-edge/eve/pkg/pillar/pubsub"
	"github.com/lf-edge/eve/pkg/pillar/types"
	uuid "github.com/satori/go.uuid"
	"golang.org/x/sys/unix"
)

const (
	testGPUPci   = "0000:7a:00.0"
	testAudioPci = "0000:7a:00.1"
	testGPUGroup = "group34"
)

// pciRecorder is a hypervisor that records the PCI addresses domainmgr
// reserves for and releases from passthrough. When block is set, PCIReserve
// waits on it, like an unbind the driver does not let finish.
type pciRecorder struct {
	hypervisor.Hypervisor
	mu       sync.Mutex
	reserved []string
	released []string
	block    chan struct{}
}

func (r *pciRecorder) PCIReserve(long string) error {
	r.mu.Lock()
	block := r.block
	r.mu.Unlock()
	if block != nil {
		<-block
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reserved = append(r.reserved, long)
	return nil
}

func (r *pciRecorder) PCIRelease(long string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.released = append(r.released, long)
	return nil
}

func (r *pciRecorder) calls() (reserved, released []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.reserved...), append([]string(nil), r.released...)
}

// installPCIRecorder makes domainmgr use a pciRecorder for the test.
func installPCIRecorder(t *testing.T) *pciRecorder {
	t.Helper()
	null, err := hypervisor.GetHypervisor("null")
	if err != nil {
		t.Fatal(err)
	}
	r := &pciRecorder{Hypervisor: null}
	saved := hyper
	hyper = r
	t.Cleanup(func() { hyper = saved })
	return r
}

// stubBootVga makes isBootVga report bootVgaPci as the boot VGA.
func stubBootVga(t *testing.T, bootVgaPci string) {
	t.Helper()
	saved := isBootVga
	isBootVga = func(long string) (bool, error) { return long == bootVgaPci, nil }
	t.Cleanup(func() { isBootVga = saved })
}

// fakeHost points the GPU holder scan and the vendor hooks at empty trees
// under a temp dir and returns it.
type fakeHost struct {
	root          string
	devs          map[string]uint64 // fd path -> device number of the char device it opens
	statForbidden map[string]bool   // fd paths whose stat would hang (e.g. a dead NFS server)
	devMu         sync.Mutex
}

func newFakeHost(t *testing.T) *fakeHost {
	t.Helper()
	h := &fakeHost{root: t.TempDir(), devs: map[string]uint64{}, statForbidden: map[string]bool{}}
	for _, d := range []string{"proc", "pci", "nvidia", "hooks"} {
		if err := os.MkdirAll(filepath.Join(h.root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	savedProc, savedPCI, savedNvidia, savedHooks, savedStat :=
		hostProcDir, hostPCIDevicesDir, nvidiaGPUInfoDir, hostDeviceHooksGlob, statDeviceNumber
	hostProcDir = filepath.Join(h.root, "proc")
	hostPCIDevicesDir = filepath.Join(h.root, "pci")
	nvidiaGPUInfoDir = filepath.Join(h.root, "nvidia")
	hostDeviceHooksGlob = filepath.Join(h.root, "hooks", "*")
	statDeviceNumber = func(path string) (uint64, bool, error) {
		h.devMu.Lock()
		defer h.devMu.Unlock()
		if h.statForbidden[path] {
			panic("stat of " + path + ", which is not a device node")
		}
		if _, err := os.Lstat(path); err != nil {
			return 0, false, err
		}
		dev, ok := h.devs[path]
		return dev, ok, nil
	}
	t.Cleanup(func() {
		hostProcDir, hostPCIDevicesDir, nvidiaGPUInfoDir, hostDeviceHooksGlob, statDeviceNumber =
			savedProc, savedPCI, savedNvidia, savedHooks, savedStat
	})
	return h
}

func (h *fakeHost) write(t *testing.T, rel, content string) string {
	t.Helper()
	p := filepath.Join(h.root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// nvidiaGPU makes pci an nvidia GPU with the given device minor (/dev/nvidiaN).
func (h *fakeHost) nvidiaGPU(t *testing.T, pci string, minor int) {
	t.Helper()
	h.write(t, filepath.Join("nvidia", pci, "information"),
		"Model: \t\t NVIDIA RTX PRO 6000\nDevice Minor: \t "+itoa(minor)+"\nBus Location: \t "+pci+"\n")
}

// drmNode gives pci a DRM node with the given device number.
func (h *fakeHost) drmNode(t *testing.T, pci, node string, major, minor int) {
	t.Helper()
	h.write(t, filepath.Join("pci", pci, "drm", node, "dev"), itoa(major)+":"+itoa(minor)+"\n")
}

// openDevice makes process pid hold a char device with the given number on fd.
func (h *fakeHost) openDevice(t *testing.T, pid int, comm, cgroup string, fd int, major, minor uint32) string {
	t.Helper()
	h.write(t, filepath.Join("proc", itoa(pid), "comm"), comm+"\n")
	h.write(t, filepath.Join("proc", itoa(pid), "cgroup"), cgroup)
	p := h.fdLink(t, pid, fd, "/dev/fake-"+itoa(int(major))+"-"+itoa(int(minor)))
	h.devMu.Lock()
	h.devs[p] = unix.Mkdev(major, minor)
	h.devMu.Unlock()
	return p
}

// fdLink makes fd of process pid a link to target, as in /proc/<pid>/fd.
func (h *fakeHost) fdLink(t *testing.T, pid, fd int, target string) string {
	t.Helper()
	p := filepath.Join(h.root, "proc", itoa(pid), "fd", itoa(fd))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, p); err != nil {
		t.Fatal(err)
	}
	return p
}

// bindDriver makes the fake sysfs show pci bound to driver.
func (h *fakeHost) bindDriver(t *testing.T, pci, driver string) {
	t.Helper()
	dir := filepath.Join(h.root, "pci", pci)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "driver")
	_ = os.Remove(link)
	if err := os.Symlink(filepath.Join(h.root, "drivers", driver), link); err != nil {
		t.Fatal(err)
	}
}

func itoa(i int) string { return strconv.Itoa(i) }

// gpuGroupCtx is a domainmgr context with VGA access on, the GPU move worker,
// an isolated fake host, and one assignment group: a GPU with the given
// usage and its audio function.
func gpuGroupCtx(t *testing.T, usage zcommon.PhyIoMemberUsage) (*domainContext, *fakeHost) {
	t.Helper()
	h := newFakeHost(t)
	ctx := &domainContext{
		vgaAccess: true,
		assignableAdapters: &types.AssignableAdapters{
			Initialized: true,
			IoBundleList: []types.IoBundle{
				{
					Phylabel:        "VGA2",
					Type:            types.IoHDMI,
					AssignmentGroup: testGPUGroup,
					PciLong:         testGPUPci,
					Usage:           usage,
				},
				{
					Phylabel:        "Audio2",
					Type:            types.IoAudio,
					AssignmentGroup: testGPUGroup,
					PciLong:         testAudioPci,
					Usage:           usage,
				},
			},
		},
	}
	ps := pubsub.New(pubsub.NewMemoryDriver(), logger, log)
	ctx.pubAssignableAdapters = testPublication(t, ps, types.AssignableAdapters{})
	ctx.hostMoves = newHostMoveWorker(ctx)
	t.Cleanup(ctx.hostMoves.Done)
	return ctx, h
}

// runHostMove processes the next result of the GPU move worker, as the main
// loop does.
func runHostMove(t *testing.T, ctx *domainContext) {
	t.Helper()
	select {
	case res := <-ctx.hostMoves.MsgChan():
		res.Process(ctx, true)
	case <-time.After(10 * time.Second):
		t.Fatal("no GPU move result")
	}
}

// retryUntilScheduled runs retryHostMoves, as the retry ticker does, until a
// move is submitted: the worker frees a job's key only after its result was
// taken, so the first retry right after a result may find the key busy.
func retryUntilScheduled(t *testing.T, ctx *domainContext) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for ctx.hostMoves.NumPending() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("no GPU move scheduled")
		}
		retryHostMoves(ctx)
		time.Sleep(time.Millisecond)
	}
}

func noHostMovePending(t *testing.T, ctx *domainContext) {
	t.Helper()
	if n := ctx.hostMoves.NumPending(); n != 0 {
		t.Fatalf("%d GPU moves pending, want none", n)
	}
}

func groupErrors(ctx *domainContext, owner error) map[string]string {
	errs := map[string]string{}
	for i := range ctx.assignableAdapters.IoBundleList {
		ib := &ctx.assignableAdapters.IoBundleList[i]
		for _, e := range ib.Error.Errors {
			if e.TypeStr == typeName(owner) {
				errs[ib.Phylabel] = e.ErrStr
			}
		}
	}
	return errs
}

func groupKeptInHost(ctx *domainContext) map[string]bool {
	kept := map[string]bool{}
	for _, ib := range ctx.assignableAdapters.IoBundleList {
		kept[ib.Phylabel] = ib.KeepInHost
	}
	return kept
}

func TestSharedGPUGroupKeptInHost(t *testing.T) {
	r := installPCIRecorder(t)
	stubBootVga(t, "")
	ctx, _ := gpuGroupCtx(t, zcommon.PhyIoMemberUsage_PhyIoUsageShared)

	updatePortAndPciBackIoBundle(ctx, &ctx.assignableAdapters.IoBundleList[0])

	noHostMovePending(t, ctx)
	kept := groupKeptInHost(ctx)
	if !kept["VGA2"] || !kept["Audio2"] {
		t.Errorf("a Shared GPU's group must stay in the host, got %v", kept)
	}
	if reserved, _ := r.calls(); len(reserved) != 0 {
		t.Errorf("a Shared GPU's group must not be reserved, reserved %v", reserved)
	}
}

func TestDedicatedGPUGroupReserved(t *testing.T) {
	testGPUGroupReserved(t, zcommon.PhyIoMemberUsage_PhyIoUsageDedicated)
}

func TestNoneGPUGroupReserved(t *testing.T) {
	testGPUGroupReserved(t, zcommon.PhyIoMemberUsage_PhyIoUsageNone)
}

func testGPUGroupReserved(t *testing.T, usage zcommon.PhyIoMemberUsage) {
	t.Helper()
	r := installPCIRecorder(t)
	stubBootVga(t, "")
	ctx, _ := gpuGroupCtx(t, usage)

	updatePortAndPciBackIoBundle(ctx, &ctx.assignableAdapters.IoBundleList[0])
	runHostMove(t, ctx)

	kept := groupKeptInHost(ctx)
	if kept["VGA2"] || kept["Audio2"] {
		t.Errorf("a GPU with usage %v must not stay in the host, got %v", usage, kept)
	}
	reserved, _ := r.calls()
	if !sameSet(reserved, []string{testGPUPci, testAudioPci}) {
		t.Errorf("reserved %v, want the GPU and its audio function", reserved)
	}
}

func TestSharedGPUBootVgaStillKept(t *testing.T) {
	r := installPCIRecorder(t)
	stubBootVga(t, testGPUPci)
	ctx, _ := gpuGroupCtx(t, zcommon.PhyIoMemberUsage_PhyIoUsageShared)

	updatePortAndPciBackIoBundle(ctx, &ctx.assignableAdapters.IoBundleList[0])

	noHostMovePending(t, ctx)
	kept := groupKeptInHost(ctx)
	if !kept["VGA2"] || !kept["Audio2"] {
		t.Errorf("a Shared boot VGA's group must stay in the host, got %v", kept)
	}
	if reserved, _ := r.calls(); len(reserved) != 0 {
		t.Errorf("reserved %v, want nothing", reserved)
	}
}

func sameSet(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	seen := map[string]int{}
	for _, s := range got {
		seen[s]++
	}
	for _, s := range want {
		if seen[s] == 0 {
			return false
		}
		seen[s]--
	}
	return true
}

func typeName(owner error) string { return reflect.TypeOf(owner).String() }

func setUsage(ctx *domainContext, usage zcommon.PhyIoMemberUsage) {
	for i := range ctx.assignableAdapters.IoBundleList {
		ctx.assignableAdapters.IoBundleList[i].Usage = usage
	}
}

func setPCIBack(ctx *domainContext, on bool) {
	for i := range ctx.assignableAdapters.IoBundleList {
		ctx.assignableAdapters.IoBundleList[i].IsPCIBack = on
	}
}

func groupPCIBack(ctx *domainContext) map[string]bool {
	back := map[string]bool{}
	for _, ib := range ctx.assignableAdapters.IoBundleList {
		back[ib.Phylabel] = ib.IsPCIBack
	}
	return back
}

const testPodUID = "1d3b5e2a-7c41-4f0e-9a6b-2c8d9e0f1a2b"

func TestGPUHolders(t *testing.T) {
	h := newFakeHost(t)
	h.nvidiaGPU(t, testGPUPci, 1)
	h.drmNode(t, testGPUPci, "renderD129", 226, 129)
	h.nvidiaGPU(t, "0000:94:00.0", 2)
	h.openDevice(t, 100, "nv-hostengine", "0::/eve/services/pillar\n", 5, 195, 1)
	h.openDevice(t, 200, "vllm", "0::/kubepods/besteffort/pod1d3b5e2a_7c41_4f0e_9a6b_2c8d9e0f1a2b/cri-containerd-abc\n",
		7, 226, 129)
	h.openDevice(t, 300, "other", "0::/\n", 3, 195, 2)

	holders, err := gpuHolders([]string{testGPUPci, testAudioPci})
	if err != nil {
		t.Fatal(err)
	}
	want := []gpuHolder{
		{PID: 100, Comm: "nv-hostengine"},
		{PID: 200, Comm: "vllm", PodUID: testPodUID},
	}
	if len(holders) != len(want) {
		t.Fatalf("holders %+v, want %+v", holders, want)
	}
	for i := range want {
		if holders[i] != want[i] {
			t.Errorf("holder %d is %+v, want %+v", i, holders[i], want[i])
		}
	}
}

func TestHostReleaseWaitsForHolders(t *testing.T) {
	r := installPCIRecorder(t)
	stubBootVga(t, "")
	ctx, h := gpuGroupCtx(t, zcommon.PhyIoMemberUsage_PhyIoUsageDedicated)
	h.nvidiaGPU(t, testGPUPci, 1)
	fd := h.openDevice(t, 4242, "nvidia-device-plugin", "0::/\n", 9, 195, 1)

	updatePortAndPciBackIoBundle(ctx, &ctx.assignableAdapters.IoBundleList[0])
	runHostMove(t, ctx)

	if reserved, _ := r.calls(); len(reserved) != 0 {
		t.Fatalf("reserved %v while the GPU is open", reserved)
	}
	waiting := groupErrors(ctx, types.ErrIoBundleHostMoveWaiting{})
	if !strings.Contains(waiting["VGA2"], "pid 4242 (nvidia-device-plugin)") {
		t.Fatalf("waiting warning %q does not name the holder", waiting["VGA2"])
	}
	if hard := ctx.assignableAdapters.IoBundleList[0].Error.HardErrorString(); hard != "" {
		t.Fatalf("waiting must be a warning, got hard error %q", hard)
	}

	if err := os.Remove(fd); err != nil {
		t.Fatal(err)
	}
	retryUntilScheduled(t, ctx)
	runHostMove(t, ctx)

	reserved, _ := r.calls()
	if !sameSet(reserved, []string{testGPUPci, testAudioPci}) {
		t.Fatalf("reserved %v, want the GPU and its audio function", reserved)
	}
	if back := groupPCIBack(ctx); !back["VGA2"] || !back["Audio2"] {
		t.Errorf("IsPCIBack %v after the move", back)
	}
	if waiting := groupErrors(ctx, types.ErrIoBundleHostMoveWaiting{}); len(waiting) != 0 {
		t.Errorf("waiting warning left after the move: %v", waiting)
	}
}

func TestHostReleaseTimeout(t *testing.T) {
	r := installPCIRecorder(t)
	r.block = make(chan struct{})
	t.Cleanup(func() { close(r.block) })
	stubBootVga(t, "")
	saved := hostMoveTimeout
	hostMoveTimeout = 50 * time.Millisecond
	t.Cleanup(func() { hostMoveTimeout = saved })
	ctx, _ := gpuGroupCtx(t, zcommon.PhyIoMemberUsage_PhyIoUsageDedicated)

	updatePortAndPciBackIoBundle(ctx, &ctx.assignableAdapters.IoBundleList[0])
	runHostMove(t, ctx)

	failed := groupErrors(ctx, types.ErrIoBundleHostMoveFailed{})
	if !strings.Contains(failed["VGA2"], testGPUPci) {
		t.Fatalf("failed move error %q does not name the GPU", failed["VGA2"])
	}
	if ctx.assignableAdapters.IoBundleList[0].Error.HardErrorString() == "" {
		t.Error("a move that did not finish must be a hard error")
	}
	retryHostMoves(ctx)
	noHostMovePending(t, ctx)
}

func TestHostReleaseCancelledByUsageFlip(t *testing.T) {
	r := installPCIRecorder(t)
	stubBootVga(t, "")
	ctx, h := gpuGroupCtx(t, zcommon.PhyIoMemberUsage_PhyIoUsageDedicated)
	h.nvidiaGPU(t, testGPUPci, 1)
	h.openDevice(t, 4242, "vllm", "0::/\n", 9, 195, 1)
	updatePortAndPciBackIoBundle(ctx, &ctx.assignableAdapters.IoBundleList[0])
	runHostMove(t, ctx)
	if len(groupErrors(ctx, types.ErrIoBundleHostMoveWaiting{})) == 0 {
		t.Fatal("no waiting warning while the GPU is open")
	}

	setUsage(ctx, zcommon.PhyIoMemberUsage_PhyIoUsageShared)
	updatePortAndPciBackIoBundle(ctx, &ctx.assignableAdapters.IoBundleList[0])

	noHostMovePending(t, ctx)
	if waiting := groupErrors(ctx, types.ErrIoBundleHostMoveWaiting{}); len(waiting) != 0 {
		t.Errorf("waiting warning left after the usage went back to Shared: %v", waiting)
	}
	if reserved, _ := r.calls(); len(reserved) != 0 {
		t.Errorf("reserved %v", reserved)
	}
}

func TestHostReturnOnShared(t *testing.T) {
	r := installPCIRecorder(t)
	stubBootVga(t, "")
	ctx, h := gpuGroupCtx(t, zcommon.PhyIoMemberUsage_PhyIoUsageShared)
	setPCIBack(ctx, true)
	ran := filepath.Join(h.root, "hook-ran")
	h.write(t, "hooks/10-cdi", "#!/bin/sh\necho x >> "+ran+"\n")
	if err := os.Chmod(filepath.Join(h.root, "hooks/10-cdi"), 0o755); err != nil {
		t.Fatal(err)
	}

	updatePortAndPciBackIoBundle(ctx, &ctx.assignableAdapters.IoBundleList[0])
	runHostMove(t, ctx)

	_, released := r.calls()
	if !sameSet(released, []string{testGPUPci, testAudioPci}) {
		t.Fatalf("released %v, want the GPU and its audio function", released)
	}
	if back := groupPCIBack(ctx); back["VGA2"] || back["Audio2"] {
		t.Errorf("IsPCIBack %v after the return", back)
	}
	out, err := os.ReadFile(ran)
	if err != nil || strings.Count(string(out), "x") != 1 {
		t.Errorf("hook ran %q times (%v), want once", out, err)
	}
}

func TestSharedGPUUsedByVMNotMoved(t *testing.T) {
	r := installPCIRecorder(t)
	stubBootVga(t, "")
	ctx, _ := gpuGroupCtx(t, zcommon.PhyIoMemberUsage_PhyIoUsageShared)
	setPCIBack(ctx, true)
	vm := uuid.Must(uuid.NewV4())
	for i := range ctx.assignableAdapters.IoBundleList {
		ctx.assignableAdapters.IoBundleList[i].UsedByUUID = vm
	}

	updatePortAndPciBackIoBundle(ctx, &ctx.assignableAdapters.IoBundleList[0])
	noHostMovePending(t, ctx)
	if _, released := r.calls(); len(released) != 0 {
		t.Fatalf("released %v while a VM uses the GPU", released)
	}

	for i := range ctx.assignableAdapters.IoBundleList {
		ctx.assignableAdapters.IoBundleList[i].UsedByUUID = nilUUID
	}
	retryUntilScheduled(t, ctx)
	runHostMove(t, ctx)
	if _, released := r.calls(); !sameSet(released, []string{testGPUPci, testAudioPci}) {
		t.Errorf("released %v after the VM let go, want the GPU and its audio function", released)
	}
}

// A VM that stops hands a GPU that turned Shared to the worker, which runs
// the vendor hooks, instead of releasing it on the spot.
func TestVMStopReturnsSharedGPUThroughWorker(t *testing.T) {
	r := installPCIRecorder(t)
	stubBootVga(t, "")
	ctx, h := gpuGroupCtx(t, zcommon.PhyIoMemberUsage_PhyIoUsageShared)
	setPCIBack(ctx, true)
	vm := uuid.Must(uuid.NewV4())
	for i := range ctx.assignableAdapters.IoBundleList {
		ctx.assignableAdapters.IoBundleList[i].UsedByUUID = vm
		ctx.assignableAdapters.IoBundleList[i].KeepInHost = true
	}
	ran := filepath.Join(h.root, "hook-ran")
	h.write(t, "hooks/10-cdi", "#!/bin/sh\necho x >> "+ran+"\n")
	if err := os.Chmod(filepath.Join(h.root, "hooks/10-cdi"), 0o755); err != nil {
		t.Fatal(err)
	}

	releaseAdapters(ctx, []types.IoAdapter{{Type: types.IoHDMI, Name: "VGA2"}}, vm, nil)

	// releaseAdapters leaves the group to the worker: still recorded in
	// pciback, with a move submitted (the worker may already be running it).
	if back := groupPCIBack(ctx); !back["VGA2"] || !back["Audio2"] {
		t.Fatalf("releaseAdapters released the group itself: IsPCIBack %v", back)
	}
	if ctx.hostMoves.NumPending() == 0 {
		t.Fatal("no move submitted to the worker")
	}
	runHostMove(t, ctx)
	if _, released := r.calls(); !sameSet(released, []string{testGPUPci, testAudioPci}) {
		t.Fatalf("released %v, want the GPU and its audio function", released)
	}
	if out, err := os.ReadFile(ran); err != nil || strings.Count(string(out), "x") != 1 {
		t.Errorf("hook ran %q (%v), want once", out, err)
	}
}

// failMoveByTimeout leaves a Dedicated GPU group with a move that did not
// finish. unblock lets the abandoned unbind finish.
func failMoveByTimeout(t *testing.T) (r *pciRecorder, ctx *domainContext, h *fakeHost, unblock func()) {
	t.Helper()
	r = installPCIRecorder(t)
	block := make(chan struct{})
	r.block = block
	var once sync.Once
	unblock = func() { once.Do(func() { close(block) }) }
	t.Cleanup(unblock)
	stubBootVga(t, "")
	saved := hostMoveTimeout
	hostMoveTimeout = 50 * time.Millisecond
	t.Cleanup(func() { hostMoveTimeout = saved })
	ctx, h = gpuGroupCtx(t, zcommon.PhyIoMemberUsage_PhyIoUsageDedicated)
	updatePortAndPciBackIoBundle(ctx, &ctx.assignableAdapters.IoBundleList[0])
	runHostMove(t, ctx)
	if len(groupErrors(ctx, types.ErrIoBundleHostMoveFailed{})) == 0 {
		t.Fatal("setup: the move did not fail")
	}
	return r, ctx, h, unblock
}

// An adapter list update replaces the bundles, errors included; a failed
// move's error must come back, or kube-init and checkAdapters take the GPU
// for one on its way out.
func TestHostMoveFailureSurvivesAdapterUpdate(t *testing.T) {
	_, ctx, _, _ := failMoveByTimeout(t)
	for _, ib := range append([]types.IoBundle(nil), ctx.assignableAdapters.IoBundleList...) {
		fresh := ib
		fresh.Error = types.IOBundleError{}
		ctx.assignableAdapters.AddOrUpdateIoBundle(log, fresh)
	}

	retryHostMoves(ctx)

	if ctx.assignableAdapters.IoBundleList[0].Error.HardErrorString() == "" {
		t.Error("the failed move's error is gone after an adapter list update")
	}
	noHostMovePending(t, ctx)
}

// An abandoned unbind that finishes later is noticed: the failure clears and
// the group is recorded where it is.
func TestHostMoveFailureClearsWhenDeviceArrives(t *testing.T) {
	r, ctx, h, unblock := failMoveByTimeout(t)
	unblock()
	r.mu.Lock()
	r.block = nil
	r.mu.Unlock()
	h.bindDriver(t, testGPUPci, "vfio-pci")
	h.bindDriver(t, testAudioPci, "vfio-pci")

	retryUntilScheduled(t, ctx)
	runHostMove(t, ctx)

	if failed := groupErrors(ctx, types.ErrIoBundleHostMoveFailed{}); len(failed) != 0 {
		t.Errorf("failure left after the GPU reached vfio-pci: %v", failed)
	}
	if back := groupPCIBack(ctx); !back["VGA2"] || !back["Audio2"] {
		t.Errorf("IsPCIBack %v, want the group recorded in pciback", back)
	}
}

// A boot VGA kept for the console goes back to its driver at once, as before,
// so the console can attach to it right after.
func TestBootVgaReturnsSynchronously(t *testing.T) {
	r := installPCIRecorder(t)
	stubBootVga(t, testGPUPci)
	ctx, _ := gpuGroupCtx(t, zcommon.PhyIoMemberUsage_PhyIoUsageDedicated)
	setPCIBack(ctx, true)

	updatePortAndPciBackIoBundle(ctx, &ctx.assignableAdapters.IoBundleList[0])

	if _, released := r.calls(); !sameSet(released, []string{testGPUPci, testAudioPci}) {
		t.Errorf("released %v right away, want the boot VGA and its audio function", released)
	}
	noHostMovePending(t, ctx)
}

// The retry tick leaves settled groups alone: re-evaluating them every 10 s
// logs their model warnings and boot_vga errors again each time.
func TestRetrySkipsSettledGroups(t *testing.T) {
	installPCIRecorder(t)
	calls := 0
	saved := isBootVga
	isBootVga = func(string) (bool, error) { calls++; return false, nil }
	t.Cleanup(func() { isBootVga = saved })
	ctx, _ := gpuGroupCtx(t, zcommon.PhyIoMemberUsage_PhyIoUsageDedicated)
	setPCIBack(ctx, true)

	retryHostMoves(ctx)

	if calls != 0 {
		t.Errorf("a settled group was re-evaluated (%d boot_vga lookups)", calls)
	}
}

// The holder scan stats only fds that point at device nodes: a stat on a file
// of a dead network filesystem would hang the worker.
func TestGPUHoldersSkipNonDeviceFds(t *testing.T) {
	h := newFakeHost(t)
	h.nvidiaGPU(t, testGPUPci, 1)
	h.write(t, "proc/500/comm", "app\n")
	nfs := h.fdLink(t, 500, 3, "/mnt/nfs/data.bin")
	h.statForbidden[nfs] = true
	h.openDevice(t, 600, "vllm", "0::/\n", 4, 195, 1)

	holders, err := gpuHolders([]string{testGPUPci})
	if err != nil {
		t.Fatal(err)
	}
	if len(holders) != 1 || holders[0].PID != 600 {
		t.Errorf("holders %+v, want pid 600", holders)
	}
}

// audioFirstCtx is gpuGroupCtx with the audio function listed before the GPU,
// as domainmgr's adapter list has them on real hardware.
func audioFirstCtx(t *testing.T, usage zcommon.PhyIoMemberUsage) *domainContext {
	t.Helper()
	ctx, _ := gpuGroupCtx(t, usage)
	l := ctx.assignableAdapters.IoBundleList
	l[0], l[1] = l[1], l[0]
	return ctx
}

// The GPU leaves its host driver before its other functions go to vfio-pci:
// NVIDIA's driver, unbinding a GPU, reads its audio function's driver data
// as an ALSA sound card (nv_audio_dynamic_power), and panics the kernel when
// vfio-pci is bound there.
func TestHostReleaseUnbindsGPUFirst(t *testing.T) {
	r := installPCIRecorder(t)
	stubBootVga(t, "")
	ctx := audioFirstCtx(t, zcommon.PhyIoMemberUsage_PhyIoUsageDedicated)

	updatePortAndPciBackIoBundle(ctx, &ctx.assignableAdapters.IoBundleList[0])
	runHostMove(t, ctx)

	reserved, _ := r.calls()
	if len(reserved) != 2 || reserved[0] != testGPUPci || reserved[1] != testAudioPci {
		t.Errorf("reserved %v, want the GPU first, then its audio function", reserved)
	}
}

// Coming back, the other functions leave vfio-pci before the GPU binds to its
// host driver again, for the same reason.
func TestHostReturnBindsGPULast(t *testing.T) {
	r := installPCIRecorder(t)
	stubBootVga(t, "")
	ctx := audioFirstCtx(t, zcommon.PhyIoMemberUsage_PhyIoUsageShared)
	l := ctx.assignableAdapters.IoBundleList
	l[0], l[1] = l[1], l[0]
	setPCIBack(ctx, true)

	updatePortAndPciBackIoBundle(ctx, &ctx.assignableAdapters.IoBundleList[0])
	runHostMove(t, ctx)

	_, released := r.calls()
	if len(released) != 2 || released[0] != testAudioPci || released[1] != testGPUPci {
		t.Errorf("released %v, want the audio function first, then the GPU", released)
	}
}

func TestHostDeviceHooksNone(t *testing.T) {
	newFakeHost(t)
	if err := runHostDeviceHooks(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestHostDeviceHooksRun(t *testing.T) {
	h := newFakeHost(t)
	ran := filepath.Join(h.root, "ran")
	h.write(t, "hooks/10-fail", "#!/bin/sh\necho fail >> "+ran+"\nexit 1\n")
	h.write(t, "hooks/20-ok", "#!/bin/sh\necho ok >> "+ran+"\n")
	for _, n := range []string{"10-fail", "20-ok"} {
		if err := os.Chmod(filepath.Join(h.root, "hooks", n), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := runHostDeviceHooks(context.Background()); err != nil {
		t.Fatalf("a failing hook must not fail the run: %v", err)
	}
	out, err := os.ReadFile(ran)
	if err != nil || string(out) != "fail\nok\n" {
		t.Errorf("hooks wrote %q (%v), want both, in order", out, err)
	}
}

func TestCheckAdaptersRefusesSharedGPU(t *testing.T) {
	for _, tc := range []struct {
		usage   zcommon.PhyIoMemberUsage
		refused bool
	}{
		{zcommon.PhyIoMemberUsage_PhyIoUsageShared, true},
		{zcommon.PhyIoMemberUsage_PhyIoUsageDedicated, false},
	} {
		ctx, _ := gpuGroupCtx(t, tc.usage)
		setPCIBack(ctx, tc.usage != zcommon.PhyIoMemberUsage_PhyIoUsageShared)
		ps := pubsub.New(pubsub.NewMemoryDriver(), logger, log)
		ctx.pubCapabilities = testPublication(t, ps, types.Capabilities{})
		config := types.DomainConfig{
			IoAdapterList: []types.IoAdapter{{Type: types.IoHDMI, Name: "VGA2"}},
		}

		d := checkAdapters(ctx, config)

		switch {
		case tc.refused && d == nil:
			t.Errorf("usage %v: a Shared GPU was accepted for passthrough", tc.usage)
		case tc.refused && !strings.Contains(d.Error, "VGA2 is shared with the host"):
			t.Errorf("usage %v: refusal %q does not say why", tc.usage, d.Error)
		case !tc.refused && d != nil:
			t.Errorf("usage %v: refused: %s", tc.usage, d.Error)
		}
	}
}

func withCapabilities(t *testing.T, ctx *domainContext) {
	t.Helper()
	ps := pubsub.New(pubsub.NewMemoryDriver(), logger, log)
	ctx.pubCapabilities = testPublication(t, ps, types.Capabilities{})
}

// A VM is not given a GPU that is still waiting to leave the host: its start
// would unbind the GPU itself, with no time limit, while something holds it.
func TestCheckAdaptersWaitsForGPUMove(t *testing.T) {
	installPCIRecorder(t)
	stubBootVga(t, "")
	ctx, h := gpuGroupCtx(t, zcommon.PhyIoMemberUsage_PhyIoUsageDedicated)
	withCapabilities(t, ctx)
	h.nvidiaGPU(t, testGPUPci, 1)
	fd := h.openDevice(t, 4242, "vllm", "0::/\n", 9, 195, 1)
	updatePortAndPciBackIoBundle(ctx, &ctx.assignableAdapters.IoBundleList[0])
	runHostMove(t, ctx)
	config := types.DomainConfig{IoAdapterList: []types.IoAdapter{{Type: types.IoHDMI, Name: "VGA2"}}}

	d := checkAdapters(ctx, config)
	if d == nil {
		t.Fatal("a VM was given a GPU still on its way out of the host")
	}
	if d.ErrorSeverity != types.ErrorSeverityWarning || d.ErrorRetryCondition == "" {
		t.Errorf("want a warning that is retried, got severity %v retry %q", d.ErrorSeverity, d.ErrorRetryCondition)
	}

	if err := os.Remove(fd); err != nil {
		t.Fatal(err)
	}
	retryUntilScheduled(t, ctx)
	runHostMove(t, ctx)
	if d := checkAdapters(ctx, config); d != nil {
		t.Errorf("refused after the GPU moved: %s", d.Error)
	}
}
