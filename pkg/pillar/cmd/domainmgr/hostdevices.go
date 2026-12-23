// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package domainmgr

// Host sharable devices (types.IsHostSharable, GPUs today) move between their
// host driver and vfio-pci in a worker, never in a pubsub handler: unbinding
// a GPU from its driver blocks until every process that has it open closes
// it, so a move out of the host first waits until nothing holds the GPU, and
// every unbind or bind has a time limit.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lf-edge/eve/pkg/pillar/types"
	"github.com/lf-edge/eve/pkg/pillar/worker"
	"golang.org/x/sys/unix"
)

const workHostMove = "hostmove"

// nvidiaDeviceMajor is the major number of /dev/nvidiaN.
const nvidiaDeviceMajor = 195

// What the move worker reads and runs. var so tests can redirect.
var (
	hostProcDir         = "/proc"
	hostPCIDevicesDir   = "/sys/bus/pci/devices"
	nvidiaGPUInfoDir    = "/proc/driver/nvidia/gpus"
	hostDeviceHooksGlob = "/opt/vendor/*/host-devices-changed.d/*"
	// hostMoveTimeout bounds each unbind and bind. A driver unbind that does
	// not return cannot be cancelled: its goroutine is left behind and the
	// device gets an error until its usage changes again.
	hostMoveTimeout       = 60 * time.Second
	hostDeviceHookTimeout = 5 * time.Minute
	statDeviceNumber      = statCharDevice
)

// hostMoveRetryInterval is how often moves that wait (a GPU still open, a VM
// still using it) are tried again.
const hostMoveRetryInterval = 10 * time.Second

// hostMove is a move of one assignment group: out of the host (to vfio-pci)
// or back to the host driver.
type hostMove struct {
	Group    string
	PciLongs []string
	ToHost   bool
}

// hostMoveFailure is a move that failed or did not finish. It is not tried
// again until the group's decision changes or the device turns up where the
// move was taking it (an abandoned unbind can still finish).
type hostMoveFailure struct {
	ToHost bool
	Msg    string
}

type hostMoveResult struct {
	Move    hostMove
	Holders []gpuHolder
	Moved   bool
}

// gpuHolder is a process that has a device of the group open.
type gpuHolder struct {
	PID    int
	Comm   string
	PodUID string
}

func (h gpuHolder) String() string {
	if h.PodUID != "" {
		return fmt.Sprintf("pid %d (%s, pod %s)", h.PID, h.Comm, h.PodUID)
	}
	return fmt.Sprintf("pid %d (%s)", h.PID, h.Comm)
}

func newHostMoveWorker(ctx *domainContext) worker.Worker {
	return worker.NewWorker(log, ctx, 20, map[string]worker.Handler{
		workHostMove: {Request: hostMoveWorker, Response: processHostMoveResult},
	})
}

// hostMoveKey names a group's move job: its assignment group, or the
// adapter's label when it has none.
func hostMoveKey(ib *types.IoBundle) string {
	if ib.AssignmentGroup != "" {
		return ib.AssignmentGroup
	}
	return ib.Phylabel
}

// reconcileHostMove schedules the move a host sharable group needs, after
// updatePortAndPciBackIoBundle has set KeepInHost on every member to keep. It
// returns true when it changed a member's errors.
func reconcileHostMove(ctx *domainContext, key string, list []*types.IoBundle, keep bool) bool {
	changed := false
	if f, failed := ctx.hostMoveFailed[key]; failed {
		switch {
		case f.ToHost != keep:
			delete(ctx.hostMoveFailed, key)
			changed = setGroupErrors(list, types.ErrIoBundleHostMoveFailed{}, false, nil)
		case groupReached(list, f.ToHost):
			delete(ctx.hostMoveFailed, key)
			setGroupErrors(list, types.ErrIoBundleHostMoveFailed{}, false, nil)
			scheduleHostMove(ctx, key, list, f.ToHost)
			return true
		default:
			// An adapter list update replaces the bundles, errors included.
			return setGroupErrors(list, types.ErrIoBundleHostMoveFailed{}, false, []string{f.Msg})
		}
	}
	for _, ib := range list {
		if ib.UsedByUUID != nilUUID {
			return changed
		}
	}
	if keep {
		changed = setGroupErrors(list, types.ErrIoBundleHostMoveWaiting{}, true, nil) || changed
		for _, ib := range list {
			if ib.IsPCIBack {
				scheduleHostMove(ctx, key, list, true)
				break
			}
		}
		return changed
	}
	for _, ib := range list {
		if ib.Error.HardErrorString() != "" {
			return changed
		}
	}
	for _, ib := range list {
		if !ib.IsPCIBack {
			scheduleHostMove(ctx, key, list, false)
			break
		}
	}
	return changed
}

// forgetHostMove drops a failed move of a group the worker no longer
// manages.
func forgetHostMove(ctx *domainContext, key string, list []*types.IoBundle) bool {
	if _, failed := ctx.hostMoveFailed[key]; !failed {
		return false
	}
	delete(ctx.hostMoveFailed, key)
	return setGroupErrors(list, types.ErrIoBundleHostMoveFailed{}, false, nil)
}

// groupReached reports whether every PCI member of the group is where a move
// in that direction takes it: on vfio-pci, or off it.
func groupReached(list []*types.IoBundle, toHost bool) bool {
	for _, ib := range list {
		if ib.PciLong == "" || ib.UsbAddr != "" {
			continue
		}
		if onVfio := pciDriver(ib.PciLong) == "vfio-pci"; onVfio == toHost {
			return false
		}
	}
	return true
}

// pciDriver is the driver a PCI device is bound to, "" for none.
func pciDriver(long string) string {
	target, err := os.Readlink(filepath.Join(hostPCIDevicesDir, long, "driver"))
	if err != nil {
		return ""
	}
	return filepath.Base(target)
}

// sharedHostGroup reports whether ib's assignment group has a member that
// stays with the host (usage Shared); the move worker returns such a group
// to its host driver.
func sharedHostGroup(aa *types.AssignableAdapters, ib *types.IoBundle) bool {
	if types.IsSharedHostDevice(ib) {
		return true
	}
	if ib.AssignmentGroup == "" {
		return false
	}
	return slices.ContainsFunc(aa.LookupIoBundleGroup(ib.AssignmentGroup), types.IsSharedHostDevice)
}

func scheduleHostMove(ctx *domainContext, key string, list []*types.IoBundle, toHost bool) {
	move := hostMove{Group: key, ToHost: toHost}
	var gpus, others []string
	for _, ib := range list {
		switch {
		case ib.PciLong == "" || ib.UsbAddr != "":
		case types.IsHostSharable(ib):
			gpus = append(gpus, ib.PciLong)
		default:
			others = append(others, ib.PciLong)
		}
	}
	// The GPU leaves its host driver first and comes back last: NVIDIA's
	// driver, unbinding or binding a GPU, reads its audio function's driver
	// data as an ALSA sound card (nv_audio_dynamic_power) and panics the
	// kernel when vfio-pci is bound there.
	if toHost {
		move.PciLongs = append(others, gpus...)
	} else {
		move.PciLongs = append(gpus, others...)
	}
	done, err := ctx.hostMoves.TrySubmit(worker.Work{Kind: workHostMove, Key: key, Description: move})
	var inProgress *worker.JobInProgressError
	switch {
	case errors.As(err, &inProgress):
		// The pending move reconciles again when it finishes.
	case err != nil:
		log.Errorf("scheduleHostMove %s: %v", key, err)
	case !done:
		log.Warnf("scheduleHostMove %s: move queue full, retrying later", key)
	}
}

// retryHostMoves re-evaluates the host sharable groups whose move waits (a
// GPU still open, a VM still using it, a failed move), so they are tried
// again. Settled groups are left alone.
func retryHostMoves(ctx *domainContext) {
	done := map[string]bool{}
	changed := false
	for i := range ctx.assignableAdapters.IoBundleList {
		ib := &ctx.assignableAdapters.IoBundleList[i]
		key := hostMoveKey(ib)
		if !types.IsHostSharable(ib) || done[key] || !hostMoveNeeded(ctx, key, ib) {
			continue
		}
		done[key] = true
		changed = updatePortAndPciBackIoBundle(ctx, ib) || changed
	}
	if changed {
		ctx.publishAssignableAdapters()
	}
}

func hostMoveNeeded(ctx *domainContext, key string, ib *types.IoBundle) bool {
	if _, failed := ctx.hostMoveFailed[key]; failed {
		return true
	}
	if ib.UsedByUUID != nilUUID {
		return false
	}
	return (!ib.KeepInHost && !ib.IsPCIBack) ||
		(ib.KeepInHost && ib.IsPCIBack && sharedHostGroup(ctx.assignableAdapters, ib))
}

// hostMoveWorker runs in the worker goroutine: it touches devices only, never
// domainContext state.
func hostMoveWorker(_ interface{}, w worker.Work) worker.WorkResult {
	move := w.Description.(hostMove)
	res := worker.WorkResult{Key: w.Key}
	out := hostMoveResult{Move: move}
	if !move.ToHost {
		holders, err := gpuHolders(move.PciLongs)
		if err != nil {
			log.Warnf("hostMoveWorker %s: finding processes using it: %v", move.Group, err)
		}
		if len(holders) > 0 {
			out.Holders = holders
			res.Description = out
			return res
		}
	}
	for _, long := range move.PciLongs {
		var err error
		if move.ToHost {
			if d := pciDriver(long); d != "" && d != "vfio-pci" {
				continue
			}
			err = withHostMoveTimeout("binding "+long+" to its host driver",
				func() error { return hyper.PCIRelease(long) })
		} else {
			err = withHostMoveTimeout("unbinding "+long+" from its host driver",
				func() error { return hyper.PCIReserve(long) })
		}
		if err != nil {
			res.Error = err
			res.ErrorTime = time.Now()
			res.Description = out
			return res
		}
	}
	out.Moved = true
	if err := runHostDeviceHooks(context.Background()); err != nil {
		log.Errorf("hostMoveWorker %s: %v", move.Group, err)
	}
	res.Description = out
	return res
}

func withHostMoveTimeout(what string, f func() error) error {
	done := make(chan error, 1)
	go func() { done <- f() }()
	select {
	case err := <-done:
		if err != nil {
			return fmt.Errorf("%s: %w", what, err)
		}
		return nil
	case <-time.After(hostMoveTimeout):
		return fmt.Errorf("%s did not finish within %v", what, hostMoveTimeout)
	}
}

// processHostMoveResult runs in the main loop and records what the move did.
func processHostMoveResult(ctxArg interface{}, res worker.WorkResult) error {
	ctx := ctxArg.(*domainContext)
	out := res.Description.(hostMoveResult)
	var list []*types.IoBundle
	for _, long := range out.Move.PciLongs {
		for i := range ctx.assignableAdapters.IoBundleList {
			if ib := &ctx.assignableAdapters.IoBundleList[i]; ib.PciLong == long {
				list = append(list, ib)
			}
		}
	}
	if len(list) == 0 {
		return nil
	}
	switch {
	case res.Error != nil:
		log.Errorf("GPU group %s: %v", out.Move.Group, res.Error)
		if ctx.hostMoveFailed == nil {
			ctx.hostMoveFailed = map[string]hostMoveFailure{}
		}
		ctx.hostMoveFailed[out.Move.Group] = hostMoveFailure{ToHost: out.Move.ToHost, Msg: res.Error.Error()}
		setGroupErrors(list, types.ErrIoBundleHostMoveFailed{}, false, []string{res.Error.Error()})
	case out.Moved:
		for _, ib := range list {
			ib.IsPCIBack = !out.Move.ToHost
		}
		setGroupErrors(list, types.ErrIoBundleHostMoveWaiting{}, true, nil)
		// The usage may have changed while the move ran.
		updatePortAndPciBackIoBundle(ctx, list[0])
	case len(out.Holders) > 0:
		if !list[0].KeepInHost {
			var msgs []string
			for _, ib := range list {
				if types.IsHostSharable(ib) {
					msgs = append(msgs, waitingMessage(ib, out.Holders))
				}
			}
			setGroupErrors(list, types.ErrIoBundleHostMoveWaiting{}, true, msgs)
		}
	}
	ctx.publishAssignableAdapters()
	return nil
}

func waitingMessage(ib *types.IoBundle, holders []gpuHolder) string {
	names := make([]string, 0, len(holders))
	for _, h := range holders {
		names = append(names, h.String())
	}
	return fmt.Sprintf("GPU %s (%s) waits to leave the host: in use by %s",
		ib.Phylabel, ib.PciLong, strings.Join(names, ", "))
}

func setGroupErrors(list []*types.IoBundle, owner error, warning bool, msgs []string) bool {
	changed := false
	for _, ib := range list {
		changed = ib.Error.SetSourceErrors(owner, warning, false, msgs) || changed
	}
	return changed
}

// gpuHolders lists the processes that have one of the devices behind
// pciLongs open: the nvidia node and the DRM nodes. It compares device
// numbers, not paths, so it also sees processes in containers and pods.
func gpuHolders(pciLongs []string) ([]gpuHolder, error) {
	devs := map[uint64]bool{}
	for _, long := range pciLongs {
		if minor, ok := nvidiaDeviceMinor(long); ok {
			devs[unix.Mkdev(nvidiaDeviceMajor, minor)] = true
		}
		nodes, _ := filepath.Glob(filepath.Join(hostPCIDevicesDir, long, "drm", "*", "dev"))
		for _, node := range nodes {
			if dev, ok := readDeviceNumber(node); ok {
				devs[dev] = true
			}
		}
	}
	if len(devs) == 0 {
		return nil, nil
	}
	procs, err := os.ReadDir(hostProcDir)
	if err != nil {
		return nil, err
	}
	var holders []gpuHolder
	for _, p := range procs {
		pid, err := strconv.Atoi(p.Name())
		if err != nil {
			continue
		}
		if processHolds(pid, devs) {
			holders = append(holders, gpuHolder{PID: pid, Comm: processComm(pid), PodUID: processPodUID(pid)})
		}
	}
	sort.Slice(holders, func(i, j int) bool { return holders[i].PID < holders[j].PID })
	return holders, nil
}

func processHolds(pid int, devs map[uint64]bool) bool {
	fdDir := filepath.Join(hostProcDir, strconv.Itoa(pid), "fd")
	fds, err := os.ReadDir(fdDir)
	if err != nil {
		return false // gone, or a kernel thread
	}
	for _, fd := range fds {
		path := filepath.Join(fdDir, fd.Name())
		// Only device nodes: a stat of a file on a dead network
		// filesystem would block the worker for good.
		if target, err := os.Readlink(path); err != nil || !strings.HasPrefix(target, "/dev/") {
			continue
		}
		dev, isChar, err := statDeviceNumber(path)
		if err == nil && isChar && devs[dev] {
			return true
		}
	}
	return false
}

func nvidiaDeviceMinor(pciLong string) (uint32, bool) {
	data, err := os.ReadFile(filepath.Join(nvidiaGPUInfoDir, pciLong, "information"))
	if err != nil {
		return 0, false
	}
	m := regexp.MustCompile(`(?m)^Device Minor:\s*(\d+)`).FindSubmatch(data)
	if m == nil {
		return 0, false
	}
	minor, err := strconv.ParseUint(string(m[1]), 10, 32)
	return uint32(minor), err == nil
}

func readDeviceNumber(path string) (uint64, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	majStr, minStr, ok := strings.Cut(strings.TrimSpace(string(data)), ":")
	if !ok {
		return 0, false
	}
	maj, err1 := strconv.ParseUint(majStr, 10, 32)
	min, err2 := strconv.ParseUint(minStr, 10, 32)
	if err1 != nil || err2 != nil {
		return 0, false
	}
	return unix.Mkdev(uint32(maj), uint32(min)), true
}

func processComm(pid int) string {
	data, _ := os.ReadFile(filepath.Join(hostProcDir, strconv.Itoa(pid), "comm"))
	return strings.TrimSpace(string(data))
}

var podUIDRe = regexp.MustCompile(`pod([0-9a-f]{8}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{12})`)

func processPodUID(pid int) string {
	data, _ := os.ReadFile(filepath.Join(hostProcDir, strconv.Itoa(pid), "cgroup"))
	m := podUIDRe.FindSubmatch(data)
	if m == nil {
		return ""
	}
	return strings.ReplaceAll(string(m[1]), "_", "-")
}

func statCharDevice(path string) (uint64, bool, error) {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return 0, false, err
	}
	return uint64(st.Rdev), st.Mode&unix.S_IFMT == unix.S_IFCHR, nil
}

// runHostDeviceHooks runs the vendor hooks after devices moved between their
// host driver and vfio-pci, e.g. pkg/nvidia's, which regenerates the host CDI
// spec. A failing hook is logged; it does not undo the move.
func runHostDeviceHooks(ctx context.Context) error {
	hooks, err := filepath.Glob(hostDeviceHooksGlob)
	if err != nil {
		return err
	}
	sort.Strings(hooks)
	for _, hook := range hooks {
		if st, err := os.Stat(hook); err != nil || st.IsDir() || st.Mode()&0o111 == 0 {
			continue
		}
		hctx, cancel := context.WithTimeout(ctx, hostDeviceHookTimeout)
		out, err := exec.CommandContext(hctx, hook).CombinedOutput()
		cancel()
		if err != nil {
			log.Errorf("host device hook %s: %v: %s", hook, err, out)
		} else {
			log.Noticef("host device hook %s: %s", hook, out)
		}
	}
	return nil
}
