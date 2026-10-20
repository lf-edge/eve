// Copyright (c) 2017-2020 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package hypervisor

import (
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"time"

	v2stats "github.com/containerd/cgroups/v3/cgroup2/stats"
	"github.com/lf-edge/eve/pkg/pillar/containerd"
	"github.com/lf-edge/eve/pkg/pillar/types"
	"github.com/opencontainers/runtime-spec/specs-go"

	uuid "github.com/satori/go.uuid"
	"github.com/sirupsen/logrus"
)

const (
	vifsDir string = "/run/tasks/vifs"

	//ContainerdHypervisorName is a name of containerd hypervisor
	ContainerdHypervisorName = "containerd"
)

type ctrdContext struct {
	domCounter int
	PCI        map[string]bool
	ctrdClient *containerd.Client
}

func initContainerd() (*ctrdContext, error) {
	ctrdClient, err := containerd.NewContainerdClient(false)
	if err != nil {
		return nil, err
	}
	return &ctrdContext{
		domCounter: 0,
		PCI:        map[string]bool{},
		ctrdClient: ctrdClient,
	}, nil
}

func newContainerd() Hypervisor {
	if ret, err := initContainerd(); err != nil {
		logrus.Fatalf("couldn't initialize containerd (this should not happen): %v. Exiting.", err)
		return nil // it really never returns on account of above
	} else {
		return ret
	}
}

// CountMemOverhead returns the memory overhead for a domain: no VMM, but the
// allowance of the domain's helpers, its containerd shim.
func (ctx ctrdContext) CountMemOverhead(domainName string, domainUUID uuid.UUID, domainRAMMemory int64, vmmMaxMem int64,
	domainMaxCpus int64, domainVCpus int64, domainIoAdapterList []types.IoAdapter, aa *types.AssignableAdapters,
	globalConfig *types.ConfigItemValueMap) (uint64, error) {
	return types.DomainHelpersMemory, nil
}

func (ctx ctrdContext) GetCapabilities() (*types.Capabilities, error) {
	//we are here because no /dev/kvm exists
	return &types.Capabilities{
		HWAssistedVirtualization: false,
		IOVirtualization:         false,
		CPUPinning:               false,
		UseVHost:                 false,
	}, nil
}

func (ctx ctrdContext) Name() string {
	return ContainerdHypervisorName
}

func (ctx ctrdContext) Task(status *types.DomainStatus) types.Task {
	return ctx
}

func (ctx ctrdContext) setupSpec(status *types.DomainStatus, config *types.DomainConfig,
	volume string) (containerd.OCISpec, error) {
	spec, err := ctx.ctrdClient.NewOciSpec(status.DomainName, config.Service)
	if err != nil {
		logError("failed to create OCI spec for domain %s: %v", status.DomainName, err)
		return nil, err
	}

	if err := spec.UpdateFromVolume(volume); err != nil {
		logError("failed to update OCI spec for domain %s: %v", status.DomainName, err)
		return nil, err
	}
	spec.UpdateFromDomain(config, status)
	spec.UpdateMounts(status.DiskStatusList)
	spec.UpdateVifList(config.VifList)
	spec.UpdateEnvVar(status.EnvVariables, status.ExpandEnvVariables)

	return spec, nil
}

func (ctx ctrdContext) Setup(status types.DomainStatus, config types.DomainConfig,
	aa *types.AssignableAdapters, globalConfig *types.ConfigItemValueMap, file *os.File) error {
	if status.OCIConfigDir == "" {
		return logError("failed to run domain %s: not based on an OCI image", status.DomainName)
	}

	spec, err := ctx.setupSpec(&status, &config, status.OCIConfigDir)
	if err != nil {
		return logError("setting up OCI spec for domain %s failed %v", status.DomainName, err)
	}

	err = spec.UpdateWithIoBundles(&config, aa, status.DomainId)
	if err != nil {
		return fmt.Errorf("updating spec with ioBundles failed: %v", err)
	}

	// we use patched version of dhcpcd with /etc/resolv.conf.new
	vifsTaskResolv := filepath.Join(vifsDir, status.DomainName, "etc", "resolv.conf.new")
	err = os.MkdirAll(filepath.Dir(vifsTaskResolv), 0755)
	if err != nil {
		return logError("Failed to create directory for vifs task %s with err: %s",
			filepath.Dir(vifsTaskResolv), err)
	}
	f, err := os.OpenFile(vifsTaskResolv, os.O_WRONLY|os.O_CREATE|os.O_SYNC, 0755)
	if err != nil {
		return logError("Failed creating empty resolv.conf.new file %s with err: %s", vifsTaskResolv, err)
	}
	defer f.Close()

	spec.Get().Mounts = append(spec.Get().Mounts, specs.Mount{
		Type:        "bind",
		Source:      vifsTaskResolv,
		Destination: "/etc/resolv.conf",
		Options:     []string{"rbind", "ro"}})

	if err := spec.CreateContainer(true); err != nil {
		return logError("Failed to create container for task %s from %v: %v", status.DomainName, config, err)
	}

	return nil
}

func (ctx ctrdContext) Create(domainName string, cfgFilename string, config *types.DomainConfig) (int, error) {
	// if we are here we may need to get rid of the wedged, stale task just in case
	// we are ignoring error here since it is cheaper to always call this as opposed
	// to figure out if there's a wedged task (IOW, error could simply mean there was
	// nothing to kill)
	ctrdCtx, done := ctx.ctrdClient.CtrNewUserServicesCtx()
	defer done()
	_ = ctx.ctrdClient.CtrStopContainer(ctrdCtx, domainName, true)

	task, err := ctx.ctrdClient.CtrCreateTask(ctrdCtx, domainName, ctx.ctrdClient.CtrLogIOCreator(domainName))
	if err != nil {
		return math.MinInt, logError("failed to create task: %v", err)
	}

	return int(task.Pid()), err
}

func (ctx ctrdContext) Start(domainName string) error {
	ctrdCtx, done := ctx.ctrdClient.CtrNewUserServicesCtx()
	defer done()
	err := ctx.ctrdClient.CtrStartTask(ctrdCtx, domainName)
	if err != nil {
		return err
	}

	// now lets wait for task to reach a steady state or for >10sec to elapse
	for i := 0; i < 10; i++ {
		_, _, status, err := ctx.ctrdClient.CtrContainerInfo(ctrdCtx, domainName)
		if err == nil && (status == "running" || status == "stopped" || status == "paused") {
			return nil
		}
		time.Sleep(time.Second)
	}

	return fmt.Errorf("task %s couldn't reach a steady state in time", domainName)
}

func (ctx ctrdContext) Stop(domainName string, force bool) error {
	ctrdCtx, done := ctx.ctrdClient.CtrNewUserServicesCtx()
	defer done()
	return ctx.ctrdClient.CtrStopContainer(ctrdCtx, domainName, force)
}

func (ctx ctrdContext) Delete(domainName string) error {
	ctrdCtx, done := ctx.ctrdClient.CtrNewUserServicesCtx()
	defer done()
	if err := ctx.ctrdClient.CtrDeleteContainer(ctrdCtx, domainName); err != nil {
		return err
	}
	if persistentSnapshotExists, _ := ctx.ctrdClient.CtrSnapshotExists(ctrdCtx, domainName); persistentSnapshotExists {
		if err := ctx.ctrdClient.CtrRemoveSnapshot(ctrdCtx, domainName); err != nil {
			return err
		}
	}
	vifsTaskDir := filepath.Join(vifsDir, domainName)
	if err := os.RemoveAll(vifsTaskDir); err != nil {
		return logError("cannot clear vifs task dir %s: %v", vifsTaskDir, err)
	}
	return nil
}

// Cleanup deletes stale containers if exists
func (ctx ctrdContext) Cleanup(domainName string) error {
	ctrdCtx, done := ctx.ctrdClient.CtrNewUserServicesCtx()
	defer done()
	container, _ := ctx.ctrdClient.CtrLoadContainer(ctrdCtx, domainName)
	if container != nil {
		if err := ctx.Delete(domainName); err != nil {
			return err
		}
	}
	if persistentSnapshotExists, _ := ctx.ctrdClient.CtrSnapshotExists(ctrdCtx, domainName); persistentSnapshotExists {
		if err := ctx.ctrdClient.CtrRemoveSnapshot(ctrdCtx, domainName); err != nil {
			return err
		}
	}
	return nil
}

func (ctx ctrdContext) Annotations(domainName string) (map[string]string, error) {
	ctrdCtx, done := ctx.ctrdClient.CtrNewUserServicesCtx()
	defer done()
	return ctx.ctrdClient.CtrGetAnnotations(ctrdCtx, domainName)
}

// WatchCrash: containers have no VM-crash (mode A) concept; the default is no
// crash channel. KvmContext overrides this. Also the embedded default for the
// kubevirt context.
func (ctx ctrdContext) WatchCrash(_ string) <-chan types.DomainCrashEvent {
	return nil
}

// DumpGuestMemory is a KVM/QMP-only primitive; unsupported for plain containers.
func (ctx ctrdContext) DumpGuestMemory(_ string, _ io.Writer) error {
	return fmt.Errorf("DumpGuestMemory not supported by this hypervisor")
}

// GetDomainRunState has no meaning for a container task.
func (ctx ctrdContext) GetDomainRunState(_ string) (string, error) {
	return "", nil
}

func (ctx ctrdContext) Info(domainName string) (int, types.SwState, error) {
	ctrdCtx, done := ctx.ctrdClient.CtrNewUserServicesCtx()
	defer done()
	effectiveDomainID, exit, status, err := ctx.ctrdClient.CtrContainerInfo(ctrdCtx, domainName)
	if err != nil {
		return 0, types.UNKNOWN, nil
	}

	if status == "stopped" && exit != 0 {
		return 0, types.BROKEN, logError("task broke with exit status %d", exit)
	}
	// When the status is "unknown", it typically indicates a communication issue between containerd and the task.
	// This is generally a temporary state, so rather than returning an error, we’ll maintain the last known valid state.
	// The goal is to keep the application running without marking it as broken or terminating it unnecessarily.
	// Todo: Send an alert to the user that the task is in an unknown state, even after the retries.
	if status == "unknown" {
		logrus.Errorf("task %s is in %s state", domainName, status)
	}

	stateMap := map[string]types.SwState{
		"created": types.INSTALLED,
		"running": types.RUNNING,
		"pausing": types.PAUSING,
		"paused":  types.PAUSED,
		"stopped": types.HALTED,
		"unknown": types.UNKNOWN,
	}

	if effectiveDomainState, matched := stateMap[status]; !matched {
		err := fmt.Errorf("task %s happens to be in an unexpected state %s",
			domainName, status)
		logrus.Error(err)
		return effectiveDomainID, types.BROKEN, err
	} else {
		return effectiveDomainID, effectiveDomainState, nil
	}
}

func (ctx ctrdContext) PCIReserve(long string) error {
	if ctx.PCI[long] {
		return fmt.Errorf("PCI %s is already reserved", long)
	} else {
		ctx.PCI[long] = true
		return nil
	}
}

func (ctx ctrdContext) PCIRelease(long string) error {
	if !ctx.PCI[long] {
		return fmt.Errorf("PCI %s is not reserved", long)
	} else {
		ctx.PCI[long] = false
		return nil
	}
}

func (ctx ctrdContext) PCISameController(id1 string, id2 string) bool {
	return types.PCISameController(id1, id2)
}

func (ctx ctrdContext) GetHostCPUMem() (types.HostMemory, error) {
	return selfDomCPUMem()
}

const nanoSecToSec uint64 = 1000000000

func (ctx ctrdContext) GetDomsCPUMem() (map[string]types.DomainMetric, error) {
	res := map[string]types.DomainMetric{}
	ctrdCtx, done := ctx.ctrdClient.CtrNewUserServicesCtx()
	defer done()

	ids, err := ctx.ctrdClient.CtrListTaskIds(ctrdCtx)
	if err != nil {
		return nil, err
	}

	for _, id := range ids {
		metric, err := ctx.ctrdClient.CtrGetContainerMetrics(ctrdCtx, id)
		if err != nil {
			logrus.Errorf("GetDomsCPUMem failed with error %v", err)
			res[id] = types.DomainMetric{CPUScaled: 1}
			continue
		}
		res[id] = domainMetric(metric)
	}
	return res, nil
}

// domainMetric converts a task's cgroup v2 metrics into the DomainMetric
// pillar reports. A task without a memory limit reports UsageLimit
// math.MaxUint64, which counts as no allocation.
func domainMetric(m *v2stats.Metrics) types.DomainMetric {
	var usedMem, maxUsedMem, availMem, totalMem uint32
	var usedMemPerc float64
	var cpuTotal uint64

	if m.Memory == nil {
		logrus.Errorf("GetDomsCPUMem nil returned in metric.Memory: %v", m)
	} else {
		usedMem = uint32(roundFromBytesToMbytes(m.Memory.Usage))
		maxUsedMem = uint32(roundFromBytesToMbytes(m.Memory.MaxUsage))
		if m.Memory.UsageLimit != math.MaxUint64 {
			totalMem = uint32(roundFromBytesToMbytes(m.Memory.UsageLimit))
		}
		if totalMem > usedMem {
			availMem = totalMem - usedMem
		}
		if totalMem != 0 {
			usedMemPerc = float64(100 * float32(usedMem) / float32(totalMem))
		}
	}
	if m.CPU == nil {
		logrus.Errorf("GetDomsCPUMem nil returned in metric.CPU: %v", m)
	} else {
		cpuTotal = m.CPU.UsageUsec * 1000
	}

	return types.DomainMetric{
		UUIDandVersion:    types.UUIDandVersion{},
		CPUTotalNs:        cpuTotal, // Caller will scale
		CPUScaled:         1,
		AllocatedMB:       totalMem,
		UsedMemory:        usedMem,
		MaxUsedMemory:     maxUsedMem,
		AvailableMemory:   availMem,
		UsedMemoryPercent: usedMemPerc,
		OOMKills:          m.GetMemoryEvents().GetOomKill(),
	}
}

func (ctx ctrdContext) VirtualTPMSetup(domainName string, wp *types.WatchdogParam) error {
	return fmt.Errorf("not implemented")
}

func (ctx ctrdContext) VirtualTPMTerminate(domainName string, wp *types.WatchdogParam) error {
	return fmt.Errorf("not implemented")
}

func (ctx ctrdContext) VirtualTPMTeardown(domainName string, wp *types.WatchdogParam) error {
	return fmt.Errorf("not implemented")
}

func (ctx ctrdContext) OemWindowsLicenseKeySetup(wlk *types.OemWindowsLicenseKeyInfo) error {
	return fmt.Errorf("not implemented")
}
