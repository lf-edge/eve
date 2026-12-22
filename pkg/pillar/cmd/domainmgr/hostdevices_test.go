// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package domainmgr

import (
	"sync"
	"testing"

	zcommon "github.com/lf-edge/eve-api/go/evecommon"
	"github.com/lf-edge/eve/pkg/pillar/hypervisor"
	"github.com/lf-edge/eve/pkg/pillar/types"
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
	if r.block != nil {
		<-r.block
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

// gpuGroupCtx is a domainmgr context with VGA access on and one assignment
// group: a GPU with the given usage and its audio function.
func gpuGroupCtx(usage zcommon.PhyIoMemberUsage) *domainContext {
	return &domainContext{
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
	ctx := gpuGroupCtx(zcommon.PhyIoMemberUsage_PhyIoUsageShared)

	updatePortAndPciBackIoBundle(ctx, &ctx.assignableAdapters.IoBundleList[0])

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
	ctx := gpuGroupCtx(usage)

	updatePortAndPciBackIoBundle(ctx, &ctx.assignableAdapters.IoBundleList[0])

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
	ctx := gpuGroupCtx(zcommon.PhyIoMemberUsage_PhyIoUsageShared)

	updatePortAndPciBackIoBundle(ctx, &ctx.assignableAdapters.IoBundleList[0])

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
