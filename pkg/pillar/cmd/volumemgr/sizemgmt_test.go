// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package volumemgr

import (
	"testing"

	"github.com/lf-edge/eve/pkg/pillar/base"
	"github.com/lf-edge/eve/pkg/pillar/types"
	"github.com/sirupsen/logrus"
)

func TestTrimCredit(t *testing.T) {
	tests := []struct {
		name                                     string
		trimmable, poolAvail, margin, usedByDom0 uint64
		want                                     uint64
	}{
		{"all of it when the pool has room", 100, 1000, 100, 500, 100},
		{"limited by the pool beyond the margin", 100, 150, 100, 500, 50},
		{"pool at the margin", 100, 100, 100, 500, 0},
		{"pool below the margin does not wrap", 100, 50, 100, 500, 0},
		{"limited by the overhead", 100, 1000, 100, 30, 30},
		{"nothing trimmable", 0, 1000, 100, 500, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := trimCredit(tt.trimmable, tt.poolAvail, tt.margin, tt.usedByDom0)
			if got != tt.want {
				t.Errorf("trimCredit(%d, %d, %d, %d) = %d, want %d",
					tt.trimmable, tt.poolAvail, tt.margin, tt.usedByDom0, got, tt.want)
			}
		})
	}
}

// Blocks the vault filesystem freed but ZFS still counts show up in
// UsageStat.Used and nowhere in appDiskUsage, so they are charged as EVE
// overhead and can exhaust the remaining space. Taking them out of the overhead
// must restore it, but only while the ZFS pool has room beyond the margin.
func TestComputeRemainingSpaceTrimmable(t *testing.T) {
	log = base.NewSourceLogObject(logrus.StandardLogger(), "test-volumemgr", 0)
	gc := types.DefaultConfigItemValueMap()

	const (
		total    = uint64(12 << 40)
		reserved = uint64(10 << 40)
		appUsage = uint64(4 << 40)
		realEVE  = uint64(10 << 30)
		ghosts   = uint64(2 << 40)
		margin   = total / 100 * 5
	)
	remaining := func(extraUsed, trimmable, poolAvail uint64) uint64 {
		t.Helper()
		got, err := computeRemainingSpace(gc, &types.UsageStat{
			Total: total, Used: appUsage + realEVE + extraUsed},
			appUsage, reserved, trimmable, poolAvail)
		if err != nil {
			t.Fatalf("computeRemainingSpace: %v", err)
		}
		return got
	}

	clean := remaining(0, 0, 0)
	if clean == 0 {
		t.Fatalf("remaining is 0 without untrimmed blocks")
	}
	if got := remaining(ghosts, 0, 0); got != 0 {
		t.Fatalf("remaining = %d with %d untrimmed bytes not credited, want 0",
			got, ghosts)
	}
	if got := remaining(ghosts, ghosts, 5<<40); got != clean {
		t.Errorf("remaining = %d with the untrimmed bytes credited, want %d",
			got, clean)
	}
	if got := remaining(ghosts, ghosts, margin); got != 0 {
		t.Errorf("remaining = %d with the pool at the margin, want 0", got)
	}
	partial := remaining(ghosts, ghosts, margin+1<<40)
	if partial == 0 || partial >= clean {
		t.Errorf("remaining = %d with a pool that covers half of the untrimmed bytes, want between 0 and %d",
			partial, clean)
	}

	gc.SetGlobalValueInt(types.VaultTrimCreditMarginPercent, 0)
	if got := remaining(ghosts, ghosts, ghosts); got != clean {
		t.Errorf("remaining = %d with no margin and a pool that holds the untrimmed bytes, want %d",
			got, clean)
	}
	gc.SetGlobalValueInt(types.VaultTrimCreditMarginPercent, 100)
	if got := remaining(ghosts, ghosts, 5<<40); got != 0 {
		t.Errorf("remaining = %d with the margin at 100%%, want 0", got)
	}
}
