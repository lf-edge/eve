// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package assignableadapters

import (
	"testing"

	"github.com/lf-edge/eve/pkg/pillar/types"
)

func resetForTest(t *testing.T) {
	t.Helper()
	mu.Lock()
	have = false
	cached = types.AssignableAdapters{}
	mu.Unlock()
}

func TestGetBeforeAndAfterDelivery(t *testing.T) {
	resetForTest(t)
	if _, ok := Get(); ok {
		t.Fatal("Get() ok=true before any delivery")
	}

	want := types.AssignableAdapters{
		Initialized:  true,
		IoBundleList: []types.IoBundle{{Phylabel: "VGA2", PciLong: "0000:7a:00.0", KeepInHost: true}},
	}
	handleCreate(nil, "global", want)
	got, ok := Get()
	if !ok || !got.Initialized || len(got.IoBundleList) != 1 || got.IoBundleList[0].PciLong != "0000:7a:00.0" {
		t.Fatalf("Get() = %+v, %v after Create", got, ok)
	}

	want.IoBundleList[0].KeepInHost = false
	handleModify(nil, "global", want, nil)
	if got, _ := Get(); got.IoBundleList[0].KeepInHost {
		t.Fatalf("Get() did not follow Modify: %+v", got)
	}

	handleDelete(nil, "global", nil)
	if _, ok := Get(); ok {
		t.Fatal("Get() ok=true after Delete")
	}
}
