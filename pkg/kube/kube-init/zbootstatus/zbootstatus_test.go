// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package zbootstatus

import (
	"testing"

	"github.com/lf-edge/eve/pkg/pillar/types"
)

func partition(label, state string, current bool) types.ZbootStatus {
	return types.ZbootStatus{PartitionLabel: label, PartitionState: state, CurrentPartition: current}
}

func TestNoDeliveryIsNotCommitted(t *testing.T) {
	ResetForTest()
	t.Cleanup(ResetForTest)
	if _, ok := Current(); ok {
		t.Error("Current() ok=true with nothing delivered")
	}
	if CurrentPartitionCommitted() {
		t.Error("committed with nothing delivered")
	}
}

func TestCommittedFollowsTheCurrentPartition(t *testing.T) {
	for _, tt := range []struct {
		state string
		want  bool
	}{
		{"active", true},
		{"inprogress", false},
		{"updating", false},
		{"unused", false},
	} {
		t.Run(tt.state, func(t *testing.T) {
			ResetForTest()
			t.Cleanup(ResetForTest)
			handleCreate(nil, "IMGA", partition("IMGA", tt.state, true))
			// The other partition's state says nothing about this one.
			handleCreate(nil, "IMGB", partition("IMGB", "active", false))
			if got := CurrentPartitionCommitted(); got != tt.want {
				t.Errorf("current partition %s: committed = %v, want %v", tt.state, got, tt.want)
			}
		})
	}
}

// Only the other partition delivered: nothing is known about the running
// one.
func TestNoCurrentPartitionIsNotCommitted(t *testing.T) {
	ResetForTest()
	t.Cleanup(ResetForTest)
	handleCreate(nil, "IMGB", partition("IMGB", "active", false))
	if _, ok := Current(); ok {
		t.Error("Current() ok=true with no entry flagged CurrentPartition")
	}
	if CurrentPartitionCommitted() {
		t.Error("committed with no entry flagged CurrentPartition")
	}
}

func TestCommitIsSeenOnModify(t *testing.T) {
	ResetForTest()
	t.Cleanup(ResetForTest)
	handleCreate(nil, "IMGB", partition("IMGB", "inprogress", true))
	if CurrentPartitionCommitted() {
		t.Fatal("committed while inprogress")
	}
	handleModify(nil, "IMGB", partition("IMGB", "active", true), nil)
	if !CurrentPartitionCommitted() {
		t.Error("not committed after the partition went active")
	}
	handleDelete(nil, "IMGB", nil)
	if CurrentPartitionCommitted() {
		t.Error("committed after the entry was deleted")
	}
}

// Every change wakes a subscriber, a burst wakes it once, and a cancelled
// subscriber is no longer woken.
func TestSubscribeIsWokenByChanges(t *testing.T) {
	ResetForTest()
	t.Cleanup(ResetForTest)
	ch, cancel := Subscribe()
	woken := func() bool {
		select {
		case <-ch:
			return true
		default:
			return false
		}
	}

	if woken() {
		t.Fatal("woken before any change")
	}
	handleCreate(nil, "IMGA", partition("IMGA", "inprogress", true))
	handleModify(nil, "IMGA", partition("IMGA", "active", true), nil)
	if !woken() {
		t.Fatal("not woken by a change")
	}
	if woken() {
		t.Error("a burst of changes woke the subscriber more than once")
	}
	SetForTest(partition("IMGA", "inprogress", true))
	if !woken() {
		t.Error("not woken by SetForTest")
	}
	handleDelete(nil, "IMGA", nil)
	if !woken() {
		t.Error("not woken by a delete")
	}

	cancel()
	handleCreate(nil, "IMGA", partition("IMGA", "active", true))
	if woken() {
		t.Error("woken after cancel")
	}
}
