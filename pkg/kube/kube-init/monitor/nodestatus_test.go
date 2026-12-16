// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package monitor

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/lf-edge/eve/pkg/pillar/types"
)

// TestStatusChanges guards the check that keeps an unchanged tick from
// writing, and makes a recreated node object get its annotations again.
// Recovery status changes rarely and the tick runs every 15 seconds, so
// patching regardless would be a steady stream of writes into etcd
// carrying no new information.
func TestStatusChanges(t *testing.T) {
	const rec, wtn, dev = types.NodeRecoveryAnnotation,
		types.NodeWitnessAnnotation, types.NodeDeviceNameAnnotation
	cases := []struct {
		name       string
		wanted     map[string]string
		current    map[string]string
		wantSet    map[string]string
		wantRemove []string
	}{
		{"nothing wanted, nothing held", nil, nil, map[string]string{}, nil},
		{"already in place", map[string]string{dev: "Edge-Dev1"},
			map[string]string{dev: "Edge-Dev1"}, map[string]string{}, nil},
		{"node object recreated", map[string]string{dev: "Edge-Dev1"},
			map[string]string{}, map[string]string{dev: "Edge-Dev1"}, nil},
		{"value differs", map[string]string{dev: "b"},
			map[string]string{dev: "a"}, map[string]string{dev: "b"}, nil},
		{"stale owned annotation removed", map[string]string{dev: "a"},
			map[string]string{dev: "a", rec: "{}", wtn: "{}"},
			map[string]string{}, []string{rec, wtn}},
		{"foreign annotation left alone", map[string]string{dev: "a"},
			map[string]string{dev: "a", "other": "x"}, map[string]string{}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			set, remove := statusChanges(c.wanted, c.current)
			if !reflect.DeepEqual(set, c.wantSet) {
				t.Errorf("set = %v, want %v", set, c.wantSet)
			}
			if !reflect.DeepEqual(remove, c.wantRemove) {
				t.Errorf("remove = %v, want %v", remove, c.wantRemove)
			}
		})
	}
}

// TestRecoveryStatus pins when a node has a recovery status to report. A
// node that was never the seed holds a bump pending, so its applied
// generation trails the controller's with nothing owed, and reporting it
// would show a recovery that is not happening.
func TestRecoveryStatus(t *testing.T) {
	at := time.Date(2026, 10, 29, 18, 12, 38, 0, time.UTC)
	begun := at.Add(time.Hour)
	cases := []struct {
		name       string
		state      recoveryState
		wantNil    bool
		applied    uint32
		converging bool
		transition time.Time
		wantErr    bool
	}{
		{"never recorded", recoveryState{}, true, 0, false, time.Time{}, false},
		{"seed at its generation", recoveryState{applied: 1, recorded: true, asSeed: true, appliedAt: at},
			false, 1, false, at, false},
		{"non-seed holding a pending bump", recoveryState{applied: 0, recorded: true, appliedAt: at},
			true, 0, false, time.Time{}, false},
		{"non-seed converging", recoveryState{applied: 0, recorded: true, appliedAt: at, intent: &begun},
			false, 0, true, begun, false},
		{"seed converging", recoveryState{applied: 1, recorded: true, asSeed: true, appliedAt: at, intent: &begun},
			false, 1, true, begun, false},
		{"non-seed with a failure", recoveryState{applied: 0, recorded: true, appliedAt: at, failure: "rejected"},
			false, 0, false, at, true},
		{"failure before anything was recorded", recoveryState{failure: "rejected"},
			false, 0, false, time.Time{}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := c.state.status()
			if c.wantNil {
				if got != nil {
					t.Fatalf("status() = %+v, want nil", got)
				}
				return
			}
			if got == nil {
				t.Fatal("status() = nil, want a status")
			}
			if got.AppliedGeneration != c.applied || got.Converging != c.converging ||
				!got.LastTransitionAt.Equal(c.transition) || (got.Error.Error != "") != c.wantErr {
				t.Errorf("status() = %+v, want applied %d converging %v at %v error %v",
					got, c.applied, c.converging, c.transition, c.wantErr)
			}
		})
	}
}

// TestRecoveryStatusErrorTime pins that a failure is reported with the
// time it was recorded: a fresh time on every tick would change the
// annotation each time and patch the Node every tick.
func TestRecoveryStatusErrorTime(t *testing.T) {
	at := time.Date(2026, 10, 29, 18, 12, 38, 0, time.UTC)
	s := recoveryState{failure: "rejected", failureAt: at}
	first, second := s.status(), s.status()
	if !first.Error.ErrorTime.Equal(at) || !second.Error.ErrorTime.Equal(at) {
		t.Errorf("error times %v, %v, want %v", first.Error.ErrorTime,
			second.Error.ErrorTime, at)
	}
}

// TestStatusPatch checks that a removed annotation is a null in the merge
// patch, which is what deletes it, and that the others are set.
func TestStatusPatch(t *testing.T) {
	patch, err := statusPatch(map[string]string{"set": "v"}, []string{"gone"})
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Metadata struct {
			Annotations map[string]*string
		}
	}
	if err := json.Unmarshal(patch, &got); err != nil {
		t.Fatal(err)
	}
	ann := got.Metadata.Annotations
	if v, ok := ann["set"]; !ok || v == nil || *v != "v" {
		t.Errorf("set annotation = %v, want v", v)
	}
	if v, ok := ann["gone"]; !ok || v != nil {
		t.Errorf("removed annotation = %v present %v, want an explicit null", v, ok)
	}
}

// TestNodeName checks that the node the status is stamped on is addressed
// by the name k3s registers it under. A device name such as "Dell-XC630-1"
// is not a valid node name, and patching it fails with NotFound on every
// tick, so the status never reaches the controller.
func TestNodeName(t *testing.T) {
	for deviceName, want := range map[string]string{
		"Dell-XC630-1": "dell-xc630-1",
		"edge_dev_2":   "edge-dev-2",
		"edge-dev3":    "edge-dev3",
	} {
		if got := New(deviceName, "", "", false).nodeName(); got != want {
			t.Errorf("nodeName() for device %q = %q, want %q", deviceName, got, want)
		}
	}
}
