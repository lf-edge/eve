// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package monitor

import (
	"context"
	"io/fs"
	"slices"
	"sync"
	"testing"
	"time"

	uuid "github.com/satori/go.uuid"

	"github.com/lf-edge/eve/pkg/kube/kube-init/encconfig"
	"github.com/lf-edge/eve/pkg/kube/kube-init/encstatus"
	"github.com/lf-edge/eve/pkg/kube/kube-init/zbootstatus"
	"github.com/lf-edge/eve/pkg/pillar/types"
)

// The watchdog restarts a recorded containerd that has exited even though
// its socket file is still there, and one whose socket is gone. Whether a
// live one without a socket is stopped is prereqs.RestartContainerd's call.
// With no record, ContainerdExited is false, so only a missing socket
// counts.
func TestContainerdRestartReason(t *testing.T) {
	for _, tt := range []struct {
		name    string
		exited  bool
		sockErr error
		restart bool
	}{
		{"healthy", false, nil, false},
		{"crashed, socket file left", true, nil, true},
		{"socket missing", false, fs.ErrNotExist, true},
		{"crashed, socket gone", true, fs.ErrNotExist, true},
		{"socket unreadable", false, fs.ErrPermission, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := containerdRestartReason(tt.exited, tt.sockErr)
			if (got != "") != tt.restart {
				t.Errorf("containerdRestartReason(%v, %v) = %q, want restart %v",
					tt.exited, tt.sockErr, got, tt.restart)
			}
		})
	}
}

// While the running partition is not committed, neither transition runs:
// both persist the cluster-mode marker, which the release EVE falls back
// to would find set or cleared with no transition run. Waiting for
// zedkube writes nothing, committed or not.
func TestNextClusterChange(t *testing.T) {
	for _, tt := range []struct {
		name                                string
		encExists, configPresent, inCluster bool
		want, wantUncommitted               clusterChange
	}{
		{"steady single", false, false, false, clusterNoChange, clusterNoChange},
		{"steady cluster", true, true, true, clusterNoChange, clusterNoChange},
		{"status late after a reboot", false, true, true, clusterWaitForZedkube, clusterWaitForZedkube},
		{"cluster withdrawn", false, false, true, clusterToSingle, clusterChangeDeferred},
		{"cluster created", true, true, false, clusterToCluster, clusterChangeDeferred},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := nextClusterChange(tt.encExists, tt.configPresent, tt.inCluster, true); got != tt.want {
				t.Errorf("committed: %v, want %v", got, tt.want)
			}
			if got := nextClusterChange(tt.encExists, tt.configPresent, tt.inCluster, false); got != tt.wantUncommitted {
				t.Errorf("not committed: %v, want %v", got, tt.wantUncommitted)
			}
		})
	}
}

// watchRecord is what a clusterWatch under test wrote and signalled.
type watchRecord struct {
	mu      sync.Mutex
	modes   []bool
	signals []RestartReason
}

func (r *watchRecord) get() ([]bool, []RestartReason) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.modes), slices.Clone(r.signals)
}

// startClusterWatch runs ClusterConfig's loop on the real EdgeNodeClusterStatus
// and ZbootStatus caches and their change channels, recording the marker
// writes and the signals instead of making them.
func startClusterWatch(t *testing.T, inCluster bool) *watchRecord {
	t.Helper()
	r := &watchRecord{}
	w := &clusterWatch{
		inClusterMode: inCluster,
		setMode: func(on bool) error {
			r.mu.Lock()
			r.modes = append(r.modes, on)
			r.mu.Unlock()
			return nil
		},
		signal: func(reason RestartReason, _ string) {
			r.mu.Lock()
			r.signals = append(r.signals, reason)
			r.mu.Unlock()
		},
	}
	encCh, cancelEnc := encstatus.Subscribe()
	commitCh, cancelCommit := zbootstatus.Subscribe()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_ = w.run(ctx, encCh, commitCh)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
		cancelEnc()
		cancelCommit()
	})
	return r
}

// TestClusterConfigWaitsForTheCommit: a cluster change that arrives while
// the running partition is not committed, from boot on and in every
// update test window, writes no marker and signals nothing until the
// commit; then ClusterConfig decides again from the current state. A
// committed partition defers nothing.
func TestClusterConfigWaitsForTheCommit(t *testing.T) {
	cluster := types.EdgeNodeClusterStatus{
		ClusterID: types.UUIDandVersion{UUID: uuid.FromStringOrNil("11111111-2222-3333-4444-555555555555")},
	}
	running := func(state string) types.ZbootStatus {
		return types.ZbootStatus{PartitionLabel: "IMGB", PartitionState: state, CurrentPartition: true}
	}
	for _, tt := range []struct {
		name       string
		partState  string // "" for no delivery
		present    bool   // EdgeNodeClusterStatus and Config present
		inCluster  bool
		wantMode   bool
		wantSignal RestartReason
	}{
		{"created, under test", "inprogress", true, false, true, RestartSingleToCluster},
		{"created, nothing delivered", "", true, false, true, RestartSingleToCluster},
		{"withdrawn, under test", "inprogress", false, true, false, RestartClusterToSingle},
		{"created, committed from the start", "active", true, false, true, RestartSingleToCluster},
	} {
		t.Run(tt.name, func(t *testing.T) {
			zbootstatus.ResetForTest()
			encstatus.ResetForTest()
			encconfig.ResetForTest()
			t.Cleanup(func() {
				zbootstatus.ResetForTest()
				encstatus.ResetForTest()
				encconfig.ResetForTest()
			})
			if tt.partState != "" {
				zbootstatus.SetForTest(running(tt.partState))
			}
			if tt.present {
				encstatus.SetForTest(cluster)
				encconfig.SetForTest(types.EdgeNodeClusterConfig{ClusterID: cluster.ClusterID})
			}
			r := startClusterWatch(t, tt.inCluster)
			wantModes, wantSignals := []bool{tt.wantMode}, []RestartReason{tt.wantSignal}
			acted := func() bool {
				modes, signals := r.get()
				return slices.Equal(modes, wantModes) && slices.Equal(signals, wantSignals)
			}

			if tt.partState != "active" {
				time.Sleep(300 * time.Millisecond)
				if modes, signals := r.get(); len(modes)+len(signals) > 0 {
					t.Fatalf("before the commit: marker writes %v, signals %v", modes, signals)
				}
				zbootstatus.SetForTest(running("active"))
			}
			for end := time.Now().Add(5 * time.Second); !acted(); time.Sleep(10 * time.Millisecond) {
				if time.Now().After(end) {
					modes, signals := r.get()
					t.Fatalf("after the commit: marker writes %v, signals %v, want %v, %v",
						modes, signals, wantModes, wantSignals)
				}
			}
		})
	}
}
