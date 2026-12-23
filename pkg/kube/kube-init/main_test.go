// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	uuid "github.com/satori/go.uuid"

	"github.com/lf-edge/eve/pkg/kube/kube-init/deploy"
	"github.com/lf-edge/eve/pkg/kube/kube-init/encstatus"
	"github.com/lf-edge/eve/pkg/kube/kube-init/images"
	"github.com/lf-edge/eve/pkg/kube/kube-init/monitor"
	"github.com/lf-edge/eve/pkg/kube/kube-init/role"
	"github.com/lf-edge/eve/pkg/kube/kube-init/witness"
	"github.com/lf-edge/eve/pkg/kube/kube-init/zbootstatus"
	"github.com/lf-edge/eve/pkg/pillar/types"
)

// newTestDaemon constructs a daemon whose enterStateFn is a no-op
// so handleEvent exercises the transition graph without launching
// real work. Production tests would use the live entry actions;
// these tests target the FSM table itself.
func newTestDaemon() *daemon {
	d := &daemon{
		backoff:      minBackoff,
		eventCh:      make(chan Event, 32),
		monRestartCh: make(chan monitor.RestartReason, 4),
	}
	d.enterStateFn = func(context.Context) {}
	d.startContainerdWatchdog = func(context.Context) {}
	d.containerdRunning = func() bool { return true }
	d.overlayfsLeft = func(context.Context) (bool, error) { return false, nil }
	d.containerdExited = func() bool { return false }
	d.prepareImages = func(context.Context, bool) error { return nil }
	d.appliedVsBuild = func() int { return -1 }
	d.k3sBase = func() bool { return false }
	d.startServices = func(context.Context) {}
	d.workExitBound = workExitTimeout
	return d
}

// TestContainerdReadyStartsWatchdog checks that STARTING_CTRD starts
// the containerd watchdog, once, when containerd first answers.
func TestContainerdReadyStartsWatchdog(t *testing.T) {
	d := newTestDaemon()
	started := 0
	d.startContainerdWatchdog = func(context.Context) { started++ }
	d.state = StateStartingCtrd
	d.handleEvent(context.Background(), Event{Type: EvContainerdReady})
	if started != 1 {
		t.Errorf("watchdog started %d times, want 1", started)
	}
	if d.state != StateWaitingCommit {
		t.Errorf("state = %v, want %v", d.state, StateWaitingCommit)
	}
}

// TestTransitionTable is the FSM transition-graph contract test.
// Each row asserts: from state S with phase P and restart reason
// R, an event E moves us to state S' and (optionally) sets a
// derived field. Adding a transition without a matching row here
// is a smell — the next reviewer will want to know why.
func TestTransitionTable(t *testing.T) {
	ctx := context.Background()

	tests := []struct {
		name       string
		initState  State
		initPhase  Phase
		initReason restartReason
		event      Event
		wantState  State
		asWitness  bool
		setupFn    func(*daemon)
		checkFn    func(*testing.T, *daemon)
	}{
		// === INIT ===
		{
			name:      "Init/PrereqsDone->Installing",
			initState: StateInit,
			event:     Event{Type: EvPrereqsDone},
			wantState: StateInstalling,
		},
		{
			name:      "Init/Error stays in Init and records lastError",
			initState: StateInit,
			event:     Event{Type: EvError, Err: errors.New("fail")},
			wantState: StateInit,
			checkFn: func(t *testing.T, d *daemon) {
				if d.lastError == nil {
					t.Error("expected lastError to be set")
				}
			},
		},
		{
			name:      "Init/SocketRestart queues",
			initState: StateInit,
			event:     Event{Type: EvSocketRestart},
			wantState: StateInit,
			checkFn: func(t *testing.T, d *daemon) {
				if d.pendingRestart == nil {
					t.Error("expected pending restart")
				}
			},
		},

		// === INSTALLING ===
		{
			name:      "Installing/InstallDone->StartingCtrd",
			initState: StateInstalling,
			event:     Event{Type: EvInstallDone},
			wantState: StateStartingCtrd,
		},
		{
			name:      "Installing/Error retries",
			initState: StateInstalling,
			event:     Event{Type: EvError, Err: errors.New("fail")},
			wantState: StateInstalling,
		},

		// === STARTING_CTRD ===
		{
			name:      "StartingCtrd/ContainerdReady->WaitingCommit",
			initState: StateStartingCtrd,
			event:     Event{Type: EvContainerdReady},
			wantState: StateWaitingCommit,
		},
		{
			name:      "StartingCtrd/Error retries",
			initState: StateStartingCtrd,
			event:     Event{Type: EvError, Err: errors.New("fail")},
			wantState: StateStartingCtrd,
		},

		// === WAITING_COMMIT ===
		{
			name:      "WaitingCommit/CommitWaitDone->Configuring",
			initState: StateWaitingCommit,
			event:     Event{Type: EvCommitWaitDone},
			wantState: StateConfiguring,
		},
		{
			name:      "WaitingCommit/Error retries",
			initState: StateWaitingCommit,
			event:     Event{Type: EvError, Err: errors.New("fail")},
			wantState: StateWaitingCommit,
			checkFn: func(t *testing.T, d *daemon) {
				if d.lastError == nil {
					t.Error("expected lastError to be set")
				}
			},
		},
		{
			// The wait can last the whole update test window, so a
			// cluster change that lands in it is kept, as in IMPORTING.
			name:      "WaitingCommit/SingleToCluster queues",
			initState: StateWaitingCommit,
			event:     Event{Type: EvSingleToCluster},
			wantState: StateWaitingCommit,
			checkFn: func(t *testing.T, d *daemon) {
				if d.pendingRestart == nil ||
					*d.pendingRestart != restartSingleToCluster {
					t.Errorf("pendingRestart = %v", d.pendingRestart)
				}
			},
		},
		{
			name:      "WaitingCommit/SocketRestart queues",
			initState: StateWaitingCommit,
			event:     Event{Type: EvSocketRestart},
			wantState: StateWaitingCommit,
			checkFn: func(t *testing.T, d *daemon) {
				if d.pendingRestart == nil {
					t.Error("expected pending restart")
				}
			},
		},
		{
			name:      "WaitingCommit/SIGHUP queues",
			initState: StateWaitingCommit,
			event:     Event{Type: EvSIGHUP},
			wantState: StateWaitingCommit,
			checkFn: func(t *testing.T, d *daemon) {
				if d.pendingRestart == nil || *d.pendingRestart != restartSIGHUP {
					t.Errorf("pendingRestart = %v, want restartSIGHUP", d.pendingRestart)
				}
			},
		},
		{
			name:      "WaitingCommit/ConfigChange queues",
			initState: StateWaitingCommit,
			event:     Event{Type: EvConfigChange},
			wantState: StateWaitingCommit,
			checkFn: func(t *testing.T, d *daemon) {
				if d.pendingRestart == nil || *d.pendingRestart != restartConfigChange {
					t.Errorf("pendingRestart = %v, want restartConfigChange", d.pendingRestart)
				}
			},
		},
		{
			name:      "WaitingCommit/ClusterRecycle queues",
			initState: StateWaitingCommit,
			event:     Event{Type: EvClusterRecycle},
			wantState: StateWaitingCommit,
			checkFn: func(t *testing.T, d *daemon) {
				if d.pendingRestart == nil || *d.pendingRestart != restartFullRecycle {
					t.Errorf("pendingRestart = %v, want restartFullRecycle", d.pendingRestart)
				}
			},
		},

		// === CONFIGURING ===
		{
			name:      "Configuring/ConfigureDone->Importing",
			initState: StateConfiguring,
			event:     Event{Type: EvConfigureDone},
			wantState: StateImporting,
		},

		// === STARTING_K3S ===
		{
			name:      "StartingK3s/K3sStarted+FirstBoot->WaitK3sReady",
			initState: StateStartingK3s,
			initPhase: PhaseFirstBoot,
			event:     Event{Type: EvK3sStarted},
			wantState: StateWaitK3sReady,
		},
		{
			name:      "StartingK3s/K3sStarted+Steady->WaitK3sReady",
			initState: StateStartingK3s,
			initPhase: PhaseSteady,
			event:     Event{Type: EvK3sStarted},
			wantState: StateWaitK3sReady,
		},
		{
			name:      "StartingK3s/K3sStarted+Recycle->WaitK3sReady",
			initState: StateStartingK3s,
			initPhase: PhaseRecycle,
			event:     Event{Type: EvK3sStarted},
			wantState: StateWaitK3sReady,
		},
		{
			// A swapped binary was unpacked; STARTING_K3S runs again
			// to start k3s.
			name:      "StartingK3s/InstallDone stays",
			initState: StateStartingK3s,
			event:     Event{Type: EvInstallDone},
			wantState: StateStartingK3s,
		},
		{
			name:      "StartingK3s/K3sExited->Backoff",
			initState: StateStartingK3s,
			event:     Event{Type: EvK3sExited, Err: errors.New("crashed")},
			wantState: StateBackoff,
		},
		{
			name:      "StartingK3s/Error retries",
			initState: StateStartingK3s,
			event:     Event{Type: EvError, Err: errors.New("fail")},
			wantState: StateStartingK3s,
		},
		{
			name:      "StartingK3s/SocketRestart queues",
			initState: StateStartingK3s,
			event:     Event{Type: EvSocketRestart},
			wantState: StateStartingK3s,
			checkFn: func(t *testing.T, d *daemon) {
				if d.pendingRestart == nil {
					t.Error("expected pending restart")
				}
			},
		},

		// === IMPORTING ===
		{
			name:      "Importing/ImagesDone+FirstBoot->StartingK3s",
			initState: StateImporting,
			initPhase: PhaseFirstBoot,
			event:     Event{Type: EvImagesDone},
			wantState: StateStartingK3s,
		},
		{
			name:      "Importing/ImagesDone+Steady->StartingK3s",
			initState: StateImporting,
			initPhase: PhaseSteady,
			event:     Event{Type: EvImagesDone},
			wantState: StateStartingK3s,
		},

		// === WAIT_K3S_READY ===
		{
			name:      "WaitK3sReady/K3sReady+FirstBoot->Deploying",
			initState: StateWaitK3sReady,
			initPhase: PhaseFirstBoot,
			event:     Event{Type: EvK3sReady},
			wantState: StateDeploying,
		},
		{
			name:      "WaitK3sReady/K3sReady+Restart->Running",
			initState: StateWaitK3sReady,
			initPhase: PhaseSteady,
			event:     Event{Type: EvK3sReady},
			wantState: StateRunning,
		},
		{
			name:      "WaitK3sReady/K3sReady+Recycle->Running",
			initState: StateWaitK3sReady,
			initPhase: PhaseRecycle,
			event:     Event{Type: EvK3sReady},
			wantState: StateRunning,
		},
		{
			name:      "WaitK3sReady/K3sExited->Backoff",
			initState: StateWaitK3sReady,
			event:     Event{Type: EvK3sExited},
			wantState: StateBackoff,
		},
		{
			// The deadlock this guards against: withdrawing the
			// cluster config takes the node's cluster IP away, so a
			// node waiting for readiness when it lands never becomes
			// Ready and never reaches RUNNING. Queueing the request
			// until RUNNING would queue it forever, so it has to be
			// acted on right here.
			name:      "WaitK3sReady/ClusterToSingle->ClusterTransition",
			initState: StateWaitK3sReady,
			event:     Event{Type: EvClusterToSingle},
			wantState: StateClusterTransition,
			checkFn: func(t *testing.T, d *daemon) {
				if d.restartReason != restartClusterToSingle {
					t.Errorf("restartReason = %v, want restartClusterToSingle",
						restartReasonString(d.restartReason))
				}
			},
		},
		{
			// Single→cluster genuinely needs a live k3s (token
			// rotation, multus re-apply), so it queues rather than
			// running here — but it must not be dropped, which is
			// what happened before the monitor outlived RUNNING.
			name:      "WaitK3sReady/SingleToCluster queues",
			initState: StateWaitK3sReady,
			event:     Event{Type: EvSingleToCluster},
			wantState: StateWaitK3sReady,
			checkFn: func(t *testing.T, d *daemon) {
				if d.pendingRestart == nil {
					t.Fatal("expected pending restart")
				}
				if *d.pendingRestart != restartSingleToCluster {
					t.Errorf("pendingRestart = %v, want restartSingleToCluster",
						restartReasonString(*d.pendingRestart))
				}
			},
		},

		// === DEPLOYING ===
		{
			// The deploy hands off to SNAPSHOT, not RUNNING: /var/lib
			// holds k3s's datastore and must be copied with k3s stopped.
			// Phase must stay first-boot until the snapshot is on disk,
			// or the restart SNAPSHOT performs would skip it.
			name:      "Deploying/DeployDone->Snapshot keeping PhaseFirstBoot",
			initState: StateDeploying,
			initPhase: PhaseFirstBoot,
			event:     Event{Type: EvDeployDone},
			wantState: StateSnapshot,
			checkFn: func(t *testing.T, d *daemon) {
				if d.phase != PhaseFirstBoot {
					t.Errorf("phase = %v, want PhaseFirstBoot until the snapshot lands", d.phase)
				}
				if d.lastError != nil {
					t.Errorf("lastError = %v, want nil (cleared on success)", d.lastError)
				}
			},
		},
		{
			name:      "Deploying/K3sExited->Backoff",
			initState: StateDeploying,
			event:     Event{Type: EvK3sExited},
			wantState: StateBackoff,
		},

		// === SNAPSHOT ===
		// EvStopDone is deliberately not table-tested: handleSnapshot
		// launches the real snapshot worker for it, which would copy the
		// host's /var/lib during a unit test.
		{
			// Stopping k3s is what SNAPSHOT asked for, so its exit must
			// not be mistaken for a crash and routed to BACKOFF.
			name:      "Snapshot/K3sExited absorbed",
			initState: StateSnapshot,
			event:     Event{Type: EvK3sExited},
			wantState: StateSnapshot,
		},
		{
			// k3s is never stopped for the snapshot, so there is no
			// restart to make: go straight to the readiness check.
			name:      "Snapshot/SnapshotDone->WaitK3sReady and sets PhaseSteady",
			initState: StateSnapshot,
			initPhase: PhaseFirstBoot,
			event:     Event{Type: EvSnapshotDone},
			wantState: StateWaitK3sReady,
			checkFn: func(t *testing.T, d *daemon) {
				if d.phase != PhaseSteady {
					t.Errorf("phase = %v, want PhaseSteady so it skips DEPLOYING", d.phase)
				}
			},
		},

		// === RUNNING ===
		{
			name:      "Running/K3sExited->Backoff and increments restartCount",
			initState: StateRunning,
			event:     Event{Type: EvK3sExited, Err: errors.New("crashed")},
			wantState: StateBackoff,
			checkFn: func(t *testing.T, d *daemon) {
				if d.restartCount != 1 {
					t.Errorf("restartCount = %d, want 1", d.restartCount)
				}
			},
		},
		{
			name:      "Running/SocketRestart->StoppingK3s with restartSocket",
			initState: StateRunning,
			event:     Event{Type: EvSocketRestart},
			wantState: StateStoppingK3s,
			checkFn: func(t *testing.T, d *daemon) {
				if d.restartReason != restartSocket {
					t.Errorf("restartReason = %d", d.restartReason)
				}
			},
		},
		{
			name:      "Running/SIGHUP->StoppingK3s with restartSIGHUP",
			initState: StateRunning,
			event:     Event{Type: EvSIGHUP},
			wantState: StateStoppingK3s,
			checkFn: func(t *testing.T, d *daemon) {
				if d.restartReason != restartSIGHUP {
					t.Errorf("restartReason = %d", d.restartReason)
				}
			},
		},
		{
			name:      "Running/ConfigChange->StoppingK3s with restartConfigChange",
			initState: StateRunning,
			event:     Event{Type: EvConfigChange},
			wantState: StateStoppingK3s,
			checkFn: func(t *testing.T, d *daemon) {
				if d.restartReason != restartConfigChange {
					t.Errorf("restartReason = %d", d.restartReason)
				}
			},
		},
		{
			name:      "Running/ClusterRecycle->StoppingK3s with restartFullRecycle",
			initState: StateRunning,
			event:     Event{Type: EvClusterRecycle},
			wantState: StateStoppingK3s,
			checkFn: func(t *testing.T, d *daemon) {
				if d.restartReason != restartFullRecycle {
					t.Errorf("restartReason = %d", d.restartReason)
				}
			},
		},
		{
			name:      "Running/HealthTick keeps Running (no monitor)",
			initState: StateRunning,
			event:     Event{Type: EvHealthTick},
			wantState: StateRunning,
		},
		{
			name:      "Running/Error keeps Running (non-fatal)",
			initState: StateRunning,
			event:     Event{Type: EvError, Err: errors.New("minor")},
			wantState: StateRunning,
		},

		// === BACKOFF ===
		{
			name:      "Backoff/BackoffExpired->StartingK3s with PhaseSteady",
			initState: StateBackoff,
			event:     Event{Type: EvBackoffExpired},
			wantState: StateStartingK3s,
			checkFn: func(t *testing.T, d *daemon) {
				if d.phase != PhaseSteady {
					t.Errorf("phase = %v", d.phase)
				}
			},
		},
		{
			name:      "Backoff/SocketRestart->RunningHooks (skip stop, k3s is dead)",
			initState: StateBackoff,
			event:     Event{Type: EvSocketRestart},
			wantState: StateRunningHooks,
			checkFn: func(t *testing.T, d *daemon) {
				if d.restartReason != restartSocket {
					t.Errorf("restartReason = %d", d.restartReason)
				}
			},
		},
		{
			name:      "Backoff/SIGHUP->RunningHooks",
			initState: StateBackoff,
			event:     Event{Type: EvSIGHUP},
			wantState: StateRunningHooks,
		},
		{
			name:      "Backoff/ConfigChange->RunningHooks",
			initState: StateBackoff,
			event:     Event{Type: EvConfigChange},
			wantState: StateRunningHooks,
		},
		{
			name:      "Backoff/ClusterRecycle->RunningHooks with PhaseRecycle",
			initState: StateBackoff,
			event:     Event{Type: EvClusterRecycle},
			wantState: StateRunningHooks,
			checkFn: func(t *testing.T, d *daemon) {
				if d.phase != PhaseRecycle {
					t.Errorf("phase = %v", d.phase)
				}
				if d.restartReason != restartFullRecycle {
					t.Errorf("restartReason = %d", d.restartReason)
				}
			},
		},
		{
			name:      "Backoff/K3sExited absorbed",
			initState: StateBackoff,
			event:     Event{Type: EvK3sExited},
			wantState: StateBackoff,
		},
		{
			name:      "Backoff/Error stays in Backoff",
			initState: StateBackoff,
			event:     Event{Type: EvError, Err: errors.New("x")},
			wantState: StateBackoff,
		},

		// === STOPPING_K3S ===
		{
			name:       "StoppingK3s/StopDone+FullRecycle->RunningHooks (PhaseRecycle)",
			initState:  StateStoppingK3s,
			initReason: restartFullRecycle,
			event:      Event{Type: EvStopDone},
			wantState:  StateRunningHooks,
			checkFn: func(t *testing.T, d *daemon) {
				if d.phase != PhaseRecycle {
					t.Errorf("phase = %v", d.phase)
				}
			},
		},
		{
			name:       "StoppingK3s/StopDone+Socket->RunningHooks",
			initState:  StateStoppingK3s,
			initReason: restartSocket,
			event:      Event{Type: EvStopDone},
			wantState:  StateRunningHooks,
		},
		{
			name:       "StoppingK3s/StopDone+Crash->StartingK3s (no hooks)",
			initState:  StateStoppingK3s,
			initReason: restartCrash,
			event:      Event{Type: EvStopDone},
			wantState:  StateStartingK3s,
			checkFn: func(t *testing.T, d *daemon) {
				if d.phase != PhaseSteady {
					t.Errorf("phase = %v", d.phase)
				}
			},
		},
		{
			name:      "StoppingK3s/K3sExited absorbed",
			initState: StateStoppingK3s,
			event:     Event{Type: EvK3sExited},
			wantState: StateStoppingK3s,
		},
		{
			name:      "StoppingK3s/SocketRestart queues",
			initState: StateStoppingK3s,
			event:     Event{Type: EvSocketRestart},
			wantState: StateStoppingK3s,
			checkFn: func(t *testing.T, d *daemon) {
				if d.pendingRestart == nil {
					t.Error("expected pending restart")
				}
			},
		},

		// === RUNNING_HOOKS ===
		{
			name:       "RunningHooks/HooksDone+FullRecycle->Configuring",
			initState:  StateRunningHooks,
			initReason: restartFullRecycle,
			event:      Event{Type: EvHooksDone},
			wantState:  StateConfiguring,
			checkFn: func(t *testing.T, d *daemon) {
				if d.phase != PhaseRecycle {
					t.Errorf("phase = %v", d.phase)
				}
			},
		},
		{
			name:       "RunningHooks/HooksDone+Socket->StartingK3s",
			initState:  StateRunningHooks,
			initReason: restartSocket,
			event:      Event{Type: EvHooksDone},
			wantState:  StateStartingK3s,
			checkFn: func(t *testing.T, d *daemon) {
				if d.phase != PhaseSteady {
					t.Errorf("phase = %v", d.phase)
				}
			},
		},
		{
			// Hook failures must not strand the daemon: a
			// misconfigured operator hook would otherwise lock
			// the device in BACKOFF until manual intervention.
			name:      "RunningHooks/Error proceeds to StartingK3s",
			initState: StateRunningHooks,
			event:     Event{Type: EvError, Err: errors.New("hook failed")},
			wantState: StateStartingK3s,
			checkFn: func(t *testing.T, d *daemon) {
				if d.phase != PhaseSteady {
					t.Errorf("phase = %v", d.phase)
				}
			},
		},
		{
			name:      "RunningHooks/SocketRestart queues",
			initState: StateRunningHooks,
			event:     Event{Type: EvSocketRestart},
			wantState: StateRunningHooks,
			checkFn: func(t *testing.T, d *daemon) {
				if d.pendingRestart == nil {
					t.Error("expected pending restart")
				}
			},
		},

		// === CLUSTER_TRANSITION entry ===
		{
			name:      "Running/SingleToCluster->ClusterTransition (no Stop/Hooks)",
			initState: StateRunning,
			event:     Event{Type: EvSingleToCluster},
			wantState: StateClusterTransition,
			checkFn: func(t *testing.T, d *daemon) {
				if d.restartReason != restartSingleToCluster {
					t.Errorf("restartReason = %d", d.restartReason)
				}
				if d.backoff != minBackoff {
					t.Errorf("backoff = %v, want minBackoff", d.backoff)
				}
			},
		},
		{
			name:      "Running/ClusterToSingle->ClusterTransition",
			initState: StateRunning,
			event:     Event{Type: EvClusterToSingle},
			wantState: StateClusterTransition,
			checkFn: func(t *testing.T, d *daemon) {
				if d.restartReason != restartClusterToSingle {
					t.Errorf("restartReason = %d", d.restartReason)
				}
			},
		},
		{
			// Sampled from a state as far from RUNNING as the FSM
			// gets, to pin that the interception is state-independent
			// rather than a list of states someone remembered.
			name:      "Backoff/ClusterToSingle->ClusterTransition",
			initState: StateBackoff,
			event:     Event{Type: EvClusterToSingle},
			wantState: StateClusterTransition,
		},
		{
			// A cluster-to-single transition already in flight is
			// not re-entered, the request is queued behind it.
			name:       "ClusterTransition/ClusterToSingle queues, no re-entry",
			initState:  StateClusterTransition,
			initReason: restartClusterToSingle,
			event:      Event{Type: EvClusterToSingle},
			wantState:  StateClusterTransition,
			checkFn: func(t *testing.T, d *daemon) {
				if d.pendingRestart == nil {
					t.Fatal("expected pending restart")
				}
				if *d.pendingRestart != restartClusterToSingle {
					t.Errorf("pendingRestart = %v, want restartClusterToSingle",
						restartReasonString(*d.pendingRestart))
				}
			},
		},

		{
			// A single-to-cluster transition in flight is cancelled:
			// nothing it does is worth finishing once the cluster is
			// gone, and finishing it needs a cluster that may never come
			// back.
			name:       "ClusterTransition/ClusterToSingle cancels a single-to-cluster transition",
			initState:  StateClusterTransition,
			initReason: restartSingleToCluster,
			event:      Event{Type: EvClusterToSingle},
			wantState:  StateClusterTransition,
			setupFn: func(d *daemon) {
				r := restartClusterToSingle
				d.pendingRestart = &r
			},
			checkFn: func(t *testing.T, d *daemon) {
				if d.restartReason != restartClusterToSingle {
					t.Errorf("restartReason = %s, want cluster-to-single",
						restartReasonString(d.restartReason))
				}
				if d.pendingRestart != nil {
					t.Errorf("pendingRestart = %s, want none",
						restartReasonString(*d.pendingRestart))
				}
			},
		},

		{
			// A result queued before its worker was cancelled must not
			// end the transition that replaced it.
			name:      "ClusterTransition/TransitionDone from a cancelled worker is dropped",
			initState: StateClusterTransition,
			event:     Event{Type: EvTransitionDone, Seq: 1},
			wantState: StateClusterTransition,
			setupFn:   func(d *daemon) { d.asyncSeq = 2 },
		},

		// === CLUSTER_TRANSITION exit ===
		{
			name:      "ClusterTransition/TransitionDone->StartingK3s (PhaseRecycle, restartCount reset)",
			initState: StateClusterTransition,
			event:     Event{Type: EvTransitionDone},
			wantState: StateStartingK3s,
			checkFn: func(t *testing.T, d *daemon) {
				if d.phase != PhaseRecycle {
					t.Errorf("phase = %v", d.phase)
				}
				if d.restartCount != 0 {
					t.Errorf("restartCount = %d, want 0", d.restartCount)
				}
			},
		},
		{
			// Must STAY in CLUSTER_TRANSITION and retry. Leaving for
			// any other state skips the steps after the failed one —
			// discard-cluster-state among them — while the cluster-mode
			// marker is already set, so the next state starts k3s in
			// join mode against the single-node CA and crash-loops
			// forever. Observed 2026-08-02: a transient CRD race in
			// multus-reset bricked a node this way.
			name:      "ClusterTransition/Error retries, never falls through",
			initState: StateClusterTransition,
			event:     Event{Type: EvError, Err: errors.New("step failed")},
			wantState: StateClusterTransition,
			checkFn: func(t *testing.T, d *daemon) {
				if d.lastError == nil {
					t.Error("lastError should be set")
				}
				if d.transitionStep != "" {
					t.Errorf("transitionStep = %q, want cleared before retry",
						d.transitionStep)
				}
			},
		},
		{
			name:      "ClusterTransition/K3sExited absorbed",
			initState: StateClusterTransition,
			event:     Event{Type: EvK3sExited, Err: errors.New("k3s gone")},
			wantState: StateClusterTransition,
		},
		{
			name:      "ClusterTransition/SocketRestart queued",
			initState: StateClusterTransition,
			event:     Event{Type: EvSocketRestart},
			wantState: StateClusterTransition,
			checkFn: func(t *testing.T, d *daemon) {
				if d.pendingRestart == nil || *d.pendingRestart != restartSocket {
					t.Errorf("pendingRestart = %v", d.pendingRestart)
				}
			},
		},
		// === witness role ===
		// The witness's reduced state set, asserted as transitions
		// rather than as a list: it never enters STARTING_CTRD (no user
		// containerd without a kubelet), IMPORTING (no images),
		// WAIT_K3S_READY (no apiserver of its own) or DEPLOYING/SNAPSHOT
		// (no components).
		{
			name:      "witness Installing/InstallDone->Configuring",
			initState: StateInstalling,
			event:     Event{Type: EvInstallDone},
			asWitness: true,
			wantState: StateConfiguring,
		},
		{
			// IMPORTING follows CONFIGURING for the kube role only.
			name:      "witness Configuring/ConfigureDone->StartingK3s",
			initState: StateConfiguring,
			event:     Event{Type: EvConfigureDone},
			asWitness: true,
			wantState: StateStartingK3s,
		},
		{
			// Still via WAIT_K3S_READY: k3s staying up does not mean
			// the witness joined, and a failed join leaves it running.
			name:      "witness StartingK3s/K3sStarted->WaitK3sReady",
			initState: StateStartingK3s,
			initPhase: PhaseSteady,
			event:     Event{Type: EvK3sStarted},
			asWitness: true,
			wantState: StateWaitK3sReady,
		},
		{
			name:      "witness WaitK3sReady/K3sReady->Running",
			initState: StateWaitK3sReady,
			initPhase: PhaseSteady,
			event:     Event{Type: EvK3sReady},
			asWitness: true,
			wantState: StateRunning,
		},
		{
			// A witness stuck joining a seed that has moved never
			// reaches RUNNING, so the restart must not be queued.
			name:      "witness WaitK3sReady/ConfigChange->StoppingK3s",
			initState: StateWaitK3sReady,
			initPhase: PhaseSteady,
			event:     Event{Type: EvConfigChange},
			asWitness: true,
			wantState: StateStoppingK3s,
			checkFn: func(t *testing.T, d *daemon) {
				if d.pendingRestart != nil {
					t.Error("restart must not be queued")
				}
				if d.restartReason != restartConfigChange {
					t.Errorf("restartReason = %v, want restartConfigChange",
						d.restartReason)
				}
			},
		},
		{
			name:      "witness Configuring/NotWanted->WitnessIdle",
			initState: StateConfiguring,
			event: Event{
				Type: EvError,
				Err:  fmt.Errorf("configure: %w", witness.ErrNotWanted),
			},
			asWitness: true,
			wantState: StateWitnessIdle,
			checkFn: func(t *testing.T, d *daemon) {
				if d.lastError != nil {
					t.Errorf("not-wanted is not an error, got lastError = %v",
						d.lastError)
				}
			},
		},
		{
			name:      "witness WitnessIdle/ConfigChange->Configuring",
			initState: StateWitnessIdle,
			event:     Event{Type: EvConfigChange},
			asWitness: true,
			wantState: StateConfiguring,
		},
		{
			// A real error still retries in place rather than parking.
			name:      "witness Configuring/Error retries",
			initState: StateConfiguring,
			event:     Event{Type: EvError, Err: errors.New("boom")},
			asWitness: true,
			wantState: StateConfiguring,
		},
		{
			name:      "witness RunningHooks/HooksDone->Configuring",
			initState: StateRunningHooks,
			event:     Event{Type: EvHooksDone},
			asWitness: true,
			wantState: StateConfiguring,
		},
		{
			name:       "kube RunningHooks/HooksDone->StartingK3s",
			initState:  StateRunningHooks,
			initReason: restartConfigChange,
			event:      Event{Type: EvHooksDone},
			wantState:  StateStartingK3s,
		},
		{
			name:      "kube Installing/InstallDone->StartingCtrd",
			initState: StateInstalling,
			event:     Event{Type: EvInstallDone},
			wantState: StateStartingCtrd,
		},
		{
			name:      "kube Configuring/ConfigureDone->Importing",
			initState: StateConfiguring,
			event:     Event{Type: EvConfigureDone},
			wantState: StateImporting,
		},
		{
			name:      "ClusterTransition/SingleToCluster queued (do not interrupt)",
			initState: StateClusterTransition,
			event:     Event{Type: EvSingleToCluster},
			wantState: StateClusterTransition,
			checkFn: func(t *testing.T, d *daemon) {
				if d.pendingRestart == nil ||
					*d.pendingRestart != restartSingleToCluster {
					t.Errorf("pendingRestart = %v", d.pendingRestart)
				}
			},
		},

		// === quorum recovery ===
		// Reachable from anywhere, because the node that most needs to
		// converge never reaches RUNNING: it crash-loops between
		// STARTING_K3S and BACKOFF against a datastore whose cluster no
		// longer exists, and a queued restart only replays from RUNNING.
		{
			name:      "Backoff/QuorumRecovery->StoppingK3s",
			initState: StateBackoff,
			event:     Event{Type: EvQuorumRecovery},
			wantState: StateStoppingK3s,
			checkFn: func(t *testing.T, d *daemon) {
				if d.restartReason != restartQuorumRecovery {
					t.Errorf("restartReason = %v, want quorum-recovery",
						d.restartReason)
				}
			},
		},
		{
			name:      "Running/QuorumRecovery->StoppingK3s",
			initState: StateRunning,
			event:     Event{Type: EvQuorumRecovery},
			wantState: StateStoppingK3s,
		},
		{
			name:      "StartingK3s/QuorumRecovery->StoppingK3s",
			initState: StateStartingK3s,
			event:     Event{Type: EvQuorumRecovery},
			wantState: StateStoppingK3s,
		},
		{
			// Already acting, and CONFIGURING decides again on the way
			// out: queueing it would only restart k3s once more.
			name:      "QuorumRecovery/QuorumRecovery ignored",
			initState: StateQuorumRecovery,
			event:     Event{Type: EvQuorumRecovery},
			wantState: StateQuorumRecovery,
			checkFn: func(t *testing.T, d *daemon) {
				if d.pendingRestart != nil {
					t.Errorf("pendingRestart = %v, want none", *d.pendingRestart)
				}
			},
		},
		{
			name:      "QuorumRecovery/RecoveryDone->Configuring",
			initState: StateQuorumRecovery,
			event:     Event{Type: EvRecoveryDone},
			wantState: StateConfiguring,
		},
		{
			// A withdrawal that arrived mid-recovery is applied once the
			// recovery finishes. The controller signals it once, on a
			// transition the monitor does not repeat, so it must not be
			// dropped by a later higher-priority restart.
			name:      "QuorumRecovery/RecoveryDone honours a deferred withdrawal",
			initState: StateQuorumRecovery,
			event:     Event{Type: EvRecoveryDone},
			wantState: StateClusterTransition,
			setupFn:   func(d *daemon) { d.deferredClusterToSingle = true },
		},
		{
			name:      "QuorumRecovery/Error retries in place",
			initState: StateQuorumRecovery,
			event:     Event{Type: EvError, Err: errors.New("reset failed")},
			wantState: StateQuorumRecovery,
		},
		{
			// A withdrawal must not wait for an attempt that succeeds.
			name:      "QuorumRecovery/Error honours a deferred withdrawal",
			initState: StateQuorumRecovery,
			event:     Event{Type: EvError, Err: errors.New("reset failed")},
			wantState: StateClusterTransition,
			setupFn:   func(d *daemon) { d.deferredClusterToSingle = true },
			checkFn: func(t *testing.T, d *daemon) {
				if d.deferredClusterToSingle {
					t.Error("deferred withdrawal not consumed")
				}
			},
		},
		{
			// Deferred only while an attempt may be running.
			name:      "QuorumRecovery/ClusterToSingle deferred",
			initState: StateQuorumRecovery,
			event:     Event{Type: EvClusterToSingle},
			wantState: StateQuorumRecovery,
			checkFn: func(t *testing.T, d *daemon) {
				if !d.deferredClusterToSingle {
					t.Error("withdrawal not deferred during a recovery")
				}
			},
		},
		{
			// A recovery restart re-renders: the drop-ins still
			// describe the cluster as it was.
			name:       "RunningHooks/HooksDone+QuorumRecovery->Configuring",
			initState:  StateRunningHooks,
			initReason: restartQuorumRecovery,
			event:      Event{Type: EvHooksDone},
			wantState:  StateConfiguring,
		},

		// === PREPARING_REBOOT ===
		// TestPreparingRebootStartsNothing covers the other events.
		{
			// The monitor has unmarked cluster mode already, so a
			// dropped withdrawal would be lost: it is applied once the
			// preparation has answered.
			name:      "PreparingReboot/ClusterToSingle deferred",
			initState: StatePreparingReboot,
			event:     Event{Type: EvClusterToSingle},
			wantState: StatePreparingReboot,
			checkFn: func(t *testing.T, d *daemon) {
				if !d.deferredClusterToSingle {
					t.Error("withdrawal not deferred during the preparation")
				}
			},
		},
		{
			name:      "PreparingReboot/PrepareDone stays",
			initState: StatePreparingReboot,
			event:     Event{Type: EvPrepareDone, Detail: "OK: copied 1 blobs, 1 layers, 1 bytes"},
			wantState: StatePreparingReboot,
			checkFn: func(t *testing.T, d *daemon) {
				if d.prepareResult != "OK: copied 1 blobs, 1 layers, 1 bytes" {
					t.Errorf("prepareResult = %q", d.prepareResult)
				}
			},
		},
		{
			name:      "PreparingReboot/PrepareDone honours a deferred withdrawal",
			initState: StatePreparingReboot,
			event:     Event{Type: EvPrepareDone, Detail: "OK: copied 1 blobs, 1 layers, 1 bytes"},
			wantState: StateClusterTransition,
			setupFn:   func(d *daemon) { d.deferredClusterToSingle = true },
			checkFn: func(t *testing.T, d *daemon) {
				if d.deferredClusterToSingle || d.restartReason != restartClusterToSingle {
					t.Errorf("deferred = %v, reason = %v; want consumed, cluster-to-single",
						d.deferredClusterToSingle, d.restartReason)
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.asWitness {
				defer role.Override(role.Witness)()
			}
			d := newTestDaemon()
			d.state = tt.initState
			d.phase = tt.initPhase
			d.deployPending = tt.initPhase == PhaseFirstBoot
			d.restartReason = tt.initReason
			if tt.setupFn != nil {
				tt.setupFn(d)
			}

			d.handleEvent(ctx, tt.event)

			if d.state != tt.wantState {
				t.Errorf("state = %v, want %v", d.state, tt.wantState)
			}
			if tt.checkFn != nil {
				tt.checkFn(t, d)
			}
		})
	}
}

// TestImportingErrorRestartsDeadContainerd: IMPORTING talks to the user
// containerd, which nothing supervises before RUNNING. If it died, every
// retry fails with "containerd not reachable" and the node never gets
// past IMPORTING, so an error with containerd gone goes back to
// STARTING_CTRD, which starts it again. Any other error is retried in
// place.
func TestImportingErrorRestartsDeadContainerd(t *testing.T) {
	for _, tt := range []struct {
		running bool
		want    State
	}{
		{running: true, want: StateImporting},
		{running: false, want: StateStartingCtrd},
	} {
		d := newTestDaemon()
		d.state = StateImporting
		d.containerdRunning = func() bool { return tt.running }

		d.handleEvent(context.Background(), Event{Type: EvError, Err: errors.New("containerd not reachable")})

		if d.state != tt.want {
			t.Errorf("containerd running=%v: state = %v, want %v", tt.running, d.state, tt.want)
		}
		if d.lastError == nil {
			t.Errorf("containerd running=%v: lastError not recorded", tt.running)
		}
	}
}

// running returns the ZbootStatus of the running partition in state.
func running(state string) types.ZbootStatus {
	return types.ZbootStatus{PartitionLabel: "IMGB", PartitionState: state, CurrentPartition: true}
}

// syncBuffer is a log destination tests can read while other goroutines
// still log.
type syncBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// captureLog sends the log to a buffer for the rest of the test.
func captureLog(t *testing.T) *syncBuffer {
	t.Helper()
	b := &syncBuffer{}
	prev := log.Writer()
	log.SetOutput(b)
	t.Cleanup(func() { log.SetOutput(prev) })
	return b
}

// commitWait is a daemon in STARTING_CTRD whose only live entry action is
// WAITING_COMMIT's, whose overlayfs check answers left and err and counts
// its calls, and whose running partition is in partState ("" for no
// delivery). states records every state entered.
type commitWait struct {
	t      *testing.T
	d      *daemon
	ctx    context.Context
	cancel context.CancelFunc
	reads  atomic.Int32
	states []State
}

func newCommitWait(t *testing.T, partState string, left bool, err error) *commitWait {
	t.Helper()
	zbootstatus.ResetForTest()
	t.Cleanup(zbootstatus.ResetForTest)
	if partState != "" {
		zbootstatus.SetForTest(running(partState))
	}
	prevCheck := holdContainerdCheck
	holdContainerdCheck = 20 * time.Millisecond
	t.Cleanup(func() { holdContainerdCheck = prevCheck })
	ctx, cancel := context.WithCancel(context.Background())
	w := &commitWait{t: t, d: newTestDaemon(), ctx: ctx, cancel: cancel}
	w.d.state = StateStartingCtrd
	w.d.overlayfsLeft = func(context.Context) (bool, error) {
		w.reads.Add(1)
		return left, err
	}
	w.d.enterStateFn = func(ctx context.Context) {
		w.states = append(w.states, w.d.state)
		if w.d.state == StateWaitingCommit {
			w.d.enterState(ctx)
		}
	}
	// Cancelling ends a worker still holding, which ends its hold; no
	// test may leave one behind for the next. The worker has to have
	// returned, not only released its hold: one that had not reached its
	// hold yet would read holdContainerdCheck after it is restored.
	t.Cleanup(func() {
		cancel()
		if err := waitForWork(context.Background(), w.d.runningWork(), 2*time.Second); err != nil {
			t.Errorf("the worker did not return: %v", err)
		}
		w.released(2 * time.Second)
	})
	return w
}

// start delivers containerd's readiness and expects WAITING_COMMIT.
func (w *commitWait) start() {
	w.t.Helper()
	w.d.handleEvent(w.ctx, Event{Type: EvContainerdReady})
	if w.d.state != StateWaitingCommit {
		w.t.Fatalf("state = %v after EvContainerdReady, want %v", w.d.state, StateWaitingCommit)
	}
}

// next handles the next event the worker posts, failing after d.
func (w *commitWait) next(d time.Duration) {
	w.t.Helper()
	select {
	case ev := <-w.d.eventCh:
		w.d.handleEvent(w.ctx, ev)
	case <-time.After(d):
		w.t.Fatalf("no event after %v in %v", d, w.d.state)
	}
}

// holds fails unless the worker posts nothing for d.
func (w *commitWait) holds(d time.Duration) {
	w.t.Helper()
	select {
	case ev := <-w.d.eventCh:
		w.t.Fatalf("%v posted %v (err %v) while it should hold", w.d.state, ev.Type, ev.Err)
	case <-time.After(d):
	}
}

// held waits up to d for the worker's hold to begin.
func (w *commitWait) held(d time.Duration) {
	w.t.Helper()
	for end := time.Now().Add(d); !monitor.CommitHeld(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			w.t.Fatalf("no hold for the update commit after %v", d)
		}
	}
}

// released waits up to d for every hold to end.
func (w *commitWait) released(d time.Duration) {
	w.t.Helper()
	for end := time.Now().Add(d); monitor.CommitHeld(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			w.t.Fatalf("a hold for the update commit still in effect after %v", d)
		}
	}
}

// entered reports whether any of states was entered.
func (w *commitWait) entered(states ...State) bool {
	return slices.ContainsFunc(w.states, func(s State) bool { return slices.Contains(states, s) })
}

// TestWaitingCommitPassesThrough: EROFS-to-EROFS upgrades, fresh installs
// and ordinary reboots never wait. Either no overlayfs snapshot is left,
// or the partition is committed, in which case nothing is even read.
func TestWaitingCommitPassesThrough(t *testing.T) {
	for _, tt := range []struct {
		name      string
		partState string
		left      bool
		wantReads int32
	}{
		{"no overlayfs snapshot, partition under test", "inprogress", false, 1},
		{"no overlayfs snapshot, nothing delivered yet", "", false, 1},
		{"overlayfs snapshots, partition committed", "active", true, 0},
		{"no overlayfs snapshot, partition committed", "active", false, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := newCommitWait(t, tt.partState, tt.left, nil)
			w.start()
			w.next(5 * time.Second)
			if w.d.state != StateConfiguring {
				t.Errorf("state = %v, want %v", w.d.state, StateConfiguring)
			}
			if got := w.reads.Load(); got != tt.wantReads {
				t.Errorf("overlayfs read %d times, want %d", got, tt.wantReads)
			}
		})
	}
}

// TestWaitingCommitHoldsUntilTheCommit: with overlayfs snapshots of the
// previous release left and the partition under test, nothing may change
// before EVE commits the update, since a fallback must find the old
// release as it left it. The hold ends on the ZbootStatus change that
// reports the commit, and holds the join watchdog and the cluster-config
// monitor meanwhile: a reboot during the test window is a fallback.
func TestWaitingCommitHoldsUntilTheCommit(t *testing.T) {
	for _, partState := range []string{"inprogress", "updating", ""} {
		t.Run("partition "+partState, func(t *testing.T) {
			logs := captureLog(t)
			w := newCommitWait(t, partState, true, nil)
			w.start()
			w.holds(300 * time.Millisecond)
			if w.d.state != StateWaitingCommit {
				t.Fatalf("state = %v while holding, want %v", w.d.state, StateWaitingCommit)
			}
			w.held(time.Second)
			if !strings.Contains(logs.String(), "overlayfs snapshots of the previous release are left") {
				t.Errorf("no hold line in the log:\n%s", logs.String())
			}

			// A change that is not the commit keeps the hold.
			zbootstatus.SetForTest(running("inprogress"))
			w.holds(200 * time.Millisecond)

			zbootstatus.SetForTest(running("active"))
			w.next(5 * time.Second)
			if w.d.state != StateConfiguring {
				t.Errorf("state = %v after the commit, want %v", w.d.state, StateConfiguring)
			}
			if monitor.CommitHeld() {
				t.Error("the hold for the update commit is still in effect after the commit")
			}
		})
	}
}

// TestWaitingCommitReleasesTheHoldWhenLeft: leaving WAITING_COMMIT any
// other way than by the commit, here by SIGTERM, must end the hold too,
// or the join watchdog would never reboot a stalled join again and the
// cluster-config monitor never act.
func TestWaitingCommitReleasesTheHoldWhenLeft(t *testing.T) {
	w := newCommitWait(t, "inprogress", true, nil)
	w.start()
	w.held(time.Second)
	w.d.handleEvent(w.ctx, Event{Type: EvSIGTERM})
	if w.d.state != StateShuttingDown {
		t.Fatalf("state = %v after EvSIGTERM, want %v", w.d.state, StateShuttingDown)
	}
	w.released(2 * time.Second)
}

// TestWaitingCommitSeesACommitDuringTheRead: the overlayfs read can take
// servingTimeout, and a commit that lands meanwhile must not start a hold.
func TestWaitingCommitSeesACommitDuringTheRead(t *testing.T) {
	logs := captureLog(t)
	w := newCommitWait(t, "inprogress", true, nil)
	reading, answer := make(chan struct{}), make(chan struct{})
	w.d.overlayfsLeft = func(context.Context) (bool, error) {
		close(reading)
		<-answer
		return true, nil
	}
	w.start()
	<-reading
	zbootstatus.SetForTest(running("active"))
	close(answer)
	w.next(5 * time.Second)
	if w.d.state != StateConfiguring {
		t.Errorf("state = %v, want %v", w.d.state, StateConfiguring)
	}
	if strings.Contains(logs.String(), "holding until") {
		t.Errorf("a hold was logged for a committed partition:\n%s", logs.String())
	}
}

// TestWaitingCommitTreatsAnUnreadableAnswerAsLeft: an answer that cannot be
// read must not let the bring-up through before the commit. With
// containerd alive the worker holds as if snapshots were left, and says it
// does not know; with containerd gone it takes IMPORTING's way out, back
// to STARTING_CTRD, the only state that starts it, which leads back here.
func TestWaitingCommitTreatsAnUnreadableAnswerAsLeft(t *testing.T) {
	readErr := errors.New("containerd not reachable")

	t.Run("containerd running", func(t *testing.T) {
		logs := captureLog(t)
		w := newCommitWait(t, "inprogress", false, readErr)
		w.start()
		w.holds(300 * time.Millisecond)
		if !strings.Contains(logs.String(), "unknown whether overlayfs snapshots are left") ||
			strings.Contains(logs.String(), "snapshots of the previous release are left") {
			t.Errorf("the hold line does not say the answer is unknown:\n%s", logs.String())
		}
		zbootstatus.SetForTest(running("active"))
		w.next(5 * time.Second)
		if w.d.state != StateConfiguring {
			t.Errorf("state = %v after the commit, want %v", w.d.state, StateConfiguring)
		}
	})

	t.Run("containerd gone", func(t *testing.T) {
		w := newCommitWait(t, "inprogress", false, readErr)
		w.d.containerdRunning = func() bool { return false }
		w.start()
		w.next(5 * time.Second)
		if w.d.state != StateStartingCtrd {
			t.Errorf("state = %v, want %v", w.d.state, StateStartingCtrd)
		}
		if w.d.lastError == nil {
			t.Error("lastError not recorded")
		}
	})
}

// TestWaitingCommitRestartsAnExitedContainerd: pillar's baseosmgr waits for
// the user containerd's socket before it handles the commit, so a
// containerd that exits during the hold would block the commit, and the
// hold, until a reboot, which is a fallback. The hold ends with an error
// instead; WAITING_COMMIT goes through STARTING_CTRD, which starts
// containerd, and back into the hold, never on to the migration.
func TestWaitingCommitRestartsAnExitedContainerd(t *testing.T) {
	w := newCommitWait(t, "inprogress", true, nil)
	var exited atomic.Bool
	w.d.containerdExited = exited.Load
	w.d.containerdRunning = func() bool { return !exited.Load() }
	w.start()
	w.held(time.Second)

	exited.Store(true)
	w.next(5 * time.Second)
	if w.d.state != StateStartingCtrd {
		t.Fatalf("state = %v after containerd exited, want %v", w.d.state, StateStartingCtrd)
	}

	// STARTING_CTRD starts it again.
	exited.Store(false)
	w.start()
	w.held(time.Second)
	w.holds(200 * time.Millisecond)
	if w.entered(StateConfiguring, StateImporting) {
		t.Errorf("states %v: the bring-up went on before the commit", w.states)
	}
}

// TestImportingHoldsAgain: IMPORTING checks the hold again before it
// changes anything, and an uncommitted partition with overlayfs snapshots
// left goes back to WAITING_COMMIT, not on to the migration.
func TestImportingHoldsAgain(t *testing.T) {
	readErr := errors.New("walk overlayfs snapshots: deadline exceeded")
	for _, tt := range []struct {
		name      string
		partState string
		left      bool
		err       error
		running   bool
		want      State
	}{
		{"snapshots left, under test", "inprogress", true, nil, true, StateWaitingCommit},
		{"unknown, containerd running", "inprogress", false, readErr, true, StateWaitingCommit},
		{"unknown, containerd gone", "inprogress", false, readErr, false, StateStartingCtrd},
		{"snapshots left, committed", "active", true, nil, true, StateImporting},
		{"no snapshot, under test", "inprogress", false, nil, true, StateImporting},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := newCommitWait(t, tt.partState, tt.left, tt.err)
			w.d.containerdRunning = func() bool { return tt.running }
			w.d.state = StateImporting
			err := w.d.importHold(context.Background())
			if tt.want == StateImporting {
				if err != nil {
					t.Fatalf("importHold = %v, want nil: the migration goes ahead", err)
				}
				return
			}
			if err == nil {
				t.Fatal("importHold = nil, want an error")
			}
			w.d.handleEvent(w.ctx, Event{Type: EvError, Err: err})
			if w.d.state != tt.want {
				t.Errorf("state = %v, want %v", w.d.state, tt.want)
			}
			if tt.want == StateWaitingCommit && w.d.lastError != nil {
				t.Errorf("lastError = %v: holding is not an error", w.d.lastError)
			}
		})
	}
}

// TestImportingMigratesOnlyWhenCommitted: IMPORTING tells images.Prepare
// whether the running partition is committed, from the same ZbootStatus
// answer the hold reads, and goes on to STARTING_K3S either way. On an
// uncommitted boot with no overlayfs snapshot (leftovers only, or a node
// converted from EVE-kvm) the bring-up is not held, and Prepare skips the
// migration but still registers the payload.
func TestImportingMigratesOnlyWhenCommitted(t *testing.T) {
	for _, tt := range []struct {
		name      string
		partState string
		left      bool
		committed bool
	}{
		{"under test, no overlayfs snapshot", "inprogress", false, false},
		{"nothing delivered, no overlayfs snapshot", "", false, false},
		{"committed", "active", true, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := newCommitWait(t, tt.partState, tt.left, nil)
			var calls []bool
			w.d.prepareImages = func(_ context.Context, committed bool) error {
				calls = append(calls, committed)
				return nil
			}
			w.d.state = StateImporting
			w.d.enterState(w.ctx)
			w.next(5 * time.Second)
			if w.d.state != StateStartingK3s {
				t.Errorf("state = %v, want %v", w.d.state, StateStartingK3s)
			}
			if !slices.Equal(calls, []bool{tt.committed}) {
				t.Errorf("Prepare called with committed %v, want [%v]", calls, tt.committed)
			}
		})
	}
}

// TestWitnessNeverWaitsForTheCommit: the witness runs k3s without an
// agent, so it has no containerd, no images and nothing of an overlayfs
// release to keep. It goes from INSTALLING straight to CONFIGURING and
// never reaches the wait, whatever the snapshots and the partition say.
func TestWitnessNeverWaitsForTheCommit(t *testing.T) {
	defer role.Override(role.Witness)()
	w := newCommitWait(t, "inprogress", true, nil)
	w.d.state = StateInstalling
	w.d.handleEvent(w.ctx, Event{Type: EvInstallDone})
	if w.d.state != StateConfiguring {
		t.Errorf("witness state = %v after EvInstallDone, want %v", w.d.state, StateConfiguring)
	}
	if got := w.reads.Load(); got != 0 {
		t.Errorf("witness read the overlayfs snapshots %d times", got)
	}
}

// TestGlobalSIGTERM checks that EvSIGTERM moves us to ShuttingDown
// from every state. This is the contract that the kube container's
// SIGTERM on stop reliably terminates the daemon regardless of what
// it was doing.
func TestGlobalSIGTERM(t *testing.T) {
	allStates := []State{
		StateInit, StateInstalling, StateStartingCtrd, StateWaitingCommit,
		StateConfiguring, StateStartingK3s, StateImporting, StateWaitK3sReady,
		StateDeploying, StateWaitUpgrade,
		StateSnapshot, StateRunning, StateBackoff, StateStoppingK3s,
		StateRunningHooks, StateClusterTransition, StateWitnessIdle,
		StateQuorumRecovery, StatePreparingReboot,
	}
	ctx := context.Background()
	for _, s := range allStates {
		t.Run(s.String(), func(t *testing.T) {
			d := newTestDaemon()
			d.state = s
			d.handleEvent(ctx, Event{Type: EvSIGTERM})
			if d.state != StateShuttingDown {
				t.Errorf("after EvSIGTERM in %v: state = %v", s, d.state)
			}
		})
	}
}

// TestGlobalSocketStop mirrors the SIGTERM contract for the
// control socket's "stop" command.
func TestGlobalSocketStop(t *testing.T) {
	allStates := []State{
		StateInit, StateInstalling, StateStartingCtrd, StateWaitingCommit,
		StateConfiguring, StateStartingK3s, StateImporting, StateWaitK3sReady,
		StateDeploying, StateWaitUpgrade,
		StateSnapshot, StateRunning, StateBackoff, StateStoppingK3s,
		StateRunningHooks, StateClusterTransition, StateWitnessIdle,
		StateQuorumRecovery, StatePreparingReboot,
	}
	ctx := context.Background()
	for _, s := range allStates {
		t.Run(s.String(), func(t *testing.T) {
			d := newTestDaemon()
			d.state = s
			d.handleEvent(ctx, Event{Type: EvSocketStop})
			if d.state != StateShuttingDown {
				t.Errorf("after EvSocketStop in %v: state = %v", s, d.state)
			}
		})
	}
}

// TestSocketStatus pins the contract that EvSocketStatus is a
// read-only probe: it must reply on the channel and must not
// change the FSM state.
func TestSocketStatus(t *testing.T) {
	ctx := context.Background()
	d := newTestDaemon()
	d.state = StateRunning
	d.phase = PhaseSteady

	reply := make(chan string, 1)
	d.handleEvent(ctx, Event{Type: EvSocketStatus, Reply: reply})

	if d.state != StateRunning {
		t.Errorf("state changed to %v", d.state)
	}
	select {
	case msg := <-reply:
		if msg == "" {
			t.Error("expected non-empty status reply")
		}
	default:
		t.Error("no reply received")
	}
}

// TestQueueRestartPriority verifies that the queue keeps the
// highest-priority pending reason. A cluster recycle observed
// during a SIGHUP-driven restart cycle must not be lost — the
// FSM is supposed to drain to the recycle, not the SIGHUP.
func TestQueueRestartPriority(t *testing.T) {
	d := newTestDaemon()

	d.queueRestart(restartSocket)
	if d.pendingRestart == nil || *d.pendingRestart != restartSocket {
		t.Fatal("expected restartSocket queued")
	}

	d.queueRestart(restartFullRecycle)
	if *d.pendingRestart != restartFullRecycle {
		t.Errorf("pending = %d, want restartFullRecycle", *d.pendingRestart)
	}

	d.queueRestart(restartSIGHUP)
	if *d.pendingRestart != restartFullRecycle {
		t.Errorf("pending = %d, want restartFullRecycle after lower-priority enqueue",
			*d.pendingRestart)
	}
}

// TestNeedsHooks pins the "crash skips hooks" contract. Hooks are
// operator-defined; running them against an already-dead k3s adds
// latency and can fail noisily on a hot-loop crash recovery, so
// crash recovery deliberately bypasses them.
func TestNeedsHooks(t *testing.T) {
	if needsHooks(restartCrash) {
		t.Error("crash should not need hooks")
	}
	for _, r := range []restartReason{
		restartSocket, restartSIGHUP,
		restartConfigChange, restartFullRecycle,
	} {
		if !needsHooks(r) {
			t.Errorf("reason %d should need hooks", r)
		}
	}
}

// TestHandleInitCopiesResult pins the publish-once contract for
// initResult: after EvPrereqsDone the daemon must have copied
// every field and cleared the pointer, so a later spurious
// EvPrereqsDone cannot revive stale data.
func TestHandleInitCopiesResult(t *testing.T) {
	ctx := context.Background()
	d := newTestDaemon()
	d.state = StateInit
	d.initRes = &initResult{
		deviceName:      "test-device",
		uuid:            "test-uuid",
		eveRelease:      "0.0.0-test",
		installKubevirt: true,
		phase:           PhaseSteady,
	}

	d.handleEvent(ctx, Event{Type: EvPrereqsDone})

	if d.deviceName != "test-device" {
		t.Errorf("deviceName = %q", d.deviceName)
	}
	if d.uuid != "test-uuid" {
		t.Errorf("uuid = %q", d.uuid)
	}
	if d.eveRelease != "0.0.0-test" {
		t.Errorf("eveRelease = %q", d.eveRelease)
	}
	if !d.installKubevirt {
		t.Error("installKubevirt = false")
	}
	if d.phase != PhaseSteady {
		t.Errorf("phase = %v", d.phase)
	}
	if d.initRes != nil {
		t.Error("initRes should be nil after consumption")
	}
}

// TestEvRetryCallsEnterState confirms EvRetry triggers a re-entry
// of the current state via enterStateFn rather than a transition.
// This is what makes the retry-on-error pattern idempotent — a
// state can be re-entered without first transitioning out.
func TestEvRetryCallsEnterState(t *testing.T) {
	ctx := context.Background()
	d := newTestDaemon()
	d.state = StateConfiguring

	called := false
	d.enterStateFn = func(context.Context) { called = true }

	d.handleEvent(ctx, Event{Type: EvRetry})

	if !called {
		t.Error("enterStateFn was not called on EvRetry")
	}
	if d.state != StateConfiguring {
		t.Errorf("state changed to %v", d.state)
	}
}

// TestComputeBackoff covers the four branches of the backoff
// arithmetic that drive crash recovery cadence:
//
//   - stable run (k3sStartedAt > stableThreshold ago) → reset to
//     minBackoff regardless of current backoff;
//   - unstable run → double up to maxBackoff;
//   - cap saturates at maxBackoff (next double does not exceed);
//   - k3sStartedAt zero (never set) → treated as unstable.
//
// A regression on any of these silently changes the recovery
// pacing — there is no log line that says "this should have
// reset", so the FSM table tests alone would not catch it.
func TestComputeBackoff(t *testing.T) {
	cases := []struct {
		name         string
		startedDelta time.Duration // sub from now; 0 = zero time
		initBackoff  time.Duration
		wantBackoff  time.Duration
	}{
		{
			name:         "stable run resets to minBackoff",
			startedDelta: 5 * time.Minute,
			initBackoff:  4 * time.Minute,
			wantBackoff:  minBackoff,
		},
		{
			name:         "unstable run doubles",
			startedDelta: 1 * time.Second,
			initBackoff:  10 * time.Second,
			wantBackoff:  20 * time.Second,
		},
		{
			name:         "double saturates at maxBackoff",
			startedDelta: 1 * time.Second,
			initBackoff:  4 * time.Minute,
			wantBackoff:  maxBackoff,
		},
		{
			name:         "already at maxBackoff stays",
			startedDelta: 1 * time.Second,
			initBackoff:  maxBackoff,
			wantBackoff:  maxBackoff,
		},
		{
			name:         "zero k3sStartedAt treated as unstable",
			startedDelta: 0,
			initBackoff:  10 * time.Second,
			wantBackoff:  20 * time.Second,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := newTestDaemon()
			d.backoff = c.initBackoff
			if c.startedDelta > 0 {
				d.k3sStartedAt = time.Now().Add(-c.startedDelta)
			}
			d.computeBackoff()
			if d.backoff != c.wantBackoff {
				t.Errorf("backoff = %v, want %v", d.backoff, c.wantBackoff)
			}
		})
	}
}

// TestProcessPendingRestart pins the queue/drain symmetry: each
// reason must drain back to the matching event type, with
// pendingRestart cleared. A reordering of restartReason constants
// without updating processPendingRestart would silently route a
// queued ClusterToSingle into an EvSocketRestart — exactly the
// kind of regression this test catches.
func TestProcessPendingRestart(t *testing.T) {
	cases := []struct {
		reason   restartReason
		wantType EventType
	}{
		{restartSocket, EvSocketRestart},
		{restartSIGHUP, EvSIGHUP},
		{restartConfigChange, EvConfigChange},
		{restartFullRecycle, EvClusterRecycle},
		{restartSingleToCluster, EvSingleToCluster},
		{restartClusterToSingle, EvClusterToSingle},
	}
	for _, c := range cases {
		t.Run(c.wantType.String(), func(t *testing.T) {
			d := newTestDaemon()
			r := c.reason
			d.pendingRestart = &r
			d.processPendingRestart()
			if d.pendingRestart != nil {
				t.Errorf("pendingRestart not cleared: %v", *d.pendingRestart)
			}
			// processPendingRestart now sends from a goroutine to
			// avoid blocking the run loop. Wait briefly for the
			// send.
			select {
			case ev := <-d.eventCh:
				if ev.Type != c.wantType {
					t.Errorf("got %s, want %s", ev.Type, c.wantType)
				}
			case <-time.After(time.Second):
				t.Fatalf("no event posted for reason %d", c.reason)
			}
		})
	}
}

// TestBridgeMonitorRestartsMapping covers the explicit per-reason
// mapping plus the unknown-reason fallback. The fallback is the
// safety net so a future monitor.RestartReason added without
// updating this switch still triggers a config-reload restart
// rather than dropping the signal.
func TestBridgeMonitorRestartsMapping(t *testing.T) {
	cases := []struct {
		name     string
		reason   monitor.RestartReason
		wantType EventType
	}{
		{"FullRecycle", monitor.RestartFullRecycle, EvClusterRecycle},
		{"ConfigChange", monitor.RestartConfigChange, EvConfigChange},
		{"SingleToCluster", monitor.RestartSingleToCluster, EvSingleToCluster},
		{"ClusterToSingle", monitor.RestartClusterToSingle, EvClusterToSingle},
		{"Unknown falls back to ConfigChange", monitor.RestartReason(999), EvConfigChange},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := newTestDaemon()
			d.bridgeOneMonitorRestart(c.reason)
			select {
			case ev := <-d.eventCh:
				if ev.Type != c.wantType {
					t.Errorf("got %s, want %s", ev.Type, c.wantType)
				}
			default:
				t.Fatal("no event posted")
			}
		})
	}
}

// TestRestartReasonMonitorAlignment pins the numeric equality
// between restartReason 3..6 and monitor.Restart* — the comment
// in main.go relies on this for human readability and a parity
// test catches any future drift on either side.
func TestRestartReasonMonitorAlignment(t *testing.T) {
	pairs := []struct {
		name string
		a    restartReason
		b    monitor.RestartReason
	}{
		{"ConfigChange", restartConfigChange, monitor.RestartConfigChange},
		{"FullRecycle", restartFullRecycle, monitor.RestartFullRecycle},
		{"SingleToCluster", restartSingleToCluster, monitor.RestartSingleToCluster},
		{"ClusterToSingle", restartClusterToSingle, monitor.RestartClusterToSingle},
		{"QuorumRecovery", restartQuorumRecovery, monitor.RestartQuorumRecovery},
	}
	for _, p := range pairs {
		if int(p.a) != int(p.b) {
			t.Errorf("%s: restartReason=%d monitor=%d (alignment broken)",
				p.name, int(p.a), int(p.b))
		}
	}
}

// TestStatusStringConditionalShape covers the non-obvious branches
// of the status socket reply: the k3s=dead / k3s=stopping /
// k3s=not-started tokens that external watchers read to
// distinguish recovery from a never-started daemon, and the
// transition-step=… token that only appears during a
// CLUSTER_TRANSITION with a non-empty step.
func TestStatusStringConditionalShape(t *testing.T) {
	cases := []struct {
		name           string
		setup          func(*daemon)
		wantContains   []string
		wantNotContain []string
	}{
		{
			name: "Backoff reports k3s=dead",
			setup: func(d *daemon) {
				d.state = StateBackoff
			},
			wantContains: []string{"state=BACKOFF", "k3s=dead"},
		},
		{
			name: "StoppingK3s reports k3s=stopping",
			setup: func(d *daemon) {
				d.state = StateStoppingK3s
			},
			wantContains: []string{"state=STOPPING_K3S", "k3s=stopping"},
		},
		{
			name: "Init reports k3s=not-started",
			setup: func(d *daemon) {
				d.state = StateInit
			},
			wantContains: []string{"state=INIT", "k3s=not-started"},
		},
		{
			name: "ClusterTransition with step exposes transition-step",
			setup: func(d *daemon) {
				d.state = StateClusterTransition
				d.setTransitionStep("rotate-token")
			},
			wantContains: []string{
				"state=CLUSTER_TRANSITION",
				"transition-step=rotate-token",
			},
		},
		{
			name: "ClusterTransition with empty step omits the field",
			setup: func(d *daemon) {
				d.state = StateClusterTransition
			},
			wantContains:   []string{"state=CLUSTER_TRANSITION"},
			wantNotContain: []string{"transition-step="},
		},
		{
			name: "lastError surfaces when set",
			setup: func(d *daemon) {
				d.state = StateRunning
				d.lastError = errors.New("boom")
			},
			wantContains: []string{`last-error="boom"`},
		},
		{
			name: "pendingRestart surfaces when set",
			setup: func(d *daemon) {
				d.state = StateBackoff
				r := restartFullRecycle
				d.pendingRestart = &r
			},
			wantContains: []string{"pending-restart=full-recycle"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := newTestDaemon()
			c.setup(d)
			got := d.statusString()
			for _, want := range c.wantContains {
				if !strings.Contains(got, want) {
					t.Errorf("got %q, missing %q", got, want)
				}
			}
			for _, notWant := range c.wantNotContain {
				if strings.Contains(got, notWant) {
					t.Errorf("got %q, should not contain %q", got, notWant)
				}
			}
		})
	}
}

// TestGraphReport covers the live overlay k3s-sctl prints: a signal edge
// must say whether its condition holds, and a component gated by an
// unmet condition must be named along with what it waits on. Without
// that an operator only learns a component has not run, not why.
func TestGraphReport(t *testing.T) {
	edges := []deploy.Edge{
		{From: "namespace", To: "multus", Rule: "signal",
			Signal: deploy.EveKubeAppNamespaceExists},
		{From: "multus", To: "cdi-operator", Rule: "signal",
			Signal: deploy.MultusCNIReady},
		{From: "cdi-operator", To: "cdi", Rule: "signal",
			Signal: deploy.CDIOperatorReady},
		{From: "manifests", To: "longhorn", Rule: "policy"},
	}

	bus := deploy.NewBus()
	bus.Emit(deploy.EveKubeAppNamespaceExists)
	bus.Emit(deploy.MultusCNIReady)

	got := graphReport(edges, bus)

	for _, want := range []string{
		"signal EveKubeAppNamespaceExists [met]",
		"signal MultusCNIReady [met]",
		"signal CDIOperatorReady [WAITING]",
		"blocked: cdi(CDIOperatorReady)",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("report missing %q\n--- got ---\n%s", want, got)
		}
	}
	// A policy edge has no condition to report.
	if strings.Contains(got, "manifests → longhorn  signal") {
		t.Errorf("policy edge reported as a signal\n%s", got)
	}
	// cdi-operator's own gate is met, so it must not appear as blocked.
	if strings.Contains(got, "cdi-operator(") {
		t.Errorf("cdi-operator reported blocked though MultusCNIReady is met\n%s", got)
	}
}

func TestGraphReportEmptyAndNilBus(t *testing.T) {
	if got := graphReport(nil, nil); !strings.Contains(got, "no dependency edges") {
		t.Errorf("empty graph: got %q", got)
	}
	// A nil bus must read as nothing met rather than panic.
	edges := []deploy.Edge{
		{From: "a", To: "b", Rule: "signal", Signal: deploy.MultusCNIReady},
	}
	got := graphReport(edges, nil)
	if !strings.Contains(got, "[WAITING]") || !strings.Contains(got, "blocked: b(MultusCNIReady)") {
		t.Errorf("nil bus: got %q", got)
	}
}

// TestJoinStageRankOnlyCountsForwardProgress pins what "progress" means
// for the join watchdog. A crash-looping node cycles
// STARTING_K3S → WAIT_K3S_READY → BACKOFF forever; if any of that read
// as progress the watchdog would never fire on the failure it exists
// for. Equally, a slow join that keeps advancing must keep kicking it.
func TestJoinStageRankOnlyCountsForwardProgress(t *testing.T) {
	forward := []State{
		StateImporting, StateStartingK3s, StateWaitK3sReady,
		StateDeploying, StateSnapshot, StateRunning,
	}
	last := 0
	for _, s := range forward {
		r := joinStageRank(s)
		if r <= last {
			t.Errorf("joinStageRank(%v) = %d, want > %d — the join path must be strictly ordered",
				s, r, last)
		}
		last = r
	}

	for _, s := range []State{
		StateBackoff, StateStoppingK3s, StateRunningHooks,
		StateClusterTransition, StateInit, StateInstalling,
		StateStartingCtrd, StateWaitingCommit, StateConfiguring,
		StateShuttingDown,
	} {
		if r := joinStageRank(s); r != 0 {
			t.Errorf("joinStageRank(%v) = %d, want 0 — revisiting this is not progress", s, r)
		}
	}
}

// TestNoteJoinProgressIgnoresRepeats: the crash loop in full. Only the
// first arrival at each stage advances; going round again does not.
func TestNoteJoinProgressIgnoresRepeats(t *testing.T) {
	d := newTestDaemon()

	d.noteJoinProgress(StateStartingK3s)
	d.noteJoinProgress(StateWaitK3sReady)
	peak := d.joinStageReached

	// ... and now it crash-loops.
	for range 3 {
		d.noteJoinProgress(StateBackoff)
		d.noteJoinProgress(StateStartingK3s)
		d.noteJoinProgress(StateWaitK3sReady)
	}
	if d.joinStageReached != peak {
		t.Errorf("joinStageReached = %d after a crash loop, want %d unchanged",
			d.joinStageReached, peak)
	}

	// Reaching RUNNING is completion and resets the episode.
	d.noteJoinProgress(StateRunning)
	if d.joinStageReached != 0 {
		t.Errorf("joinStageReached = %d after RUNNING, want 0", d.joinStageReached)
	}
}

// TestJoinStageResetsWhenATransitionCompletes is the edge-dev2 bug.
// joinStageReached is a high-water mark, and first boot climbs it to
// SNAPSHOT before any transition runs. If it is not cleared when the
// join starts, every stage of that join (STARTING_K3S, IMPORTING,
// WAIT_K3S_READY) ranks below the mark, records no progress at all, and
// the watchdog reboots a healthy node the moment the stall limit
// expires — which it did, twice, on 2026-08-02.
func TestJoinStageResetsWhenATransitionCompletes(t *testing.T) {
	ctx := context.Background()
	d := newTestDaemon()

	// First boot climbs to SNAPSHOT.
	for _, s := range []State{
		StateStartingK3s, StateImporting, StateWaitK3sReady,
		StateDeploying, StateSnapshot,
	} {
		d.noteJoinProgress(s)
	}
	if d.joinStageReached != joinStageRank(StateSnapshot) {
		t.Fatalf("precondition: joinStageReached = %d, want %d",
			d.joinStageReached, joinStageRank(StateSnapshot))
	}

	// The transition finishes and hands off to STARTING_K3S.
	d.state = StateClusterTransition
	d.restartReason = restartSingleToCluster
	d.handleEvent(ctx, Event{Type: EvTransitionDone})

	// The handler clears the mark and then transitions to
	// STARTING_K3S, which immediately re-records rank 2. What matters
	// is that the mark came DOWN from SNAPSHOT: without the reset it
	// would still read 5 and nothing in the join could ever exceed it.
	if got, want := d.joinStageReached, joinStageRank(StateStartingK3s); got != want {
		t.Fatalf("joinStageReached = %d after EvTransitionDone, want %d "+
			"(reset, then STARTING_K3S recorded)", got, want)
	}
	if d.joinStageReached >= joinStageRank(StateSnapshot) {
		t.Fatalf("joinStageReached = %d still at or above the first-boot "+
			"high-water mark %d — the join would record no progress at all",
			d.joinStageReached, joinStageRank(StateSnapshot))
	}

	// And the rest of the join's stages keep counting.
	d.noteJoinProgress(StateWaitK3sReady)
	if d.joinStageReached != joinStageRank(StateWaitK3sReady) {
		t.Errorf("joinStageReached = %d, want %d", d.joinStageReached,
			joinStageRank(StateWaitK3sReady))
	}
}

// TestGraphReplyByRole covers the one k3s-sctl answer that could
// mislead: the deploy graph is built without reference to the role and
// its signal bus is only ever published to by DeployAll, so a witness
// answering normally would report pkg/kube's components as WAITING
// forever.
func TestGraphReplyByRole(t *testing.T) {
	t.Run("the witness refuses", func(t *testing.T) {
		defer role.Override(role.Witness)()
		got := (&daemon{}).graphReply()
		if !strings.HasPrefix(got, "ERR:") {
			t.Errorf("graphReply() = %q, want an ERR reply", got)
		}
		if strings.Contains(got, "longhorn") {
			t.Errorf("graphReply() leaked the kube graph: %q", got)
		}
	})

	t.Run("the kube role still gets its graph", func(t *testing.T) {
		defer role.Override(role.Kube)()
		got := (&daemon{signals: deploy.NewBus()}).graphReply()
		if strings.HasPrefix(got, "ERR:") {
			t.Fatalf("graphReply() = %q, want a graph", got)
		}
		if !strings.Contains(got, "longhorn") {
			t.Errorf("graphReply() = %q, want the deploy graph", got)
		}
	})
}

// TestWitnessInputsOf pins which status changes may restart the witness.
func TestWitnessInputsOf(t *testing.T) {
	base := types.EdgeNodeClusterStatus{
		ClusterID:                types.UUIDandVersion{UUID: uuid.Must(uuid.NewV4())},
		WitnessIP:                net.ParseIP("10.244.244.5"),
		JoinServerIP:             net.ParseIP("10.244.244.2"),
		EncryptedClusterToken:    "token",
		QuorumRecoveryGeneration: 1,
		BootstrapNode:            true,
		ClusterIPIsReady:         true,
	}
	mod := func(f func(*types.EdgeNodeClusterStatus)) types.EdgeNodeClusterStatus {
		st := base
		f(&st)
		return st
	}
	tests := []struct {
		name    string
		st      types.EdgeNodeClusterStatus
		present bool
		same    bool
	}{
		{"port flap", mod(func(s *types.EdgeNodeClusterStatus) { s.ClusterIPIsReady = false }), true, true},
		{"cluster interface", mod(func(s *types.EdgeNodeClusterStatus) { s.ClusterInterface = "eth1" }), true, true},
		{"witness IP moved", mod(func(s *types.EdgeNodeClusterStatus) { s.WitnessIP = net.ParseIP("10.244.244.6") }), true, false},
		{"seed moved", mod(func(s *types.EdgeNodeClusterStatus) { s.BootstrapNode = false }), true, false},
		{"join server moved", mod(func(s *types.EdgeNodeClusterStatus) { s.JoinServerIP = net.ParseIP("10.244.244.3") }), true, false},
		{"token rotated", mod(func(s *types.EdgeNodeClusterStatus) { s.EncryptedClusterToken = "t2" }), true, false},
		{"quorum recovery", mod(func(s *types.EdgeNodeClusterStatus) { s.QuorumRecoveryGeneration = 2 }), true, false},
		{"status deleted", types.EdgeNodeClusterStatus{}, false, false},
	}
	want := witnessInputsOf(base, true)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := witnessInputsOf(tc.st, tc.present) == want; got != tc.same {
				t.Fatalf("inputs equal = %v, want %v", got, tc.same)
			}
		})
	}
}

// TestWorkConfigureWitnessNoClusterStatus pins that a device in no cluster
// is a witness that is not wanted, rather than a failure CONFIGURING would
// retry every few seconds for as long as the device stays out of a cluster.
func TestWorkConfigureWitnessNoClusterStatus(t *testing.T) {
	encstatus.ResetForTest()
	err := newTestDaemon().workConfigureWitness(context.Background())
	if !errors.Is(err, witness.ErrNotWanted) {
		t.Fatalf("workConfigureWitness() = %v, want %v", err, witness.ErrNotWanted)
	}
}

// TestCrashLogCapturesPanic pins what the last investigation went
// looking for and could not find: a panic has to survive in a file. The
// runtime writes them to stderr, which for this service is a FIFO
// nothing archives, so without this the daemon log simply stops
// mid-recovery and a crash is indistinguishable from a clean exit.
func TestCrashLogCapturesPanic(t *testing.T) {
	if os.Getenv("KUBE_INIT_CRASH_CHILD") == "1" {
		crashLogPath = os.Getenv("KUBE_INIT_CRASH_PATH")
		setupCrashLog()
		panic("deliberate panic from the crash-log test")
	}

	path := filepath.Join(t.TempDir(), "crash.log")
	cmd := exec.Command(os.Args[0], "-test.run=TestCrashLogCapturesPanic")
	cmd.Env = append(os.Environ(),
		"KUBE_INIT_CRASH_CHILD=1",
		"KUBE_INIT_CRASH_PATH="+path)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("child exited cleanly, want a panic; output:\n%s", out)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read crash log: %v", err)
	}
	if !strings.Contains(string(raw), "deliberate panic from the crash-log test") {
		t.Errorf("crash log lacks the panic message, got:\n%s", raw)
	}
	if !strings.Contains(string(raw), "goroutine") {
		t.Errorf("crash log lacks a stack trace, got:\n%s", raw)
	}
}

// TestRotateCrashLog checks that a report left by a previous run is kept
// once, as .prev, and that a crash loop cannot grow the log without limit.
func TestRotateCrashLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crash.log")
	prev := path + ".prev"
	write := func(content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0644); err != nil {
			t.Fatalf("write crash log: %v", err)
		}
	}
	read := func(p string) string {
		t.Helper()
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		return string(raw)
	}

	rotateCrashLog(path)
	if _, err := os.Stat(prev); !os.IsNotExist(err) {
		t.Fatalf("no log to rotate, but %s exists (err=%v)", prev, err)
	}

	write("")
	rotateCrashLog(path)
	if _, err := os.Stat(prev); !os.IsNotExist(err) {
		t.Fatalf("empty log rotated to %s (err=%v)", prev, err)
	}

	write("first panic")
	rotateCrashLog(path)
	if got := read(prev); got != "first panic" {
		t.Errorf("%s = %q, want the first report", prev, got)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Errorf("crash log not moved aside (err=%v)", err)
	}

	write("second panic")
	rotateCrashLog(path)
	if got := read(prev); got != "second panic" {
		t.Errorf("%s = %q, want only the latest report", prev, got)
	}
}

// TestQuorumRecoveryDeferredDuringBringUp pins where the recovery may
// interrupt. Acting during INIT, INSTALLING or STARTING_CTRD skips
// STARTING_CTRD, because the way back from a recovery is to CONFIGURING,
// and the node is left with no container runtime: observed as IMPORTING
// hanging forever on a containerd socket that never appeared. The way
// out of all three runs through CONFIGURING, which evaluates the
// recovery itself.
func TestQuorumRecoveryDeferredDuringBringUp(t *testing.T) {
	deferred := []State{StateInit, StateInstalling, StateStartingCtrd}
	for _, st := range deferred {
		t.Run("deferred in "+st.String(), func(t *testing.T) {
			d := newTestDaemon()
			d.state = st
			d.handleEvent(context.Background(), Event{Type: EvQuorumRecovery})
			if d.state != st {
				t.Errorf("state = %v, want it to stay %v", d.state, st)
			}
		})
	}

	acts := []State{StateConfiguring, StateStartingK3s, StateWaitK3sReady,
		StateRunning, StateBackoff}
	for _, st := range acts {
		t.Run("acts in "+st.String(), func(t *testing.T) {
			d := newTestDaemon()
			d.state = st
			d.handleEvent(context.Background(), Event{Type: EvQuorumRecovery})
			if d.state != StateStoppingK3s {
				t.Errorf("state = %v, want %v", d.state, StateStoppingK3s)
			}
			if d.restartReason != restartQuorumRecovery {
				t.Errorf("restartReason = %v, want restartQuorumRecovery", d.restartReason)
			}
		})
	}
}

// TestBringUpStatesPrecedeConfiguring pins the ordering the quorum
// recovery guard relies on: everything below CONFIGURING is bring-up,
// during which a recovery must not act. Inserting a state there changes
// what the guard defers, so this fails and forces the decision.
func TestBringUpStatesPrecedeConfiguring(t *testing.T) {
	var got []string
	for st := StateInit; st < StateConfiguring; st++ {
		got = append(got, st.String())
	}
	want := []string{"INIT", "INSTALLING", "STARTING_CTRD", "WAITING_COMMIT"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("states before CONFIGURING = %v, want %v", got, want)
	}
}

// TestWaitForWork: the wait ends once every piece of work returned, at
// the bound naming what still runs, or when the context ends.
func TestWaitForWork(t *testing.T) {
	t.Run("no work returns at once", func(t *testing.T) {
		if err := waitForWork(context.Background(), nil, time.Hour); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("returns when the work exits", func(t *testing.T) {
		done := make(chan struct{})
		go func() {
			time.Sleep(20 * time.Millisecond)
			close(done)
		}()
		start := time.Now()
		if err := waitForWork(context.Background(),
			[]workItem{{what: "runner", done: done}}, time.Hour); err != nil {
			t.Fatal(err)
		}
		if time.Since(start) > time.Minute {
			t.Fatal("did not return when the work exited")
		}
	})

	t.Run("gives up after the bound", func(t *testing.T) {
		start := time.Now()
		err := waitForWork(context.Background(),
			[]workItem{{what: "runner", done: make(chan struct{})}}, 50*time.Millisecond)
		if time.Since(start) < 50*time.Millisecond {
			t.Fatal("returned before the bound")
		}
		if err == nil || !strings.Contains(err.Error(), "runner") {
			t.Errorf("err = %v, want one naming the work still running", err)
		}
	})

	t.Run("returns when the context is cancelled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		err := waitForWork(ctx, []workItem{{what: "runner", done: make(chan struct{})}}, time.Hour)
		if !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want context.Canceled", err)
		}
	})
}

// prepareFakes stands in for k3s, the removal of the superseded images,
// the copy and the applied component version, and records what ran in
// order.
type prepareFakes struct {
	mu        sync.Mutex
	calls     []string
	vsBuild   int // appliedVsBuild's answer
	removeErr error
	// inUse names the superseded images the removal keeps.
	inUse   []string
	copyErr error
	// copyGate and stopGate, when set, hold the copy and the stop until
	// they are closed.
	copyGate, stopGate chan struct{}
}

func (f *prepareFakes) record(call string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call)
}

func (f *prepareFakes) ran() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

// newPrepareDaemon is a test daemon in st whose PREPARING_REBOOT and
// SHUTTING_DOWN run their real entry actions against f.
func newPrepareDaemon(st State, f *prepareFakes) *daemon {
	d := newTestDaemon()
	d.state = st
	d.enterStateFn = func(ctx context.Context) {
		if d.state == StatePreparingReboot || d.state == StateShuttingDown {
			d.enterState(ctx)
		}
	}
	d.appliedVsBuild = func() int { return f.vsBuild }
	d.stopK3s = func() error {
		f.record("stop")
		if f.stopGate != nil {
			<-f.stopGate
		}
		return nil
	}
	d.removeSuperseded = func(context.Context) (images.SupersedeResult, error) {
		f.record("remove")
		return images.SupersedeResult{Removed: 2, InUse: f.inUse}, f.removeErr
	}
	d.copyPayload = func() (images.CopyResult, error) {
		if f.copyGate != nil {
			<-f.copyGate
		}
		f.record("copy")
		if f.copyErr != nil {
			return images.CopyResult{}, f.copyErr
		}
		return images.CopyResult{Blobs: 3, Layers: 2, Bytes: 4096}, nil
	}
	return d
}

// requestPrepare hands the daemon a prepare-reboot request, as the
// control socket does, and returns the channel its reply comes on.
func requestPrepare(d *daemon) chan string {
	reply := make(chan string, 1)
	d.handleEvent(context.Background(), Event{Type: EvPrepareReboot, Reply: reply})
	return reply
}

// awaitReply runs the event loop until reply is answered.
func awaitReply(t *testing.T, d *daemon, reply chan string) string {
	t.Helper()
	timeout := time.After(10 * time.Second)
	for {
		select {
		case r := <-reply:
			return r
		case ev := <-d.eventCh:
			d.handleEvent(context.Background(), ev)
		case <-timeout:
			t.Fatalf("no reply (state %v)", d.state)
			return ""
		}
	}
}

const copiedReply = "OK: copied 3 blobs, 2 layers, 4096 bytes"

// Once the pass has applied this build's components, the superseded
// copies go first, while containerd still serves, then k3s stops and
// the links become copies.
func TestPrepareRebootStopsK3sAndCopies(t *testing.T) {
	f := &prepareFakes{}
	d := newPrepareDaemon(StateRunning, f)

	if got := awaitReply(t, d, requestPrepare(d)); got != copiedReply {
		t.Errorf("reply = %q, want %q", got, copiedReply)
	}
	if d.state != StatePreparingReboot {
		t.Errorf("state = %v, want %v", d.state, StatePreparingReboot)
	}
	if got, want := f.ran(), []string{"remove", "stop", "copy"}; !slices.Equal(got, want) {
		t.Errorf("ran %v, want %v", got, want)
	}
	if !d.supersededRemoved {
		t.Error("supersededRemoved not set")
	}
}

// Superseded copies deleted earlier in RUNNING are not looked for again.
func TestPrepareRebootAfterTheSupersededCopiesAreGone(t *testing.T) {
	f := &prepareFakes{}
	d := newPrepareDaemon(StateRunning, f)
	d.supersededRemoved = true

	if got := awaitReply(t, d, requestPrepare(d)); got != copiedReply {
		t.Errorf("reply = %q, want %q", got, copiedReply)
	}
	if got, want := f.ran(), []string{"stop", "copy"}; !slices.Equal(got, want) {
		t.Errorf("ran %v, want %v", got, want)
	}
}

// Until the pass has applied this build's components, the cluster may
// still run the copies' versions: copying the new ones too would put two
// versions on /persist.
func TestPrepareRebootSkipsTheCopyWhileThePassIsPending(t *testing.T) {
	f := &prepareFakes{vsBuild: -1}
	d := newPrepareDaemon(StateRunning, f)

	want := "OK: copy skipped: component pass pending"
	if got := awaitReply(t, d, requestPrepare(d)); got != want {
		t.Errorf("reply = %q, want %q", got, want)
	}
	if got, want := f.ran(), []string{"stop"}; !slices.Equal(got, want) {
		t.Errorf("ran %v, want %v", got, want)
	}
}

// After a forced fallback the cluster runs a newer release's components:
// their images are neither superseded nor this payload's to copy.
func TestPrepareRebootSkipsTheCopyWhenComponentsAreNewer(t *testing.T) {
	f := &prepareFakes{vsBuild: 1}
	d := newPrepareDaemon(StateRunning, f)

	want := "OK: copy skipped: components newer than this build"
	if got := awaitReply(t, d, requestPrepare(d)); got != want {
		t.Errorf("reply = %q, want %q", got, want)
	}
	if got, want := f.ran(), []string{"stop"}; !slices.Equal(got, want) {
		t.Errorf("ran %v, want %v", got, want)
	}
}

// Work the preparation cancelled, such as a registration still writing
// links, has returned before anything is removed, stopped or copied.
func TestPrepareRebootWaitsForCancelledWork(t *testing.T) {
	f := &prepareFakes{}
	d := newPrepareDaemon(StateImporting, f)
	release := make(chan struct{})
	d.startAsync(context.Background(), func(context.Context) error {
		<-release
		f.record("registered")
		return nil
	}, EvImagesDone)

	reply := requestPrepare(d)
	idle := time.After(200 * time.Millisecond)
	for waiting := true; waiting; {
		select {
		case ev := <-d.eventCh:
			d.handleEvent(context.Background(), ev)
		case r := <-reply:
			t.Fatalf("replied %q before the registration returned", r)
		case <-idle:
			waiting = false
		}
	}
	if calls := f.ran(); len(calls) != 0 {
		t.Errorf("ran %v before the registration returned", calls)
	}

	close(release)
	if got := awaitReply(t, d, reply); got != copiedReply {
		t.Errorf("reply = %q, want %q", got, copiedReply)
	}
	if got, want := f.ran(), []string{"registered", "remove", "stop", "copy"}; !slices.Equal(got, want) {
		t.Errorf("ran %v, want %v", got, want)
	}
}

// Work that does not return in time leaves everything as it is: the
// links stay links, k3s is not stopped under it.
func TestPrepareRebootGivesUpOnStuckWork(t *testing.T) {
	f := &prepareFakes{}
	d := newPrepareDaemon(StateImporting, f)
	d.workExitBound = 50 * time.Millisecond
	stuck := make(chan struct{})
	t.Cleanup(func() { close(stuck) })
	d.startAsync(context.Background(), func(context.Context) error {
		<-stuck
		return nil
	}, EvImagesDone)

	want := "ERR: work still running after 50ms: IMPORTING"
	if got := awaitReply(t, d, requestPrepare(d)); got != want {
		t.Errorf("reply = %q, want %q", got, want)
	}
	if got := awaitReply(t, d, requestPrepare(d)); got != want {
		t.Errorf("second reply = %q, want %q", got, want)
	}
	if calls := f.ran(); len(calls) != 0 {
		t.Errorf("ran %v, want nothing", calls)
	}
}

// The superseded copies must be gone before the new version is copied.
func TestPrepareRebootReportsARemovalError(t *testing.T) {
	f := &prepareFakes{removeErr: errors.New("containerd not reachable")}
	d := newPrepareDaemon(StateRunning, f)

	got := awaitReply(t, d, requestPrepare(d))
	if !strings.HasPrefix(got, "ERR: ") || !strings.Contains(got, "containerd not reachable") {
		t.Errorf("reply = %q, want ERR: with the removal's error", got)
	}
	if got, want := f.ran(), []string{"remove", "stop"}; !slices.Equal(got, want) {
		t.Errorf("ran %v, want %v", got, want)
	}
	if d.supersededRemoved {
		t.Error("supersededRemoved set after a failed removal")
	}
}

func TestPrepareRebootReportsCopyError(t *testing.T) {
	f := &prepareFakes{copyErr: fmt.Errorf("%w: need 9 bytes", images.ErrNotEnoughSpace)}
	d := newPrepareDaemon(StateRunning, f)

	got := awaitReply(t, d, requestPrepare(d))
	if !strings.HasPrefix(got, "ERR: ") || !strings.Contains(got, images.ErrNotEnoughSpace.Error()) {
		t.Errorf("reply = %q, want ERR: %v", got, images.ErrNotEnoughSpace)
	}
	if d.state != StatePreparingReboot {
		t.Errorf("state = %v, want %v", d.state, StatePreparingReboot)
	}
	select {
	case ev := <-d.eventCh:
		t.Errorf("unexpected %v after the reply", ev.Type)
	case <-time.After(100 * time.Millisecond):
	}
}

// Whatever the daemon was doing is cancelled: the node reboots next.
func TestPrepareRebootFromAnyState(t *testing.T) {
	for _, st := range []State{
		StateInit, StateInstalling, StateStartingCtrd, StateWaitingCommit,
		StateConfiguring, StateStartingK3s, StateImporting, StateWaitK3sReady,
		StateDeploying, StateWaitUpgrade, StateSnapshot, StateRunning,
		StateBackoff, StateStoppingK3s, StateRunningHooks,
		StateClusterTransition, StateWitnessIdle, StateQuorumRecovery,
	} {
		t.Run(st.String(), func(t *testing.T) {
			f := &prepareFakes{}
			d := newPrepareDaemon(st, f)
			cancelled := false
			d.cancelWork = func() { cancelled = true }

			if got := awaitReply(t, d, requestPrepare(d)); got != copiedReply {
				t.Errorf("reply = %q, want %q", got, copiedReply)
			}
			if !cancelled {
				t.Error("the state's work was not cancelled")
			}
			if d.state != StatePreparingReboot {
				t.Errorf("state = %v, want %v", d.state, StatePreparingReboot)
			}
			if got, want := f.ran(), []string{"remove", "stop", "copy"}; !slices.Equal(got, want) {
				t.Errorf("ran %v, want %v", got, want)
			}
		})
	}
}

// A request while the copy runs gets its result, and one after it the
// stored result: the copy runs once.
func TestPrepareRebootTwiceCopiesOnce(t *testing.T) {
	f := &prepareFakes{copyGate: make(chan struct{})}
	d := newPrepareDaemon(StateRunning, f)

	first := requestPrepare(d)
	second := requestPrepare(d)
	close(f.copyGate)
	if got := awaitReply(t, d, first); got != copiedReply {
		t.Errorf("first reply = %q, want %q", got, copiedReply)
	}
	if got := awaitReply(t, d, second); got != copiedReply {
		t.Errorf("second reply = %q, want %q", got, copiedReply)
	}
	if got := awaitReply(t, d, requestPrepare(d)); got != copiedReply {
		t.Errorf("third reply = %q, want %q", got, copiedReply)
	}
	if got, want := f.ran(), []string{"remove", "stop", "copy"}; !slices.Equal(got, want) {
		t.Errorf("ran %v, want %v", got, want)
	}
}

// A shutdown still ends the daemon, and a request left waiting is told.
func TestSigtermWhilePreparingShutsDown(t *testing.T) {
	for _, ev := range []EventType{EvSIGTERM, EvSocketStop} {
		t.Run(ev.String(), func(t *testing.T) {
			f := &prepareFakes{copyGate: make(chan struct{})}
			t.Cleanup(func() { close(f.copyGate) })
			d := newPrepareDaemon(StateRunning, f)

			reply := requestPrepare(d)
			d.handleEvent(context.Background(), Event{Type: ev})
			if d.state != StateShuttingDown {
				t.Errorf("state = %v, want %v", d.state, StateShuttingDown)
			}
			select {
			case got := <-reply:
				if got != "ERR: shutting down" {
					t.Errorf("reply = %q, want ERR: shutting down", got)
				}
			default:
				t.Error("the waiting request got no reply")
			}
		})
	}
}

func TestPrepareRebootWhileShuttingDown(t *testing.T) {
	f := &prepareFakes{}
	d := newPrepareDaemon(StateShuttingDown, f)

	select {
	case got := <-requestPrepare(d):
		if got != "ERR: shutting down" {
			t.Errorf("reply = %q, want ERR: shutting down", got)
		}
	default:
		t.Error("no reply")
	}
	if calls := f.ran(); len(calls) != 0 {
		t.Errorf("ran %v, want nothing", calls)
	}
}

// The witness has no images: it only stops k3s.
func TestPrepareRebootWitnessOnlyStopsK3s(t *testing.T) {
	defer role.Override(role.Witness)()
	f := &prepareFakes{}
	d := newPrepareDaemon(StateRunning, f)

	want := "OK: copy skipped: witness"
	if got := awaitReply(t, d, requestPrepare(d)); got != want {
		t.Errorf("reply = %q, want %q", got, want)
	}
	if got, want := f.ran(), []string{"stop"}; !slices.Equal(got, want) {
		t.Errorf("ran %v, want %v", got, want)
	}
}

// A K3S_BASE cluster runs no component pass: its nodes keep links, and
// only stop k3s, whatever version the node recorded.
func TestPrepareRebootSkipsTheCopyOnK3sBase(t *testing.T) {
	f := &prepareFakes{}
	d := newPrepareDaemon(StateRunning, f)
	d.k3sBase = func() bool { return true }

	want := "OK: copy skipped: K3S_BASE cluster"
	if got := awaitReply(t, d, requestPrepare(d)); got != want {
		t.Errorf("reply = %q, want %q", got, want)
	}
	if got, want := f.ran(), []string{"stop"}; !slices.Equal(got, want) {
		t.Errorf("ran %v, want %v", got, want)
	}
}

// Superseded images a container still uses are kept, and the copy goes
// ahead all the same: the apps are halted by now, and the copy is what
// keeps this version across the reboot.
func TestPrepareRebootCopiesWhenImagesAreInUse(t *testing.T) {
	f := &prepareFakes{inUse: []string{"quay.io/kubevirt/virt-launcher:v1.7.3"}}
	d := newPrepareDaemon(StateRunning, f)

	if got := awaitReply(t, d, requestPrepare(d)); got != copiedReply {
		t.Errorf("reply = %q, want %q", got, copiedReply)
	}
	if got, want := f.ran(), []string{"remove", "stop", "copy"}; !slices.Equal(got, want) {
		t.Errorf("ran %v, want %v", got, want)
	}
	if d.supersededRemoved {
		t.Error("supersededRemoved set while images were kept")
	}
}

// A SIGTERM while k3s stops cancels the preparation: no copy starts.
func TestSigtermDuringPrepareStopStartsNoCopy(t *testing.T) {
	f := &prepareFakes{stopGate: make(chan struct{})}
	d := newPrepareDaemon(StateRunning, f)
	ctx := context.Background()

	reply := requestPrepare(d)
	deadline := time.After(10 * time.Second)
	for !slices.Contains(f.ran(), "stop") {
		select {
		case ev := <-d.eventCh:
			d.handleEvent(ctx, ev)
		case <-deadline:
			t.Fatal("k3s never stopped")
		case <-time.After(10 * time.Millisecond):
		}
	}
	work := d.runningWork()
	d.handleEvent(ctx, Event{Type: EvSIGTERM})
	close(f.stopGate)
	for _, w := range work {
		select {
		case <-w.done:
		case <-deadline:
			t.Fatalf("%s never returned", w.what)
		}
	}
	if got := <-reply; got != "ERR: shutting down" {
		t.Errorf("reply = %q, want ERR: shutting down", got)
	}
	if got, want := f.ran(), []string{"remove", "stop"}; !slices.Equal(got, want) {
		t.Errorf("ran %v, want %v", got, want)
	}
}

// The node is about to reboot: no event starts k3s again or queues a
// restart.
func TestPreparingRebootStartsNothing(t *testing.T) {
	for _, ev := range []EventType{
		EvSocketRestart, EvSIGHUP, EvConfigChange, EvClusterRecycle,
		EvSingleToCluster, EvK3sExited, EvError, EvRetry, EvHealthTick,
		// Evaluated again after the reboot.
		EvQuorumRecovery,
	} {
		t.Run(ev.String(), func(t *testing.T) {
			d := newTestDaemon()
			d.state = StatePreparingReboot
			entered := false
			d.enterStateFn = func(context.Context) { entered = true }

			d.handleEvent(context.Background(), Event{Type: ev, Err: errors.New("x")})
			if d.state != StatePreparingReboot || entered {
				t.Errorf("state = %v, entered again = %v", d.state, entered)
			}
			if d.pendingRestart != nil {
				t.Errorf("queued %s", restartReasonString(*d.pendingRestart))
			}
		})
	}
}

// The superseded copies go only once the pass has applied this build's
// components, not while it is pending nor after a forced fallback, and
// only once per process.
func TestRemoveSupersededWaitsForThePass(t *testing.T) {
	f := &prepareFakes{vsBuild: -1}
	d := newPrepareDaemon(StateRunning, f)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d.runningCtx = ctx
	tick := func() {
		t.Helper()
		d.handleEvent(ctx, Event{Type: EvHealthTick})
		if d.removingSuperseded {
			select {
			case ev := <-d.eventCh:
				d.handleEvent(ctx, ev)
			case <-time.After(10 * time.Second):
				t.Fatal("removal never reported")
			}
		}
	}

	for _, vs := range []int{-1, 1} {
		f.vsBuild = vs
		tick()
		tick()
		if calls := f.ran(); len(calls) != 0 {
			t.Errorf("ran %v with the applied version at %d", calls, vs)
		}
	}

	f.vsBuild = 0
	tick()
	tick()
	if got, want := f.ran(), []string{"remove"}; !slices.Equal(got, want) {
		t.Errorf("ran %v, want %v", got, want)
	}
	if !d.supersededRemoved {
		t.Error("supersededRemoved not set")
	}
}

// A failed removal is tried again on the next tick.
func TestRemoveSupersededRetriesAfterAnError(t *testing.T) {
	f := &prepareFakes{removeErr: errors.New("containerd not reachable")}
	d := newPrepareDaemon(StateRunning, f)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d.runningCtx = ctx

	for range 2 {
		d.handleEvent(ctx, Event{Type: EvHealthTick})
		select {
		case ev := <-d.eventCh:
			d.handleEvent(ctx, ev)
		case <-time.After(10 * time.Second):
			t.Fatal("removal never reported")
		}
	}
	if got, want := f.ran(), []string{"remove", "remove"}; !slices.Equal(got, want) {
		t.Errorf("ran %v, want %v", got, want)
	}
	if d.supersededRemoved {
		t.Error("supersededRemoved set after a failed removal")
	}
}

// Entering RUNNING with this build's components applied starts the
// removal at once, not at the first health tick.
func TestRemoveSupersededOnEnteringRunning(t *testing.T) {
	f := &prepareFakes{}
	d := newPrepareDaemon(StateWaitUpgrade, f)
	d.enterStateFn = d.enterState
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel() // ends the health tick forwarder, which reads the ticker

	d.handleEvent(ctx, Event{Type: EvUpgradeDone})
	if d.state != StateRunning {
		t.Fatalf("state = %v, want %v", d.state, StateRunning)
	}
	select {
	case ev := <-d.eventCh:
		if ev.Type != EvSupersedeDone {
			t.Fatalf("event %v, want EvSupersedeDone", ev.Type)
		}
		d.handleEvent(ctx, ev)
	case <-time.After(10 * time.Second):
		t.Fatal("removal never reported")
	}
	if got, want := f.ran(), []string{"remove"}; !slices.Equal(got, want) {
		t.Errorf("ran %v, want %v", got, want)
	}
	if !d.supersededRemoved {
		t.Error("supersededRemoved not set")
	}
}

// While containers use superseded images, RUNNING tries again only every
// passRetryInterval, not at every health tick, and is done only once it
// keeps none.
func TestRemoveSupersededRetriesInUseImagesAfterTheInterval(t *testing.T) {
	f := &prepareFakes{vsBuild: 0, inUse: []string{"quay.io/kubevirt/virt-launcher:v1.7.3"}}
	d := newPrepareDaemon(StateRunning, f)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	d.runningCtx = ctx
	tick := func() {
		t.Helper()
		d.handleEvent(ctx, Event{Type: EvHealthTick})
		if d.removingSuperseded {
			select {
			case ev := <-d.eventCh:
				d.handleEvent(ctx, ev)
			case <-time.After(10 * time.Second):
				t.Fatal("removal never reported")
			}
		}
	}

	tick()
	tick()
	if got, want := f.ran(), []string{"remove"}; !slices.Equal(got, want) {
		t.Errorf("ran %v within the interval, want %v", got, want)
	}
	if d.supersededRemoved {
		t.Error("supersededRemoved set while images were kept")
	}
	if wait := time.Until(d.supersedeRetryAt); wait < passRetryInterval-time.Minute || wait > passRetryInterval {
		t.Errorf("next try in %s, want %s", wait, passRetryInterval)
	}

	f.inUse = nil
	d.supersedeRetryAt = time.Now()
	tick()
	tick()
	if got, want := f.ran(), []string{"remove", "remove"}; !slices.Equal(got, want) {
		t.Errorf("ran %v, want %v", got, want)
	}
	if !d.supersededRemoved {
		t.Error("supersededRemoved not set once nothing was kept")
	}
}

// The control socket passes the verb to the event loop and writes back
// its reply.
func TestSocketPrepareReboot(t *testing.T) {
	d := newTestDaemon()
	server, client := net.Pipe()
	defer func() { _ = client.Close() }()
	go d.handleSocketConn(server)

	if _, err := client.Write([]byte("prepare-reboot\n")); err != nil {
		t.Fatal(err)
	}
	select {
	case ev := <-d.eventCh:
		if ev.Type != EvPrepareReboot || ev.Reply == nil {
			t.Fatalf("event %v with reply %v, want EvPrepareReboot with one", ev.Type, ev.Reply)
		}
		ev.Reply <- copiedReply
	case <-time.After(10 * time.Second):
		t.Fatal("no event")
	}
	if err := client.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	line, err := bufio.NewReader(client).ReadString('\n')
	if err != nil || line != copiedReply+"\n" {
		t.Errorf("read %q, err %v; want %q", line, err, copiedReply+"\n")
	}
}

// TestFirstBootDeploysAfterRestart checks that a k3s restart before the
// first boot has finished still leads to DEPLOYING.
func TestFirstBootDeploysAfterRestart(t *testing.T) {
	crash := Event{Type: EvK3sExited, Err: errors.New("crashed")}
	restarted := []Event{{Type: EvK3sStarted}, {Type: EvImagesDone}, {Type: EvK3sReady}}
	for _, tc := range []struct {
		name   string
		events []Event
	}{
		{"backoff expires", []Event{{Type: EvBackoffExpired}}},
		{"SIGHUP in backoff", []Event{{Type: EvSIGHUP}, {Type: EvHooksDone}}},
		{"hooks error", []Event{{Type: EvSIGHUP},
			{Type: EvError, Err: errors.New("hook")}}},
		{"cluster recycle in backoff", []Event{{Type: EvClusterRecycle},
			{Type: EvHooksDone}, {Type: EvConfigureDone},
			{Type: EvImagesDone}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newTestDaemon()
			d.state = StateInit
			d.initRes = &initResult{phase: PhaseFirstBoot}
			events := []Event{{Type: EvPrereqsDone}, {Type: EvInstallDone},
				{Type: EvContainerdReady}, {Type: EvCommitWaitDone},
				{Type: EvConfigureDone}, {Type: EvK3sStarted}, {Type: EvImagesDone}, crash}
			events = append(events, tc.events...)
			events = append(events, restarted...)
			for _, ev := range events {
				d.handleEvent(context.Background(), ev)
			}
			if d.state != StateDeploying {
				t.Errorf("state = %v, want %v", d.state, StateDeploying)
			}
		})
	}
}

// TestNoDeployAfterSnapshot checks that a crash after the first boot has
// finished restarts k3s without deploying again.
func TestNoDeployAfterSnapshot(t *testing.T) {
	d := newTestDaemon()
	d.state = StateSnapshot
	d.deployPending = true
	for _, ev := range []Event{{Type: EvSnapshotDone},
		{Type: EvK3sExited, Err: errors.New("crashed")}, {Type: EvBackoffExpired},
		{Type: EvK3sStarted}, {Type: EvImagesDone}, {Type: EvK3sReady}} {
		d.handleEvent(context.Background(), ev)
	}
	if d.state != StateRunning {
		t.Errorf("state = %v, want %v", d.state, StateRunning)
	}
}
