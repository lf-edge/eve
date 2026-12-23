// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/lf-edge/eve/pkg/kube/kube-init/k3s"
	"github.com/lf-edge/eve/pkg/kube/kube-init/nodeagentstatus"
	"github.com/lf-edge/eve/pkg/kube/kube-init/update"
)

// TestWaitUpgradeK3sSwap: the k3s exit caused by the binary swap's own
// stop is not a crash, and the work's swap result restarts k3s
// directly, whether or not the swap went through.
func TestWaitUpgradeK3sSwap(t *testing.T) {
	ctx := context.Background()

	d := newTestDaemon()
	d.state = StateWaitUpgrade
	d.k3sSwapStop.Store(true)
	d.handleEvent(ctx, Event{Type: EvK3sExited, Err: errors.New("exit status 1")})
	if d.state != StateWaitUpgrade {
		t.Fatalf("planned exit: state = %v, want %v", d.state, StateWaitUpgrade)
	}

	for _, err := range []error{
		errK3sSwapRestart,
		fmt.Errorf("%w: %w", errK3sSwapRestart, errors.New("install k3s binary: disk full")),
	} {
		d := newTestDaemon()
		d.state = StateWaitUpgrade
		d.k3sSwapStop.Store(true)
		d.handleEvent(ctx, Event{Type: EvError, Err: err})
		if d.state != StateStartingK3s {
			t.Errorf("%v: state = %v, want %v", err, d.state, StateStartingK3s)
		}
		if d.k3sSwapStop.Load() {
			t.Errorf("%v: swap stop flag still set", err)
		}
	}
}

// TestRetryK3sUpdate: INSTALLING retries a failed k3s update a bounded
// number of times and stops at the first success or when cancelled.
func TestRetryK3sUpdate(t *testing.T) {
	origAttempts, origDelay := k3sUpdateAttempts, k3sUpdateRetryDelay
	k3sUpdateAttempts, k3sUpdateRetryDelay = 5, time.Millisecond
	t.Cleanup(func() { k3sUpdateAttempts, k3sUpdateRetryDelay = origAttempts, origDelay })
	errDownload := errors.New("download k3s hash: exit status 22")

	calls := 0
	updated, err := retryK3sUpdate(context.Background(), func(context.Context) (bool, error) {
		calls++
		if calls < 3 {
			return false, errDownload
		}
		return true, nil
	})
	if err != nil || !updated || calls != 3 {
		t.Errorf("success on try 3: updated=%v err=%v calls=%d", updated, err, calls)
	}

	calls = 0
	_, err = retryK3sUpdate(context.Background(), func(context.Context) (bool, error) {
		calls++
		return false, errDownload
	})
	if !errors.Is(err, errDownload) || calls != k3sUpdateAttempts {
		t.Errorf("always failing: err=%v calls=%d, want %d calls", err, calls, k3sUpdateAttempts)
	}

	ctx, cancel := context.WithCancel(context.Background())
	calls = 0
	_, err = retryK3sUpdate(ctx, func(context.Context) (bool, error) {
		calls++
		cancel()
		return false, errDownload
	})
	if err == nil || calls != 1 {
		t.Errorf("cancelled: err=%v calls=%d, want 1 call", err, calls)
	}
}

// TestWaitUpgradeTransitions pins where the component update pass sits
// in the FSM and what it tells pillar. WAIT_UPGRADE is entered from
// WAIT_K3S_READY only on the non-first-boot path and only when a pass
// is pending; it always ends in RUNNING, with ComponentsReady reporting
// whether the pass succeeded.
func TestWaitUpgradeTransitions(t *testing.T) {
	ctx := context.Background()
	pending := func() bool { return true }
	notPending := func() bool { return false }

	tests := []struct {
		name            string
		initState       State
		initPhase       Phase
		pendingFn       func() bool
		event           Event
		wantState       State
		wantReady       bool
		wantUpdateState string
	}{
		{
			name:            "pass pending -> WAIT_UPGRADE, not ready yet",
			initState:       StateWaitK3sReady,
			initPhase:       PhaseSteady,
			pendingFn:       pending,
			event:           Event{Type: EvK3sReady},
			wantState:       StateWaitUpgrade,
			wantUpdateState: updateStateInProgress,
		},
		{
			name:            "no pass pending -> RUNNING, ready",
			initState:       StateWaitK3sReady,
			initPhase:       PhaseSteady,
			pendingFn:       notPending,
			event:           Event{Type: EvK3sReady},
			wantState:       StateRunning,
			wantReady:       true,
			wantUpdateState: updateStateNone,
		},
		{
			name:            "first boot deploys before any pass",
			initState:       StateWaitK3sReady,
			initPhase:       PhaseFirstBoot,
			pendingFn:       pending,
			event:           Event{Type: EvK3sReady},
			wantState:       StateDeploying,
			wantUpdateState: updateStateNone,
		},
		{
			name:            "pass done -> RUNNING, ready",
			initState:       StateWaitUpgrade,
			event:           Event{Type: EvUpgradeDone},
			wantState:       StateRunning,
			wantReady:       true,
			wantUpdateState: updateStateCompleted,
		},
		{
			name:      "pass failed -> RUNNING, not ready, failed",
			initState: StateWaitUpgrade,
			event: Event{Type: EvError,
				Err: fmt.Errorf("update component longhorn: %w", update.ErrUpdateFailed)},
			wantState:       StateRunning,
			wantUpdateState: updateStateFailed,
		},
		{
			name:      "pass deferred -> RUNNING, ready, deferred",
			initState: StateWaitUpgrade,
			event: Event{Type: EvError,
				Err: fmt.Errorf("update component longhorn: %w", update.ErrUpdateDeferred)},
			wantState:       StateRunning,
			wantReady:       true,
			wantUpdateState: updateStateDeferred,
		},
		{
			name:            "transient error retries in place",
			initState:       StateWaitUpgrade,
			event:           Event{Type: EvError, Err: errors.New("cluster not ready")},
			wantState:       StateWaitUpgrade,
			wantUpdateState: updateStateNone,
		},
		{
			name:            "k3s exit -> BACKOFF",
			initState:       StateWaitUpgrade,
			event:           Event{Type: EvK3sExited},
			wantState:       StateBackoff,
			wantUpdateState: updateStateNone,
		},
		{
			name:            "restart request is queued, not acted on",
			initState:       StateWaitUpgrade,
			event:           Event{Type: EvSocketRestart},
			wantState:       StateWaitUpgrade,
			wantUpdateState: updateStateNone,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := newTestDaemon()
			d.state = tt.initState
			d.phase = tt.initPhase
			d.passPendingFn = tt.pendingFn

			d.handleEvent(ctx, tt.event)

			if d.state != tt.wantState {
				t.Errorf("state = %v, want %v", d.state, tt.wantState)
			}
			status := d.buildStatus()
			if status.ComponentsReady != tt.wantReady {
				t.Errorf("ComponentsReady = %v, want %v",
					status.ComponentsReady, tt.wantReady)
			}
			if status.UpdateState != tt.wantUpdateState {
				t.Errorf("UpdateState = %q, want %q",
					status.UpdateState, tt.wantUpdateState)
			}
			wantError := tt.wantUpdateState == updateStateFailed ||
				tt.wantUpdateState == updateStateDeferred
			if (status.UpdateError != "") != wantError {
				t.Errorf("UpdateError = %q with UpdateState %q",
					status.UpdateError, status.UpdateState)
			}
		})
	}
}

// TestFailedPassIsNotPendingAgain pins that a k3s restart after a
// failed pass goes straight to RUNNING and keeps reporting the failure,
// rather than re-entering WAIT_UPGRADE or turning ready.
func TestFailedPassIsNotPendingAgain(t *testing.T) {
	ctx := context.Background()
	d := newTestDaemon()
	d.state = StateWaitUpgrade
	d.handleEvent(ctx, Event{Type: EvError,
		Err: fmt.Errorf("wait ready: %w", update.ErrUpdateFailed)})
	if d.componentPassPending() {
		t.Fatal("a failed pass is reported as pending")
	}

	d.state = StateWaitK3sReady
	d.phase = PhaseSteady
	d.handleEvent(ctx, Event{Type: EvK3sReady})
	if d.state != StateRunning {
		t.Fatalf("state = %v, want RUNNING", d.state)
	}
	if status := d.buildStatus(); status.ComponentsReady ||
		status.UpdateState != updateStateFailed {
		t.Errorf("ComponentsReady = %v, UpdateState = %q after a failed pass",
			status.ComponentsReady, status.UpdateState)
	}
}

// TestComponentsReadyIsLatched pins that leaving RUNNING, as every k3s
// restart does, does not take ComponentsReady back.
func TestComponentsReadyIsLatched(t *testing.T) {
	ctx := context.Background()
	d := newTestDaemon()
	d.state = StateWaitUpgrade
	d.handleEvent(ctx, Event{Type: EvUpgradeDone})
	d.handleEvent(ctx, Event{Type: EvK3sExited})
	if d.state != StateBackoff {
		t.Fatalf("state = %v, want BACKOFF", d.state)
	}
	if !d.buildStatus().ComponentsReady {
		t.Error("ComponentsReady dropped when k3s exited")
	}
}

// TestPassRetryFromRunning pins that a pass deferred to RUNNING is run
// again through WAIT_UPGRADE, which closes pillar's gate for as long as
// it runs, and only while one is still pending.
func TestPassRetryFromRunning(t *testing.T) {
	ctx := context.Background()
	for _, pending := range []bool{true, false} {
		d := newTestDaemon()
		d.state = StateWaitUpgrade
		d.handleEvent(ctx, Event{Type: EvError,
			Err: fmt.Errorf("update component longhorn: %w", update.ErrUpdateDeferred)})
		if d.state != StateRunning || !d.buildStatus().ComponentsReady {
			t.Fatalf("deferral: state = %v, ComponentsReady = %v",
				d.state, d.buildStatus().ComponentsReady)
		}
		d.passPendingFn = func() bool { return pending }

		d.handleEvent(ctx, Event{Type: EvUpdateRetry})

		status := d.buildStatus()
		if pending {
			if d.state != StateWaitUpgrade || status.ComponentsReady ||
				status.UpdateState != updateStateInProgress {
				t.Errorf("retry: state = %v, ComponentsReady = %v, UpdateState = %q",
					d.state, status.ComponentsReady, status.UpdateState)
			}
		} else if d.state != StateRunning || !status.ComponentsReady {
			t.Errorf("nothing pending: state = %v, ComponentsReady = %v",
				d.state, status.ComponentsReady)
		}
	}
}

// TestWaitUpgradeErrorLimit pins that an error that is neither a
// failure nor a deferral is retried in WAIT_UPGRADE, pillar's gate
// closed, only waitUpgradeErrorLimit times before the pass is deferred.
func TestWaitUpgradeErrorLimit(t *testing.T) {
	ctx := context.Background()
	d := newTestDaemon()
	d.state = StateWaitUpgrade
	err := errors.New("api server version probe: connection refused")
	for i := 1; i < waitUpgradeErrorLimit; i++ {
		d.handleEvent(ctx, Event{Type: EvError, Err: err})
		if d.state != StateWaitUpgrade || d.buildStatus().ComponentsReady {
			t.Fatalf("error %d: state = %v, ComponentsReady = %v",
				i, d.state, d.buildStatus().ComponentsReady)
		}
	}
	d.handleEvent(ctx, Event{Type: EvError, Err: err})
	status := d.buildStatus()
	if d.state != StateRunning || !status.ComponentsReady ||
		status.UpdateState != updateStateDeferred || status.UpdateError == "" {
		t.Fatalf("after %d errors: state = %v, ComponentsReady = %v, "+
			"UpdateState = %q, UpdateError = %q", waitUpgradeErrorLimit,
			d.state, status.ComponentsReady, status.UpdateState, status.UpdateError)
	}

	d.passPendingFn = func() bool { return true }
	d.handleEvent(ctx, Event{Type: EvUpdateRetry})
	if d.state != StateWaitUpgrade || d.waitUpgradeErrors != 0 {
		t.Errorf("retry from RUNNING: state = %v, waitUpgradeErrors = %d",
			d.state, d.waitUpgradeErrors)
	}
}

// TestPassRetryDue pins the retry cadence: not before passRetryInterval
// after the last attempt, at once for a pass never tried this boot, and
// never with nothing pending.
func TestPassRetryDue(t *testing.T) {
	d := newTestDaemon()
	pending := true
	d.passPendingFn = func() bool { return pending }

	if !d.passRetryDue() {
		t.Error("a pass never tried is not due")
	}
	if d.passRetryDue() {
		t.Error("due again right after being asked")
	}
	d.lastPassTry = time.Now().Add(-passRetryInterval)
	if !d.passRetryDue() {
		t.Error("not due after passRetryInterval")
	}
	pending = false
	d.lastPassTry = time.Time{}
	if d.passRetryDue() {
		t.Error("due with no pass pending")
	}
}

// TestK3sSwapDueAfterCommit: a k3s version change deferred while the EVE
// image was under test brings RUNNING back to WAIT_UPGRADE once the image
// is committed, also with no component pass to run.
func TestK3sSwapDueAfterCommit(t *testing.T) {
	ctx := context.Background()
	origBin := k3s.K3sBinaryPath
	k3s.K3sBinaryPath = filepath.Join(t.TempDir(), "k3s")
	installed := func(version string) {
		t.Helper()
		script := "#!/bin/sh\necho 'k3s version " + version + " (abc)'\n"
		if err := os.WriteFile(k3s.K3sBinaryPath, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	check := func() {
		t.Helper()
		if _, err := update.CheckNodeComponents(ctx, nil); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		// A matching version clears the deferred swap.
		installed(k3s.K3sVersion)
		check()
		k3s.K3sBinaryPath = origBin
		nodeagentstatus.ResetForTest()
	})

	installed("v1.0.0+k3s1")
	nodeagentstatus.SetForTest(nodeagentstatus.NodeAgentStatus{UpdateInprogress: true})
	check()

	d := newTestDaemon()
	if d.componentPassPending() {
		t.Error("k3s swap pending while the image is under test")
	}
	nodeagentstatus.SetForTest(nodeagentstatus.NodeAgentStatus{})
	d.state = StateRunning
	d.handleEvent(ctx, Event{Type: EvUpdateRetry})
	if d.state != StateWaitUpgrade {
		t.Errorf("after the commit: state = %v, want %v", d.state, StateWaitUpgrade)
	}
}
