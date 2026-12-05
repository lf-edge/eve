// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package monitor

import (
	"bytes"
	"context"
	"fmt"
	"log"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/lf-edge/eve/pkg/kube/kube-init/state"
)

func TestParseTransitionMarker(t *testing.T) {
	now := time.Now().Unix()

	cases := []struct {
		name    string
		content string
		wantTS  int64
		wantCnt int
		wantErr bool
	}{
		{
			name:    "valid recent",
			content: fmt.Sprintf("%d 2", now-30),
			wantTS:  now - 30,
			wantCnt: 2,
		},
		{
			name:    "single field rejected",
			content: fmt.Sprintf("%d", now),
			wantErr: true,
		},
		{
			name:    "empty file rejected",
			content: "",
			wantErr: true,
		},
		{
			name:    "non-numeric timestamp rejected",
			content: "notanumber 1",
			wantErr: true,
		},
		{
			name:    "non-numeric count rejected",
			content: fmt.Sprintf("%d bogus", now),
			wantErr: true,
		},
		{
			name:    "zero timestamp rejected",
			content: "0 1",
			wantErr: true,
		},
		{
			name:    "negative timestamp rejected",
			content: "-5 1",
			wantErr: true,
		},
		{
			name:    "more than 60s in the future rejected",
			content: fmt.Sprintf("%d 1", now+120),
			wantErr: true,
		},
		{
			name:    "60s tolerance accepted",
			content: fmt.Sprintf("%d 1", now+30),
			wantTS:  now + 30,
			wantCnt: 1,
		},
		{
			name:    "trailing whitespace tolerated",
			content: fmt.Sprintf("  %d   3  ", now-10),
			wantTS:  now - 10,
			wantCnt: 3,
		},
		{
			name:    "extra fields tolerated (first two win)",
			content: fmt.Sprintf("%d 1 extra-junk", now-5),
			wantTS:  now - 5,
			wantCnt: 1,
		},
	}

	dir := t.TempDir()
	tmp := dir + "/marker"
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if err := os.WriteFile(tmp, []byte(c.content), 0644); err != nil {
				t.Fatalf("seed: %v", err)
			}
			ts, cnt, err := parseTransitionMarker(tmp)
			if (err != nil) != c.wantErr {
				t.Fatalf("err=%v wantErr=%v", err, c.wantErr)
			}
			if c.wantErr {
				return
			}
			if ts != c.wantTS {
				t.Errorf("ts = %d, want %d", ts, c.wantTS)
			}
			if cnt != c.wantCnt {
				t.Errorf("cnt = %d, want %d", cnt, c.wantCnt)
			}
		})
	}

	// missing file → distinct error surface (os.ReadFile fails before
	// any field parsing runs).
	if _, _, err := parseTransitionMarker(dir + "/does-not-exist"); err == nil {
		t.Errorf("missing file: expected error, got nil")
	}
}

// TestStartJoinWatchdogWithoutMarker checks the watchdog stays dormant
// when no join is in flight: no marker, no goroutine, and the
// double-start guard left clear so a later real join can start one.
func TestStartJoinWatchdogWithoutMarker(t *testing.T) {
	if _, err := os.Stat(string(state.TransitionToCluster)); !os.IsNotExist(err) {
		t.Skipf("host has a real %s marker", state.TransitionToCluster)
	}

	StartJoinWatchdog(context.Background())

	if joinWatchdogActive.Load() {
		t.Error("watchdog marked active with no transition marker on disk")
	}
}

// TestSinceJoinProgressFallsBackToMarker: with no advance recorded yet
// this boot (daemon restarted mid-join), the stall clock has to run
// from the marker's own timestamp rather than reading as "no time has
// passed", which would make the watchdog unable to ever fire.
func TestSinceJoinProgressFallsBackToMarker(t *testing.T) {
	resetJoinProgress(t)
	written := time.Now().Add(-90 * time.Second)
	if got := sinceJoinProgress(written); got < 80*time.Second {
		t.Errorf("sinceJoinProgress = %v with no recorded progress, want ~90s from the marker", got)
	}
}

// TestNoteJoinProgressKicksTheClock is the property that stops a slow
// join being rebooted: any advance restarts the stall window, however
// long the join has already been running.
func TestNoteJoinProgressKicksTheClock(t *testing.T) {
	resetJoinProgress(t)
	// Progress is only recorded while a join is actually being
	// watched, so stand in for the running watchdog.
	joinWatchdogActive.Store(true)
	t.Cleanup(func() { joinWatchdogActive.Store(false) })
	written := time.Now().Add(-30 * time.Minute)

	NoteJoinProgress("WAIT_K3S_READY")

	got := sinceJoinProgress(written)
	if got > time.Second {
		t.Errorf("sinceJoinProgress = %v after progress, want ~0 — a join that is "+
			"still advancing must never trip the stall limit", got)
	}
	if got >= joinStallTimeout {
		t.Errorf("a just-advanced join would be rebooted (%v >= %v)", got, joinStallTimeout)
	}
}

// TestHeldJoinIsNotAStall: kube-init holds the bring-up until the update
// is committed, and a reboot during that hold falls back to the old
// release. A hold keeps the watchdog from taking it for a stall, and its
// end restarts the clock, so the time held does not count afterwards
// either.
func TestHeldJoinIsNotAStall(t *testing.T) {
	resetJoinProgress(t)
	joinWatchdogActive.Store(true)
	t.Cleanup(func() { joinWatchdogActive.Store(false) })
	written := time.Now().Add(-30 * time.Minute)

	if !joinStalled(written) {
		t.Fatal("precondition: a join with no progress for 30 minutes is stalled")
	}
	release := HoldForCommit()
	t.Cleanup(release)
	if joinStalled(written) {
		t.Error("a held join was taken for a stalled one")
	}
	release()
	if CommitHeld() {
		t.Fatal("still held after the release")
	}
	if joinStalled(written) {
		t.Error("stalled right after the hold ended: the time held counted")
	}
}

// TestHeldJoinLogsOnce: the watchdog ticks every 15 s, and a hold lasts
// the update test window; it says it is paused once per hold.
func TestHeldJoinLogsOnce(t *testing.T) {
	resetJoinProgress(t)
	var logs bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(prev) })
	written := time.Now().Add(-30 * time.Minute)
	const paused = "cluster join paused"

	release := HoldForCommit()
	t.Cleanup(release)
	for range 3 {
		joinStalled(written)
	}
	if n := strings.Count(logs.String(), paused); n != 1 {
		t.Errorf("%q logged %d times over three ticks of one hold, want once", paused, n)
	}
	release()
	joinStalled(written)
	release = HoldForCommit()
	t.Cleanup(release)
	joinStalled(written)
	if n := strings.Count(logs.String(), paused); n != 2 {
		t.Errorf("%q logged %d times over two holds, want twice", paused, n)
	}
}

// TestOverlappingHolds: a cancelled hold ends a moment after the next one
// has begun. Its end must not end the other, and releasing twice counts
// once.
func TestOverlappingHolds(t *testing.T) {
	first := HoldForCommit()
	second := HoldForCommit()
	t.Cleanup(func() {
		first()
		second()
	})
	first()
	first()
	if !CommitHeld() {
		t.Fatal("the end of one hold ended the other")
	}
	second()
	if CommitHeld() {
		t.Error("held after every hold ended")
	}
}

// TestMarkJoinCompleteIsSafeWithoutAMarker — the FSM calls this on every
// arrival at RUNNING, including boots where no join is in flight.
func TestMarkJoinCompleteIsSafeWithoutAMarker(t *testing.T) {
	resetJoinProgress(t)
	if _, err := os.Stat(string(state.TransitionToCluster)); !os.IsNotExist(err) {
		t.Skipf("host has a real %s marker", state.TransitionToCluster)
	}
	MarkJoinComplete() // must not panic or create anything
	if _, err := os.Stat(string(state.TransitionToCluster)); !os.IsNotExist(err) {
		t.Error("MarkJoinComplete created a transition marker")
	}
}

func resetJoinProgress(t *testing.T) {
	t.Helper()
	joinProgress.mu.Lock()
	joinProgress.at = time.Time{}
	joinProgress.mu.Unlock()
	t.Cleanup(func() {
		joinProgress.mu.Lock()
		joinProgress.at = time.Time{}
		joinProgress.mu.Unlock()
	})
}

// TestNoteJoinProgressIgnoredWithoutWatchdog: first-boot deploy and
// steady-state readiness checks call the same hook. With no join in
// flight they must not stamp the clock — otherwise a later join
// inherits a timestamp from an unrelated episode and starts with part
// of its stall budget already spent, which is how edge-dev2 got
// rebooted while perfectly healthy.
func TestNoteJoinProgressIgnoredWithoutWatchdog(t *testing.T) {
	resetJoinProgress(t)
	if joinWatchdogActive.Load() {
		t.Fatal("precondition: no watchdog should be active")
	}

	NoteJoinProgress("system pods 3/5 ready")

	joinProgress.mu.Lock()
	at := joinProgress.at
	joinProgress.mu.Unlock()
	if !at.IsZero() {
		t.Errorf("progress recorded with no join in flight (at = %v)", at)
	}
}
