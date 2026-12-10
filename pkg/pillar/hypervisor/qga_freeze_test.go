// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package hypervisor

import (
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

var freezeTestTimeouts = GuestFreezeTimeouts{
	Frozen: 2 * time.Second,
	Thaw:   300 * time.Millisecond,
}

// fakeGuest is a guest agent with a freeze state.
type fakeGuest struct {
	sync.Mutex
	frozen bool
	// freeze is how the guest takes a freeze command: "" freezes,
	// "refuse" answers with an error, "nothing" finds no filesystem to
	// freeze.
	freeze string
	// freezeDelay is how long a freeze takes. The agent takes no other
	// command until then, like the real one.
	freezeDelay time.Duration
	// thawFailures is the number of thaw commands that fail before one
	// works.
	thawFailures int
	// silentWhenFrozen makes the agent stop answering once frozen.
	silentWhenFrozen bool
	// dropped is set when the guest has let go of the freeze by itself,
	// as Windows does. Its agent goes on reporting it frozen until a thaw,
	// which it answers with an error.
	dropped bool
}

const fakeGuestRefusal = `{"error": {"class": "GenericError", "desc": "refused by the guest"}}`

func (g *fakeGuest) handle(cmd string) (string, bool) {
	g.Lock()
	defer g.Unlock()
	if g.frozen && g.silentWhenFrozen {
		return "", false
	}
	switch cmd {
	case "guest-fsfreeze-freeze":
		switch g.freeze {
		case "refuse":
			return fakeGuestRefusal, true
		case "nothing":
			g.frozen = true
			return `{"return": 0}`, true
		}
		time.Sleep(g.freezeDelay)
		g.frozen = true
		return `{"return": 2}`, true
	case "guest-fsfreeze-thaw":
		if g.thawFailures > 0 {
			g.thawFailures--
			return fakeGuestRefusal, true
		}
		wasFrozen := g.frozen
		g.frozen = false
		if g.dropped {
			g.dropped = false
			return fakeGuestRefusal, true
		}
		if !wasFrozen {
			return `{"return": 0}`, true
		}
		return `{"return": 2}`, true
	case "guest-fsfreeze-status":
		if g.frozen {
			return `{"return": "frozen"}`, true
		}
		return `{"return": "thawed"}`, true
	}
	return "", false
}

func (g *fakeGuest) isFrozen() bool {
	g.Lock()
	defer g.Unlock()
	return g.frozen
}

func (g *fakeGuest) start(t *testing.T) string {
	return fakeAgent{handle: g.handle}.start(t)
}

func TestRunWithGuestFrozenFreezesAroundTheCall(t *testing.T) {
	guest := &fakeGuest{}
	sock := guest.start(t)
	frozenDuringCall := false

	res := RunWithGuestFrozen(sock, freezeTestTimeouts, func() { frozenDuringCall = guest.isFrozen() })

	if !frozenDuringCall || !res.Frozen || res.ThawErr != nil {
		t.Fatalf("frozen during call %t, result %+v", frozenDuringCall, res)
	}
	if guest.isFrozen() {
		t.Fatal("guest is still frozen after the call")
	}
}

func TestRunWithGuestFrozenWithoutAgentRunsTheCall(t *testing.T) {
	sock := fakeAgent{silent: true}.start(t)
	called := false

	res := RunWithGuestFrozen(sock, freezeTestTimeouts, func() { called = true })

	if !called {
		t.Fatal("the call did not run")
	}
	if res.AgentAnswered || res.Frozen || res.FreezeErr != nil || res.ThawErr != nil {
		t.Fatalf("unexpected result without an agent: %+v", res)
	}
}

func TestRunWithGuestFrozenRunsTheCallAfterRefusedFreeze(t *testing.T) {
	guest := &fakeGuest{freeze: "refuse"}
	sock := guest.start(t)
	called := false

	res := RunWithGuestFrozen(sock, freezeTestTimeouts, func() { called = true })

	if !called {
		t.Fatal("the call did not run")
	}
	if !res.AgentAnswered || res.Frozen || res.ThawErr != nil ||
		res.FreezeErr == nil || !strings.Contains(res.FreezeErr.Error(), "refused by the guest") {
		t.Fatalf("unexpected result after a refused freeze: %+v", res)
	}
}

func TestRunWithGuestFrozenRunsTheCallAfterFreezeTimeout(t *testing.T) {
	timeouts := freezeTestTimeouts
	timeouts.Frozen = 300 * time.Millisecond
	guest := &fakeGuest{freezeDelay: timeouts.Frozen + 100*time.Millisecond}
	sock := guest.start(t)
	called := false

	res := RunWithGuestFrozen(sock, timeouts, func() { called = true })

	if !called {
		t.Fatal("the call did not run")
	}
	if res.Frozen || !errors.Is(res.FreezeErr, os.ErrDeadlineExceeded) || res.ThawErr != nil {
		t.Fatalf("unexpected result after a freeze timeout: %+v", res)
	}
	if guest.isFrozen() {
		t.Fatal("the freeze completed late and the guest was left frozen")
	}
}

func TestRunWithGuestFrozenReportsThawThatFailed(t *testing.T) {
	guest := &fakeGuest{thawFailures: 1}
	sock := guest.start(t)

	res := RunWithGuestFrozen(sock, freezeTestTimeouts, func() {})

	if res.ThawErr == nil || !guest.isFrozen() {
		t.Fatalf("expected a thaw error for a guest left frozen, got %+v", res)
	}
	if err := QgaEnsureThawed(sock, freezeTestTimeouts.Thaw); err != nil || guest.isFrozen() {
		t.Fatalf("guest frozen %t after another thaw: %v", guest.isFrozen(), err)
	}
}

func TestRunWithGuestFrozenReportsGuestThatStaysFrozen(t *testing.T) {
	guest := &fakeGuest{silentWhenFrozen: true}
	sock := guest.start(t)
	start := time.Now()

	res := RunWithGuestFrozen(sock, freezeTestTimeouts, func() {})

	if res.Frozen || res.ThawErr == nil {
		t.Fatalf("expected a thaw error, got %+v", res)
	}
	if took := time.Since(start); took > 4*freezeTestTimeouts.Thaw {
		t.Fatalf("gave up on the thaw only after %v", took)
	}
}

func TestRunWithGuestFrozenThawsWhenTheCallPanics(t *testing.T) {
	guest := &fakeGuest{}
	sock := guest.start(t)
	var panicked interface{}

	func() {
		defer func() { panicked = recover() }()
		_ = RunWithGuestFrozen(sock, freezeTestTimeouts, func() { panic("snapshot code crashed") })
	}()

	if panicked != "snapshot code crashed" {
		t.Fatalf("the panic of the call was lost, recovered %v", panicked)
	}
	if guest.isFrozen() {
		t.Fatal("guest is still frozen after the call panicked")
	}
}

// The limit counts from the start of the freeze, not from its end: a freeze
// whose answer is late has the guest frozen for that time already.
func TestRunWithGuestFrozenThawsAtTheLimitWhileTheCallRuns(t *testing.T) {
	timeouts := freezeTestTimeouts
	timeouts.Frozen = 600 * time.Millisecond
	guest := &fakeGuest{freezeDelay: 400 * time.Millisecond}
	sock := guest.start(t)
	start := time.Now()
	var thawedAfter time.Duration

	res := RunWithGuestFrozen(sock, timeouts, func() {
		for end := time.Now().Add(2 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
			if !guest.isFrozen() {
				thawedAfter = time.Since(start)
				break
			}
		}
	})

	if thawedAfter == 0 || thawedAfter > timeouts.Frozen+250*time.Millisecond {
		t.Fatalf("guest thawed %v after the start of the freeze, limit %v", thawedAfter, timeouts.Frozen)
	}
	if res.Frozen || res.ThawErr != nil {
		t.Fatalf("unexpected result for a call that outlasts the limit: %+v", res)
	}
}

func TestRunWithGuestFrozenDoesNotCallGuestWithoutFilesystemsFrozen(t *testing.T) {
	guest := &fakeGuest{freeze: "nothing"}
	sock := guest.start(t)

	res := RunWithGuestFrozen(sock, freezeTestTimeouts, func() {})

	if res.Frozen || res.FreezeErr == nil || res.ThawErr != nil {
		t.Fatalf("unexpected result for a freeze of no filesystem: %+v", res)
	}
	if guest.isFrozen() {
		t.Fatal("guest was not thawed")
	}
}

func TestRunWithGuestFrozenDoesNotTrustTheStatusOfWindows(t *testing.T) {
	guest := &fakeGuest{}
	sock := guest.start(t)

	res := RunWithGuestFrozen(sock, freezeTestTimeouts, func() {
		guest.Lock()
		guest.dropped = true
		guest.Unlock()
	})

	if res.Frozen || res.ThawErr != nil {
		t.Fatalf("unexpected result for a guest that dropped the freeze: %+v", res)
	}
	if guest.isFrozen() {
		t.Fatal("the agent was left in its frozen state")
	}
}
