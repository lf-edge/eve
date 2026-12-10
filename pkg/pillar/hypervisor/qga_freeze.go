// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package hypervisor

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/sirupsen/logrus"
)

// GuestFreezeTimeouts bounds the steps of RunWithGuestFrozen.
type GuestFreezeTimeouts struct {
	// Frozen is how long the guest may stay frozen, from the start of the
	// freeze on.
	Frozen time.Duration
	// Thaw is for each of the two commands of a thaw.
	Thaw time.Duration
}

// DefaultGuestFreezeTimeouts: a thaw normally answers at once, but it waits
// in the agent behind a freeze that is still running.
var DefaultGuestFreezeTimeouts = GuestFreezeTimeouts{
	Frozen: 30 * time.Second,
	Thaw:   10 * time.Second,
}

// GuestFreezeResult tells how RunWithGuestFrozen got on with the guest.
type GuestFreezeResult struct {
	// AgentAnswered is false for a guest that got no freeze command.
	AgentAnswered bool
	// Frozen is true when the guest was frozen for the whole call: the
	// thaw after it had filesystems to thaw.
	Frozen bool
	// FreezeErr is why an answering agent did not freeze the guest.
	FreezeErr error
	// ThawErr is set when a freeze was tried and the guest could not be
	// seen thawed afterwards: it may be frozen, and stays so until thawed
	// (QgaEnsureThawed) or restarted.
	ThawErr error
}

// RunWithGuestFrozen runs fn with the filesystems of the guest frozen, and
// thaws them afterwards, also when fn panics. The guest is thawed t.Frozen
// after the start of the freeze at the latest, also while fn runs on. fn runs
// in any case, also without an agent or after a failed freeze.
func RunWithGuestFrozen(socket string, t GuestFreezeTimeouts, fn func()) (res GuestFreezeResult) {
	limit := time.Now().Add(t.Frozen)
	frozen, freezeErr := QgaFsFreeze(socket, t.Frozen)
	if errors.Is(freezeErr, ErrQgaNotResponding) {
		fn()
		return res
	}
	if freezeErr == nil && frozen == 0 {
		freezeErr = errors.New("the guest found no filesystem to freeze")
	}
	res.AgentAnswered, res.FreezeErr = true, freezeErr

	var once sync.Once
	var held bool
	var thawErr error
	// Also after a failed freeze: one that timed out can still complete.
	thaw := func() { once.Do(func() { held, thawErr = qgaThaw(socket, t.Thaw) }) }
	timer := time.AfterFunc(time.Until(limit), thaw)
	defer func() {
		inTime := timer.Stop()
		// Waits for the thaw that the timer started.
		thaw()
		if !inTime {
			logrus.Warnf("RunWithGuestFrozen(%s): thawed the guest after %v, before the call was over",
				socket, t.Frozen)
		}
		res.Frozen = freezeErr == nil && held && inTime
		res.ThawErr = thawErr
	}()
	fn()
	return res
}

// QgaEnsureThawed thaws the guest and returns nil if the agent then reports
// it thawed.
func QgaEnsureThawed(socket string, timeout time.Duration) error {
	_, err := qgaThaw(socket, timeout)
	return err
}

// qgaThaw is QgaEnsureThawed, and tells if the guest had held the freeze
// until then. The reply to the thaw tells that and the status tells the rest:
// Windows drops a freeze by itself after 10 seconds, its agent goes on
// reporting it frozen, and fails the thaw.
func qgaThaw(socket string, timeout time.Duration) (held bool, err error) {
	thawed, thawErr := QgaFsThaw(socket, timeout)
	status, err := QgaFsFreezeStatus(socket, timeout)
	if err == nil && status != QgaFsFreezeStatusThawed {
		err = fmt.Errorf("guest reports %q", status)
	}
	if err != nil {
		err = fmt.Errorf("guest not seen thawed: %w, thaw: %v", err, thawErr)
	}
	return thawErr == nil && thawed > 0, err
}
