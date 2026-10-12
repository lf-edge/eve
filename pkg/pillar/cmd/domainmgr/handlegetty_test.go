// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package domainmgr

import (
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
)

// fakeGettyHost stands in for the host's process table: pids are the
// rungetty.sh loops currently alive, signaled records every signal sent, and
// spawned counts how often a new getty was started.
type fakeGettyHost struct {
	pids     []int32
	signaled map[int32]syscall.Signal
	spawned  int
}

func installFakeGettyHost(t *testing.T, pids ...int32) *fakeGettyHost {
	t.Helper()
	host := &fakeGettyHost{pids: pids, signaled: map[int32]syscall.Signal{}}

	savedPids, savedSignal, savedSpawn := gettyLoopPids, signalProcess, spawnGetty
	savedStarted := gettyStarted
	t.Cleanup(func() {
		gettyLoopPids, signalProcess, spawnGetty = savedPids, savedSignal, savedSpawn
		gettyStarted = savedStarted
	})
	gettyStarted = false

	gettyLoopPids = func() ([]int32, error) {
		return append([]int32(nil), host.pids...), nil
	}
	signalProcess = func(pid int32, sig syscall.Signal) error {
		host.signaled[pid] = sig
		return nil
	}
	spawnGetty = func() error {
		host.spawned++
		host.pids = append(host.pids, 1000+int32(host.spawned))
		return nil
	}
	return host
}

// TestStartGettyAdoptsLoopStartedByInit: a getty loop already running (started
// by /etc/init.d/001-getty because getty is on the kernel command line) is
// taken over rather than duplicated, so that it can later be stopped.
func TestStartGettyAdoptsLoopStartedByInit(t *testing.T) {
	host := installFakeGettyHost(t, 42)

	startGetty(log)

	assert.Equal(t, 0, host.spawned, "must not start a second getty")
	assert.True(t, gettyStarted, "the init getty must count as started")
}

// TestStopGettyStopsLoopStartedByInit: debug.enable.console=false must stop a
// getty even when domainmgr never started one itself.
func TestStopGettyStopsLoopStartedByInit(t *testing.T) {
	host := installFakeGettyHost(t, 42, 43)

	stopGetty(log)

	assert.Equal(t, map[int32]syscall.Signal{42: syscall.SIGUSR1, 43: syscall.SIGUSR1},
		host.signaled)
	assert.False(t, gettyStarted)
}

// TestStartGettyAfterStopStartsNewLoop: once the init getty has been stopped,
// re-enabling the console starts a getty from domainmgr; the getty flag on the
// kernel command line must not make startGetty assume one is still running.
func TestStartGettyAfterStopStartsNewLoop(t *testing.T) {
	host := installFakeGettyHost(t, 42)

	startGetty(log)
	stopGetty(log)
	host.pids = nil // the signalled loop has exited
	startGetty(log)

	assert.Equal(t, 1, host.spawned)
	assert.True(t, gettyStarted)
}

// TestStartGettyStartsLoopWhenNoneRunning covers the regular runtime path:
// nothing is running, so a getty is spawned exactly once.
func TestStartGettyStartsLoopWhenNoneRunning(t *testing.T) {
	host := installFakeGettyHost(t)

	startGetty(log)
	startGetty(log)

	assert.Equal(t, 1, host.spawned)
	assert.True(t, gettyStarted)
}

// TestStopGettyWithoutLoopSignalsNothing: stopping when no loop is alive
// sends no signals.
func TestStopGettyWithoutLoopSignalsNothing(t *testing.T) {
	host := installFakeGettyHost(t)

	stopGetty(log)

	assert.Empty(t, host.signaled)
	assert.False(t, gettyStarted)
}
