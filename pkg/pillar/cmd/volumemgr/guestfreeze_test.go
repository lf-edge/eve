// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package volumemgr

import (
	"errors"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lf-edge/eve/pkg/pillar/base"
	"github.com/lf-edge/eve/pkg/pillar/hypervisor"
	"github.com/lf-edge/eve/pkg/pillar/layers"
	"github.com/lf-edge/eve/pkg/pillar/types"
	uuid "github.com/satori/go.uuid"
	"github.com/stretchr/testify/assert"
)

const snapshotTestDomain = "11111111-1111-1111-1111-111111111111.1.1"

var snapshotTestSocket = hypervisor.GetQgaSocket(snapshotTestDomain)

// fakeGuest stands in for the domain of the test app and the agent in its
// guest.
type fakeGuest struct {
	sync.Mutex
	// running is whether the QEMU of the domain is there
	running bool
	// freeze is how the freeze of the next creation goes, and switchErr
	// what the VM answers when it is to write to the new layers
	freeze    hypervisor.GuestFreezeResult
	switchErr error
	// froze has the sockets of the guests that were frozen, and whileFrozen
	// the calls made to the volumes meanwhile
	froze       []string
	whileFrozen []string
	frozen      atomic.Bool
	// thawErr is what a later thaw runs into. thawed has the sockets of
	// the guests it was tried on.
	thawErr error
	thawed  []string
}

// newFakeGuest returns the guest of the test app, which runs. The snapshots
// of its volumes are in layers.
func newFakeGuest(t *testing.T, ctx *volumemgrContext, volumes *fakeSnapshotVolumes) *fakeGuest {
	t.Helper()
	g := &fakeGuest{running: true}
	volumes.layers = true
	savedRuns, savedFreeze, savedThaw, savedSwitch := runningVM, runWithGuestFrozen, ensureGuestThawed, prepareSwitch
	savedFor, savedPause := guestThawRetryFor, guestThawRetryPause
	guestThawRetryFor, guestThawRetryPause = 0, time.Millisecond
	runningVM = func(appUUID uuid.UUID) (*layers.VM, string) {
		assert.Equal(t, snapshotTestApp, appUUID)
		if !g.running {
			return nil, ""
		}
		return &layers.VM{}, snapshotTestDomain
	}
	prepareSwitch = func(_ *base.LogObject, _ layers.VM, files []string) (func() error, error) {
		sort.Strings(files)
		if g.frozen.Load() {
			volumes.note("look up with the guest frozen")
		}
		return func() error {
			volumes.note("switch to " + strings.Join(files, ", "))
			return g.switchErr
		}, nil
	}
	runWithGuestFrozen = func(socket string, _ hypervisor.GuestFreezeTimeouts, fn func()) hypervisor.GuestFreezeResult {
		before := len(volumes.made())
		g.frozen.Store(true)
		fn()
		g.frozen.Store(false)
		g.Lock()
		defer g.Unlock()
		g.froze = append(g.froze, socket)
		g.whileFrozen = volumes.made()[before:]
		return g.freeze
	}
	ensureGuestThawed = func(socket string, _ time.Duration) error {
		g.Lock()
		defer g.Unlock()
		g.thawed = append(g.thawed, socket)
		return g.thawErr
	}
	t.Cleanup(func() {
		runningVM, runWithGuestFrozen, ensureGuestThawed, prepareSwitch = savedRuns, savedFreeze, savedThaw, savedSwitch
		guestThawRetryFor, guestThawRetryPause = savedFor, savedPause
	})
	appStatus(ctx, true, time.Now().Add(-time.Hour))
	return g
}

// appStatus sets what zedmanager says about the test app.
func appStatus(ctx *volumemgrContext, activated bool, bootTime time.Time) {
	status := types.AppInstanceStatus{
		UUIDandVersion: types.UUIDandVersion{UUID: snapshotTestApp},
		DomainName:     snapshotTestDomain,
		Activated:      activated,
		BootTime:       bootTime,
	}
	ctx.subAppInstanceStatus.(*snapshotConfigs).items[status.Key()] = status
}

func (g *fakeGuest) thaws() []string {
	g.Lock()
	defer g.Unlock()
	return append([]string(nil), g.thawed...)
}

func guestFrozenStatus(ctx *volumemgrContext) (types.GuestFrozenStatus, bool) {
	st, err := ctx.pubGuestFrozenStatus.Get(snapshotTestApp.String())
	if err != nil {
		return types.GuestFrozenStatus{}, false
	}
	return st.(types.GuestFrozenStatus), true
}

var (
	guestFroze       = hypervisor.GuestFreezeResult{AgentAnswered: true, Frozen: true}
	guestDidNotThaw  = hypervisor.GuestFreezeResult{AgentAnswered: true, Frozen: true, ThawErr: errors.New("no answer to the thaw")}
	guestMayBeFrozen = "may still be frozen"
)

// The snapshot of an app that runs is prepared on its volumes first. The VM
// then switches to it with the guest frozen, if the guest can do that. What
// the snapshot holds is kept with it.
func TestSnapshotOfARunningAppFreezesItsGuest(t *testing.T) {
	t.Run("guest that freezes", func(t *testing.T) {
		ctx, pub, fake := newSnapshotTestContext(t)
		guest := newFakeGuest(t, ctx, fake)
		guest.freeze = guestFroze
		ids := snapshotTestVolumes(t, ctx, "a", "b")
		wantSnapshot(ctx, snapshotTestConfig("s1", ids, 0))
		finishSnapshotWork(t, ctx)

		status, _ := snapshotStatus(pub, "s1")
		assert.False(t, status.HasError())
		assert.Equal(t, types.VolumesSnapshotStateCreated, status.State)
		assert.Equal(t, types.SnapshotConsistencyFrozen, status.Consistency)
		assert.Equal(t, types.SnapshotConsistencyFrozen, fake.records["s1"].Consistency)
		assert.Equal(t, []string{snapshotTestSocket}, guest.froze)
		assert.Equal(t, []string{"switch to /layer of a, /layer of b"}, guest.whileFrozen)
		assert.ElementsMatch(t, []string{"create a", "create b"}, fake.made()[:2])
		_, reported := guestFrozenStatus(ctx)
		assert.False(t, reported)
	})
	t.Run("guest that does not freeze", func(t *testing.T) {
		ctx, pub, fake := newSnapshotTestContext(t)
		guest := newFakeGuest(t, ctx, fake)
		guest.freeze = hypervisor.GuestFreezeResult{AgentAnswered: true, FreezeErr: errors.New("VSS writer failed")}
		ids := snapshotTestVolumes(t, ctx, "a")
		wantSnapshot(ctx, snapshotTestConfig("s1", ids, 0))
		finishSnapshotWork(t, ctx)

		status, _ := snapshotStatus(pub, "s1")
		assert.False(t, status.HasError(), "the snapshot is taken all the same")
		assert.Equal(t, types.VolumesSnapshotStateCreated, status.State)
		assert.Equal(t, types.SnapshotConsistencyCrash, status.Consistency)
		assert.Equal(t, []string{"create a", "switch to /layer of a"}, fake.made())
	})
	t.Run("VM that does not switch", func(t *testing.T) {
		ctx, pub, fake := newSnapshotTestContext(t)
		guest := newFakeGuest(t, ctx, fake)
		guest.freeze = guestFroze
		guest.switchErr = errors.New("no such drive")
		ids := snapshotTestVolumes(t, ctx, "a")
		wantSnapshot(ctx, snapshotTestConfig("s1", ids, 0))
		finishSnapshotWork(t, ctx)

		status, _ := snapshotStatus(pub, "s1")
		assert.Contains(t, status.Error, "no such drive")
		assert.Equal(t, []string{"create a", "switch to /layer of a", "delete through the VM a"}, fake.made(),
			"the layer that the VM does not use is taken away again")
	})
	t.Run("guest without an agent", func(t *testing.T) {
		ctx, pub, fake := newSnapshotTestContext(t)
		newFakeGuest(t, ctx, fake)
		ids := snapshotTestVolumes(t, ctx, "a")
		wantSnapshot(ctx, snapshotTestConfig("s1", ids, 0))
		finishSnapshotWork(t, ctx)

		status, _ := snapshotStatus(pub, "s1")
		assert.Equal(t, types.VolumesSnapshotStateCreated, status.State)
		assert.Equal(t, types.SnapshotConsistencyCrash, status.Consistency)
		_, reported := guestFrozenStatus(ctx)
		assert.False(t, reported)
	})
	t.Run("app that is down", func(t *testing.T) {
		ctx, pub, fake := newSnapshotTestContext(t)
		guest := newFakeGuest(t, ctx, fake)
		guest.freeze = guestFroze
		guest.running = false
		appStatus(ctx, false, time.Now().Add(-time.Hour))
		ids := snapshotTestVolumes(t, ctx, "a")
		wantSnapshot(ctx, snapshotTestConfig("s1", ids, 0))
		finishSnapshotWork(t, ctx)

		status, _ := snapshotStatus(pub, "s1")
		assert.Equal(t, types.VolumesSnapshotStateCreated, status.State)
		assert.Equal(t, types.SnapshotConsistencyOffline, status.Consistency)
		assert.Empty(t, guest.froze)
	})
	// What zedmanager says about the app does not count: its status and the
	// request for the snapshot are two messages, in any order.
	t.Run("app that went down a moment ago", func(t *testing.T) {
		ctx, pub, fake := newSnapshotTestContext(t)
		guest := newFakeGuest(t, ctx, fake)
		guest.freeze = guestFroze
		guest.running = false
		ids := snapshotTestVolumes(t, ctx, "a")
		wantSnapshot(ctx, snapshotTestConfig("s1", ids, 0))
		finishSnapshotWork(t, ctx)

		status, _ := snapshotStatus(pub, "s1")
		assert.Equal(t, types.VolumesSnapshotStateCreated, status.State)
		assert.Equal(t, types.SnapshotConsistencyOffline, status.Consistency)
		assert.Empty(t, guest.froze)
	})
	// domainmgr holds the lock of the app while it starts the app.
	t.Run("waits while the app is started", func(t *testing.T) {
		ctx, pub, fake := newSnapshotTestContext(t)
		newFakeGuest(t, ctx, fake)
		ids := snapshotTestVolumes(t, ctx, "a")
		lock := layers.AppLock(snapshotTestApp.String())
		lock.Lock()
		wantSnapshot(ctx, snapshotTestConfig("s1", ids, 0))
		time.Sleep(100 * time.Millisecond)
		assert.Empty(t, fake.made())
		lock.Unlock()
		finishSnapshotWork(t, ctx)

		status, _ := snapshotStatus(pub, "s1")
		assert.Equal(t, types.VolumesSnapshotStateCreated, status.State)
	})
	t.Run("deletion goes through the VM", func(t *testing.T) {
		ctx, pub, fake := newSnapshotTestContext(t)
		guest := newFakeGuest(t, ctx, fake)
		guest.freeze = guestFroze
		ids := snapshotTestVolumes(t, ctx, "a")
		existingSnapshot(ctx, "s0", ids)
		unwantSnapshot(ctx, "s0")
		finishSnapshotWork(t, ctx)

		_, published := snapshotStatus(pub, "s0")
		assert.False(t, published)
		assert.Equal(t, []string{"delete through the VM a"}, fake.made())
		assert.Empty(t, guest.froze)
	})
	t.Run("rollback needs the app down", func(t *testing.T) {
		ctx, pub, fake := newSnapshotTestContext(t)
		guest := newFakeGuest(t, ctx, fake)
		ids := snapshotTestVolumes(t, ctx, "a")
		existingSnapshot(ctx, "s0", ids)
		wantSnapshot(ctx, snapshotTestConfig("s0", ids, 1))
		finishSnapshotWork(t, ctx)

		status, _ := snapshotStatus(pub, "s0")
		assert.Contains(t, status.Error, "has to be down")
		assert.Empty(t, fake.made())
		assert.Empty(t, guest.froze)
	})
}

// A guest that cannot be seen thawed after the snapshot may hang. The
// snapshot is good. volumemgr tries for a while longer to thaw the guest, and
// then asks for a restart of the app with the status it publishes.
func TestGuestThatDoesNotThaw(t *testing.T) {
	// frozenGuest returns a volumemgr that has just taken snapshot s1 of a
	// guest which did not thaw.
	// frozenGuestAfter returns a volumemgr that has just taken snapshot s1
	// of a guest which did not thaw, and whose thaw was tried again for
	// retryFor with the outcome thawErr.
	frozenGuestAfter := func(t *testing.T, retryFor time.Duration, thawErr error) (*volumemgrContext, *fakeGuest, *fakeSnapshotVolumes, []uuid.UUID) {
		ctx, pub, fake := newSnapshotTestContext(t)
		guest := newFakeGuest(t, ctx, fake)
		guest.freeze = guestDidNotThaw
		guest.thawErr = thawErr
		guestThawRetryFor = retryFor
		ids := snapshotTestVolumes(t, ctx, "a")
		wantSnapshot(ctx, snapshotTestConfig("s1", ids, 0))
		finishSnapshotWork(t, ctx)
		status, _ := snapshotStatus(pub, "s1")
		assert.False(t, status.HasError(), "the snapshot is good")
		assert.Equal(t, types.VolumesSnapshotStateCreated, status.State)
		assert.Equal(t, types.SnapshotConsistencyFrozen, status.Consistency)
		return ctx, guest, fake, ids
	}
	frozenGuest := func(t *testing.T) (*volumemgrContext, *fakeGuest, *fakeSnapshotVolumes, []uuid.UUID) {
		return frozenGuestAfter(t, 0, nil)
	}

	t.Run("has its app restarted", func(t *testing.T) {
		ctx, guest, _, _ := frozenGuest(t)
		frozen, reported := guestFrozenStatus(ctx)
		assert.True(t, reported)
		assert.Equal(t, snapshotTestApp, frozen.AppUUID)
		assert.Contains(t, frozen.Error, guestMayBeFrozen)
		assert.Contains(t, frozen.Error, "snapshot s1")
		assert.Contains(t, frozen.Error, "no answer to the thaw")
		assert.False(t, frozen.ErrorTime.IsZero())
		assert.Empty(t, guest.thaws(), "no time for another try was given")
	})
	t.Run("is thawed again before that, which can work", func(t *testing.T) {
		ctx, guest, _, _ := frozenGuestAfter(t, time.Minute, nil)
		_, reported := guestFrozenStatus(ctx)
		assert.False(t, reported, "the second thaw got its answer")
		assert.Len(t, guest.thaws(), 1)
	})
	t.Run("is given up on after a while", func(t *testing.T) {
		ctx, guest, _, _ := frozenGuestAfter(t, 20*time.Millisecond, errors.New("still no answer"))
		_, reported := guestFrozenStatus(ctx)
		assert.True(t, reported)
		assert.NotEmpty(t, guest.thaws())
	})
	t.Run("is forgotten once its app is stopped", func(t *testing.T) {
		ctx, _, _, _ := frozenGuest(t)
		appStatus(ctx, false, time.Now().Add(-time.Hour))
		forgetFrozenGuests(ctx)
		_, reported := guestFrozenStatus(ctx)
		assert.False(t, reported)
	})
	t.Run("is forgotten once its app was restarted", func(t *testing.T) {
		ctx, _, _, _ := frozenGuest(t)
		forgetFrozenGuests(ctx)
		_, reported := guestFrozenStatus(ctx)
		assert.True(t, reported, "the restart is still to come")
		appStatus(ctx, true, time.Now().Add(time.Minute))
		forgetFrozenGuests(ctx)
		_, reported = guestFrozenStatus(ctx)
		assert.False(t, reported, "it is another guest")
	})
	t.Run("is forgotten once its app is gone", func(t *testing.T) {
		ctx, _, _, _ := frozenGuest(t)
		delete(ctx.subAppInstanceStatus.(*snapshotConfigs).items, snapshotTestApp.String())
		forgetFrozenGuests(ctx)
		_, reported := guestFrozenStatus(ctx)
		assert.False(t, reported)
	})
	// duringSnapshot returns a volumemgr whose worker is busy with snapshot
	// s1 of a guest that will not thaw, until release is called.
	duringSnapshot := func(t *testing.T) (ctx *volumemgrContext, guest *fakeGuest, release func()) {
		ctx, _, fake := newSnapshotTestContext(t)
		guest = newFakeGuest(t, ctx, fake)
		guest.freeze = guestDidNotThaw
		fake.block = make(chan struct{})
		wantSnapshot(ctx, snapshotTestConfig("s1", snapshotTestVolumes(t, ctx, "a"), 0))
		return ctx, guest, func() {
			close(fake.block)
			finishSnapshotWork(t, ctx)
		}
	}
	// The freeze may have reached the new guest, whatever volumemgr knew
	// of the app when the result came.
	t.Run("stays reported if its app was restarted during the snapshot", func(t *testing.T) {
		ctx, _, release := duringSnapshot(t)
		restarted := time.Now()
		release()
		appStatus(ctx, true, restarted)
		forgetFrozenGuests(ctx)
		_, reported := guestFrozenStatus(ctx)
		assert.True(t, reported)
	})
	t.Run("is not reported if its app was stopped during the snapshot", func(t *testing.T) {
		ctx, _, release := duringSnapshot(t)
		appStatus(ctx, false, time.Now().Add(-time.Hour))
		release()
		_, reported := guestFrozenStatus(ctx)
		assert.False(t, reported)
	})
	t.Run("stays reported after a snapshot that reached no agent", func(t *testing.T) {
		ctx, guest, _, ids := frozenGuest(t)
		guest.freeze = hypervisor.GuestFreezeResult{}
		wantSnapshot(ctx, snapshotTestConfig("s2", ids, 0))
		finishSnapshotWork(t, ctx)
		_, reported := guestFrozenStatus(ctx)
		assert.True(t, reported, "no agent answered, so nothing is known of the guest")
	})
}
