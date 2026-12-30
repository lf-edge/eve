// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package volumemgr

import (
	"fmt"
	"path/filepath"
	"time"

	"github.com/lf-edge/eve/pkg/pillar/hypervisor"
	"github.com/lf-edge/eve/pkg/pillar/layers"
	"github.com/lf-edge/eve/pkg/pillar/types"
	uuid "github.com/satori/go.uuid"
)

const (
	// guestFrozenCheckInterval is how often volumemgr looks if the apps
	// with a guest that may be frozen were restarted.
	guestFrozenCheckInterval = 30 * time.Second
	// For each of the two commands of a thaw
	guestThawRetryTimeout = 5 * time.Second
)

// A thaw that the guest did not confirm is tried again for this long, with a
// pause in between: a freeze that the guest was slow to take can still be on
// its way, and the thaw gets no answer before it is through. After that the
// app is restarted.
var (
	guestThawRetryFor   = time.Minute
	guestThawRetryPause = 5 * time.Second
)

// Variables so that tests can do without a domain and its guest.
var (
	runWithGuestFrozen = hypervisor.RunWithGuestFrozen
	ensureGuestThawed  = hypervisor.QgaEnsureThawed
	// runningVM asks for the QEMU of the app itself, and returns it with the
	// name of its domain. What zedmanager has published about the app can
	// be behind the request for a snapshot. The name of a domain starts
	// with the UUID of its app.
	runningVM = func(appUUID uuid.UUID) (*layers.VM, string) {
		sockets, _ := filepath.Glob(hypervisor.GetQmpExecutorSocket(appUUID.String() + ".*"))
		for _, socket := range sockets {
			if vm := (layers.VM{Socket: socket}); vm.Runs() {
				return &vm, filepath.Base(filepath.Dir(socket))
			}
		}
		return nil, ""
	}
	prepareSwitch = layers.PrepareSwitch
)

// switchToSnapshot makes the running VM write to the layers of the snapshot
// that was just prepared, with its guest frozen if that can be had. Until
// then the snapshot is of no moment in the life of the VM.
func switchToSnapshot(d *snapshotWork, vm *layers.VM, domainName string) error {
	var files []string
	for _, meta := range d.status.VolumeSnapshotMeta {
		if file, ok := meta.(string); ok && filepath.IsAbs(file) {
			files = append(files, file)
		}
	}
	d.status.Consistency = types.SnapshotConsistencyCrash
	if len(files) == 0 {
		return nil
	}
	// Looked up before the freeze: the guest is frozen for one command.
	switchVM, err := prepareSwitch(log, *vm, files)
	if err != nil {
		return err
	}
	socket := hypervisor.GetQgaSocket(domainName)
	d.freeze = runWithGuestFrozen(socket, hypervisor.DefaultGuestFreezeTimeouts,
		func() { err = switchVM() })
	for deadline := time.Now().Add(guestThawRetryFor); d.freeze.ThawErr != nil && time.Now().Before(deadline); {
		time.Sleep(guestThawRetryPause)
		d.freeze.ThawErr = ensureGuestThawed(socket, guestThawRetryTimeout)
	}
	log.Noticef("switchToSnapshot(%s): guest agent answered %t, frozen %t, freeze error: %v, thaw error: %v, switch error: %v",
		d.status.SnapshotID, d.freeze.AgentAnswered, d.freeze.Frozen, d.freeze.FreezeErr, d.freeze.ThawErr, err)
	if d.freeze.Frozen {
		d.status.Consistency = types.SnapshotConsistencyFrozen
	}
	return err
}

// runningApp returns what zedmanager reports about the app, if the app is up.
func runningApp(ctx *volumemgrContext, appUUID uuid.UUID) *types.AppInstanceStatus {
	st, _ := ctx.subAppInstanceStatus.Get(appUUID.String())
	if st == nil {
		return nil
	}
	status := st.(types.AppInstanceStatus)
	if !status.Activated || status.DomainName == "" {
		return nil
	}
	return &status
}

// noteGuestThaw takes in how the guest came out of the freeze of a snapshot.
// A guest that may still be frozen takes nothing from the snapshot, but its
// app cannot work: the GuestFrozenStatus makes zedmanager restart it.
func noteGuestThaw(ctx *volumemgrContext, d *snapshotWork) {
	if !d.freeze.AgentAnswered {
		// No freeze was tried, so nothing is learned about the guest.
		return
	}
	if d.freeze.ThawErr == nil {
		forgetFrozenGuest(ctx, d.appUUID, "it thawed after snapshot "+d.status.SnapshotID)
		return
	}
	if runningApp(ctx, d.appUUID) == nil {
		forgetFrozenGuest(ctx, d.appUUID, "its app was stopped")
		return
	}
	status := types.GuestFrozenStatus{AppUUID: d.appUUID}
	status.SetErrorDescription(types.ErrorDescription{
		Error: fmt.Sprintf("The filesystems of the guest may still be frozen after snapshot %s: %s",
			d.status.SnapshotID, d.freeze.ThawErr),
	})
	log.Error(status.Error)
	if err := ctx.pubGuestFrozenStatus.Publish(status.Key(), status); err != nil {
		log.Errorf("noteGuestThaw(%s): %s", status.Key(), err)
	}
}

func forgetFrozenGuest(ctx *volumemgrContext, appUUID uuid.UUID, why string) {
	if st, _ := ctx.pubGuestFrozenStatus.Get(appUUID.String()); st == nil {
		return
	}
	log.Noticef("forgetFrozenGuest(%s): %s", appUUID, why)
	if err := ctx.pubGuestFrozenStatus.Unpublish(appUUID.String()); err != nil {
		log.Errorf("forgetFrozenGuest(%s): %s", appUUID, err)
	}
}

// forgetFrozenGuests takes away the status of the guests that are no more:
// their app is down, or was booted after the thaw failed.
func forgetFrozenGuests(ctx *volumemgrContext) {
	for _, st := range ctx.pubGuestFrozenStatus.GetAll() {
		frozen := st.(types.GuestFrozenStatus)
		if app := runningApp(ctx, frozen.AppUUID); app == nil || app.BootTime.After(frozen.ErrorTime) {
			forgetFrozenGuest(ctx, frozen.AppUUID, "its app was stopped or restarted")
		}
	}
}
