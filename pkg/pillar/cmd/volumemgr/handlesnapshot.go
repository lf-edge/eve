// Copyright (c) 2013-2023 Zededa,
// SPDX-License-Identifier: Apache-2.0

package volumemgr

import (
	"encoding/json"
	"errors"
	"fmt"
	zconfig "github.com/lf-edge/eve-api/go/config"
	"github.com/lf-edge/eve/pkg/pillar/diskmetrics"
	"github.com/lf-edge/eve/pkg/pillar/hypervisor"
	"github.com/lf-edge/eve/pkg/pillar/layers"
	"github.com/lf-edge/eve/pkg/pillar/types"
	"github.com/lf-edge/eve/pkg/pillar/utils"
	fileutils "github.com/lf-edge/eve/pkg/pillar/utils/file"
	"github.com/lf-edge/eve/pkg/pillar/volumehandlers"
	"github.com/lf-edge/eve/pkg/pillar/worker"
	uuid "github.com/satori/go.uuid"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const workSnapshot = "snapshot"

// snapshotAction is what volumemgr has to do to a snapshot. It follows from
// the VolumesSnapshotConfig, which says that the snapshot is to exist, and
// from the VolumesSnapshotStatus, see snapshotActionNeeded.
type snapshotAction uint8

const (
	snapshotNothing snapshotAction = iota
	snapshotCreate
	snapshotRollback
	snapshotDelete
	// snapshotDrop forgets a snapshot whose creation has not started
	snapshotDrop
	// snapshotVerify checks the images of a snapshot whose action failed
	// before a reboot, see restoreSnapshotState
	snapshotVerify
	// snapshotFree deletes from its other volumes a snapshot that has lost
	// one, and keeps its status, see dropSnapshotsOf
	snapshotFree
)

// imageVerifier is a volume handler whose volume has an image that a failed
// snapshot action can leave damaged.
type imageVerifier interface {
	VerifyImage() error
}

// snapshotNamer is a volume handler that knows the meta of a snapshot before
// it creates it.
// vmUser is a volume handler that works on the images of a running VM
// through that VM.
type vmUser interface {
	UseVM(vm *layers.VM)
}

func snapshotVolumeHandler(ctx *volumemgrContext, status *types.VolumeStatus, vm *layers.VM) volumehandlers.VolumeHandler {
	handler := getSnapshotVolumeHandler(ctx, status)
	if user, ok := handler.(vmUser); ok {
		user.UseVM(vm)
	}
	return handler
}

type snapshotNamer interface {
	SnapshotMeta(snapshotID string) interface{}
}

// snapshotSpacer is a volume handler that can tell how much disk space a
// snapshot action needs, see snapshotSpace.
type snapshotSpacer interface {
	SpaceToFreeze() uint64
	SpaceToMerge(snapshotMeta interface{}) uint64
}

// rollbackPreparer is a volume handler that can do what may fail of a
// rollback before the volume changes, and take it back.
type rollbackPreparer interface {
	PrepareRollback(snapshotMeta interface{}) error
	CancelRollback(snapshotMeta interface{})
}

// A rollback that left some volumes on the snapshot and others not is tried
// again, here and at the next boot. Its status says so in the retry
// condition of its error, which is also what tells of it after a reboot and
// while the next attempt waits for its turn.
const rollbackRetryCondition = "The rollback is tried again when the device boots, or when it is asked for again"

var (
	rollbackTries      = 3
	rollbackRetryPause = 5 * time.Second
)

func (action snapshotAction) String() string {
	switch action {
	case snapshotCreate:
		return "create"
	case snapshotRollback:
		return "roll back to"
	case snapshotDelete:
		return "delete"
	case snapshotDrop:
		return "drop"
	case snapshotVerify:
		return "verify the images of"
	case snapshotFree:
		return "free the volumes of"
	default:
		return "do nothing to"
	}
}

// snapshotWork is what the worker needs to create, roll back to or delete a
// snapshot, and where it leaves the outcome.
type snapshotWork struct {
	action  snapshotAction
	appUUID uuid.UUID
	status  types.VolumesSnapshotStatus
	volumes []snapshotVolume
	// sound has the keys of the volumes whose image passed its check in the
	// end. unusable has those whose image could not be repaired or checked,
	// with the error.
	sound    []string
	unusable map[string]string
	// mix is set if a rollback has, or may have, left some volumes on the
	// snapshot and others not.
	mix bool
	// freeze tells how the freeze of the guest went, for a creation that
	// found the app running.
	freeze hypervisor.GuestFreezeResult
}

func (d *snapshotWork) noteUnusable(volume *types.VolumeStatus, err error) {
	if !errors.Is(err, diskmetrics.ErrImageNotVerified) {
		return
	}
	if d.unusable == nil {
		d.unusable = make(map[string]string)
	}
	d.unusable[volume.Key()] = fmt.Sprintf("Snapshot %s of volume %s: %s",
		d.status.SnapshotID, volume.DisplayName, err)
}

type snapshotVolume struct {
	status types.VolumeStatus
	// meta is what the volume handler returned when it created the snapshot
	meta interface{}
}

// Variables so that tests can do without real volumes and without /persist.
var (
	getSnapshotVolumeHandler = func(ctx *volumemgrContext, status *types.VolumeStatus) volumehandlers.VolumeHandler {
		return volumehandlers.GetVolumeHandler(log, ctx, status)
	}
	remainingDiskSpace          = getRemainingDiskSpace
	saveVolumesSnapshotStatus   = serializeVolumesSnapshotStatus
	loadVolumesSnapshotStatus   = deserializeVolumesSnapshotStatus
	snapshotRecordDir           = types.GetSnapshotDir
	removeVolumesSnapshotStatus = func(snapshotID string) error {
		dir := snapshotRecordDir(snapshotID)
		for _, name := range []string{types.SnapshotVolumesSnapshotStatusFilename,
			types.SnapshotVolumesSnapshotCreatingFilename} {
			if err := os.Remove(filepath.Join(dir, name)); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
		return nil
	}
	listSnapshotRecords = func() []string {
		var snapshotIDs []string
		entries, err := os.ReadDir(types.SnapshotsDirname)
		if err != nil {
			log.Functionf("listSnapshotRecords: %s", err)
			return nil
		}
		for _, entry := range entries {
			if entry.IsDir() {
				snapshotIDs = append(snapshotIDs, entry.Name())
			}
		}
		return snapshotIDs
	}
)

// restoreVolumesSnapshotStatuses publishes the snapshots that have a record
// on disk, and then tells zedmanager that it knows them all. What a reboot
// cut off is taken up again, see restoreSnapshotState.
func restoreVolumesSnapshotStatuses(ctx *volumemgrContext) {
	for _, snapshotID := range listSnapshotRecords() {
		status, err := loadVolumesSnapshotStatus(snapshotID)
		if err != nil {
			log.Warnf("restoreVolumesSnapshotStatuses: no record of snapshot %s: %s", snapshotID, err)
			continue
		}
		restoreSnapshotState(status)
		log.Noticef("restoreVolumesSnapshotStatuses: snapshot %s of app %s, %s",
			snapshotID, status.AppUUID, status.State)
		_ = publishVolumesSnapshotStatus(ctx, status)
		if status.Busy() {
			ctx.snapshotsWaiting[snapshotID] = true
		}
	}
	_ = ctx.pubVolumesSnapStatus.SignalRestarted()
}

// restoreSnapshotState turns a record into the status that volumemgr starts
// with. The apps are down then, and zedmanager keeps them down while a
// snapshot is busy.
func restoreSnapshotState(status *types.VolumesSnapshotStatus) {
	// The errors of the volumes are gone with the reboot. An action that
	// failed can have left an image that cannot be used, so the images are
	// checked again before the app may start. A deletion checks them when it
	// is tried again.
	status.ErrorEntities = nil
	status.Verifying = false
	switch status.State {
	case types.VolumesSnapshotStateCreating:
		if !status.HasError() {
			// What the volumes got of it is not known.
			snapshotError(status, "The creation of snapshot %s was interrupted by a reboot",
				status.SnapshotID)
		}
		status.Verifying = true
	case types.VolumesSnapshotStateCreated:
	case types.VolumesSnapshotStateRollingBack:
		if status.HasError() && status.ErrorRetryCondition == "" {
			// It changed no volume.
			status.Verifying = true
			break
		}
		// Cut off, or some volumes are on the snapshot and others not. It
		// goes on once zedmanager has published the config again.
		status.ClearErrorWithSource()
		status.ErrorRetryCondition = rollbackRetryCondition
	case types.VolumesSnapshotStateDeleting:
		// Cut off, or failed and due for another attempt.
		status.ClearErrorWithSource()
	default:
		// The record of a version that did not keep the state, which is
		// of a snapshot that was created.
		status.ClearErrorWithSource()
		status.State = types.VolumesSnapshotStateCreated
	}
}

func snapshotError(status *types.VolumesSnapshotStatus, format string, args ...interface{}) {
	// See rollbackRetryCondition for what it tells.
	errDesc := types.ErrorDescription{ErrorRetryCondition: status.ErrorRetryCondition}
	errDesc.Error = fmt.Sprintf(format, args...)
	log.Error(errDesc.Error)
	status.SetErrorWithSourceAndDescription(errDesc, types.VolumesSnapshotStatus{})
}

func serializeVolumesSnapshotStatus(snapshotID string, status *types.VolumesSnapshotStatus) error {
	// check if the snapshot directory exists
	snapshotDir := snapshotRecordDir(snapshotID)
	if _, err := os.Stat(snapshotDir); os.IsNotExist(err) {
		// Create the directory
		err = os.MkdirAll(snapshotDir, 0755)
		if err != nil {
			log.Errorf("serializeVolumesSnapshotStatus: failed to create snapshot directory %s, %s", snapshotDir, err.Error())
			return err
		}
	}
	// marshal to JSON
	statusAsBytes, err := json.Marshal(status)
	if err != nil {
		log.Errorf("serializeVolumesSnapshotStatus: failed to marshal snapshot status for %s, %s", snapshotID, err.Error())
		return err
	}
	// A version that keeps no state takes the status file for a snapshot
	// that exists, so one that is not created has its record elsewhere.
	name, unused := types.SnapshotVolumesSnapshotStatusFilename, types.SnapshotVolumesSnapshotCreatingFilename
	if status.State == types.VolumesSnapshotStateCreating {
		name, unused = unused, name
	}
	err = fileutils.WriteRename(filepath.Join(snapshotDir, name), statusAsBytes)
	if err != nil {
		log.Errorf("serializeVolumesSnapshotStatus: failed to write snapshot status for %s, %s", snapshotID, err.Error())
		return err
	}
	// Only now that the record is written: zedmanager has to find one of
	// the two files at any time, see its loadVolumesSnapshot.
	if err := os.Remove(filepath.Join(snapshotDir, unused)); err != nil && !os.IsNotExist(err) {
		log.Warnf("serializeVolumesSnapshotStatus: %s of snapshot %s stays: %s", unused, snapshotID, err)
	}
	return nil
}

func deserializeVolumesSnapshotStatus(snapshotID string) (*types.VolumesSnapshotStatus, error) {
	snapshotDir := snapshotRecordDir(snapshotID)
	created := filepath.Join(snapshotDir, types.SnapshotVolumesSnapshotStatusFilename)
	creating := filepath.Join(snapshotDir, types.SnapshotVolumesSnapshotCreatingFilename)

	volumesSnapshotStatus := new(types.VolumesSnapshotStatus)
	err := utils.DeserializeToStruct(created, volumesSnapshotStatus)
	if errors.Is(err, os.ErrNotExist) {
		err = utils.DeserializeToStruct(creating, volumesSnapshotStatus)
	}
	if err != nil {
		log.Errorf("deserializeVolumesSnapshotStatus: failed to deserialize snapshot status for %s, %s", snapshotID, err.Error())
		return nil, fmt.Errorf("failed to deserialize snapshot status for %s, %s", snapshotID, err.Error())
	}

	return volumesSnapshotStatus, nil

}

// snapshotActionNeeded tells what is to be done to a snapshot that no worker
// is busy with:
//   - a config without a status is a snapshot to create,
//   - a status without a config is a snapshot to delete,
//   - a config with a higher RollbackCount than the status asks for a
//     rollback.
//
// An action that failed leaves the snapshot in its state with the error, and
// is not repeated by itself. A deletion is tried again later, see
// retrySnapshotDeletions.
func snapshotActionNeeded(ctx *volumemgrContext, config *types.VolumesSnapshotConfig,
	status *types.VolumesSnapshotStatus) snapshotAction {
	if status == nil {
		if config != nil {
			return snapshotCreate
		}
		return snapshotNothing
	}
	// Before zedmanager has published its configs after a boot, a missing
	// one says nothing.
	unwanted := config == nil && ctx.snapshotConfigsComplete
	failed := status.HasError()
	if status.Verifying && !unwanted {
		// A deletion ends with a check of the images as well.
		return snapshotVerify
	}
	switch status.State {
	case types.VolumesSnapshotStateCreating:
		switch {
		case unwanted && failed:
			// For what the failed creation left on the volumes.
			return snapshotDelete
		case unwanted:
			return snapshotDrop
		case config != nil && !failed:
			// Waits for a worker.
			return snapshotCreate
		}
	case types.VolumesSnapshotStateCreated:
		switch {
		case unwanted:
			return snapshotDelete
		case config != nil && config.RollbackCount > status.RollbackCount:
			return snapshotRollback
		}
	case types.VolumesSnapshotStateRollingBack:
		switch {
		case unwanted:
			return snapshotDelete
		case config == nil:
		case !failed:
			// Waits for a worker, or was cut off by a reboot.
			return snapshotRollback
		case config.RollbackCount > status.RollbackCount:
			return snapshotRollback
		}
	case types.VolumesSnapshotStateDeleting:
		if !failed {
			return snapshotDelete
		}
	}
	return snapshotNothing
}

// reconcileSnapshot starts what is to be done to the snapshot.
func reconcileSnapshot(ctx *volumemgrContext, snapshotID string) {
	if snapshotInFlight(ctx, snapshotID) {
		// processSnapshotResult comes back here.
		log.Noticef("reconcileSnapshot(%s) waits for the action in the worker", snapshotID)
		return
	}
	// Whether it still has to wait is found out anew.
	delete(ctx.snapshotsWaiting, snapshotID)
	config := lookupVolumesSnapshotConfig(ctx, snapshotID)
	status := lookupVolumesSnapshotStatus(ctx, snapshotID)
	action := snapshotActionNeeded(ctx, config, status)
	// An action that was decided on before only waited for its turn.
	taken := status != nil && status.Busy()
	switch action {
	case snapshotNothing:
		return
	case snapshotDrop:
		if snapshotRetryPending(ctx, status.AppUUID) {
			// zedmanager starts the app when this status is gone.
			ctx.snapshotsWaiting[snapshotID] = true
			return
		}
		log.Noticef("reconcileSnapshot(%s): not wanted any more before its creation started", snapshotID)
		_ = unpublishVolumesSnapshotStatus(ctx, status)
		return
	case snapshotCreate:
		if status == nil {
			status = &types.VolumesSnapshotStatus{
				SnapshotID:         config.SnapshotID,
				VolumeSnapshotMeta: make(map[string]interface{}, len(config.VolumeIDs)),
				AppUUID:            config.AppUUID,
				RollbackCountKnown: true,
			}
		}
		status.State = types.VolumesSnapshotStateCreating
	case snapshotRollback:
		status.State = types.VolumesSnapshotStateRollingBack
		if config.RollbackCount > status.RollbackCount {
			status.RollbackCount = config.RollbackCount
		}
		status.RollbackCountKnown = true
	case snapshotDelete:
		status.State = types.VolumesSnapshotStateDeleting
	case snapshotVerify:
		// The state and the error stay: they are the outcome of the action
		// that failed before the reboot.
		startSnapshotAction(ctx, status, action, config)
		return
	}
	// What is left of an earlier action is not the outcome of this one.
	// That a rollback has left the volumes in a mix stays until one works.
	mix := action == snapshotRollback && status.ErrorRetryCondition != ""
	status.Verifying = false
	status.ClearErrorWithSource()
	if mix {
		status.ErrorRetryCondition = rollbackRetryCondition
	}
	if err := publishVolumesSnapshotStatus(ctx, status); err != nil {
		// A reboot would not know what was begun.
		snapshotError(status, "Failed to save the record of snapshot %s, %s", snapshotID, err)
		_ = publishVolumesSnapshotStatus(ctx, status)
		return
	}
	if !taken {
		retrySnapshotDeletions(ctx, status.AppUUID, snapshotID)
	}
	startSnapshotAction(ctx, status, action, config)
	if !taken {
		// If this action ended at once, what waits for it can go on.
		driveSnapshots(ctx)
	}
}

// retrySnapshotDeletions takes up the deletions that failed for the app. A
// deletion needs the app to be down, which volumemgr cannot tell. It is down
// when zedmanager asks for another action on one of its snapshots, and at
// boot, where restoreSnapshotState does the same.
// They run before the action that sets them off, see snapshotRetryPending:
// zedmanager starts the app once that action is over, and may not have seen
// by then that these are busy.
func retrySnapshotDeletions(ctx *volumemgrContext, appUUID uuid.UUID, exceptSnapshotID string) {
	for snapshotID, st := range ctx.pubVolumesSnapStatus.GetAll() {
		status := st.(types.VolumesSnapshotStatus)
		if snapshotID == exceptSnapshotID || status.AppUUID != appUUID ||
			status.State != types.VolumesSnapshotStateDeleting || !status.HasError() {
			continue
		}
		log.Noticef("retrySnapshotDeletions: snapshot %s: %s", snapshotID, status.Error)
		status.ClearErrorWithSource()
		_ = publishVolumesSnapshotStatus(ctx, &status)
		ctx.snapshotsWaiting[snapshotID] = true
		ctx.snapshotDeletionRetries[snapshotID] = true
	}
}

// snapshotRetryPending tells if a deletion that retrySnapshotDeletions took
// up for the app is not over yet.
func snapshotRetryPending(ctx *volumemgrContext, appUUID uuid.UUID) bool {
	pending := false
	for snapshotID := range ctx.snapshotDeletionRetries {
		status := lookupVolumesSnapshotStatus(ctx, snapshotID)
		if status == nil || !status.Busy() {
			delete(ctx.snapshotDeletionRetries, snapshotID)
			continue
		}
		if status.AppUUID == appUUID {
			pending = true
		}
	}
	return pending
}

// snapshotVolumes returns the volumes that the action works on. wait is set
// if they are not all there yet, which is the case after a boot.
func snapshotVolumes(ctx *volumemgrContext, status *types.VolumesSnapshotStatus,
	action snapshotAction, config *types.VolumesSnapshotConfig) (volumes []snapshotVolume, wait bool, err error) {
	metas := make(map[string]interface{})
	if action == snapshotCreate {
		for _, volumeID := range config.VolumeIDs {
			metas[volumeID.String()] = nil
		}
	} else {
		for volumeID, snapMeta := range status.VolumeSnapshotMeta {
			metas[volumeID] = snapMeta
		}
	}
	volumeIDs := make([]string, 0, len(metas))
	for volumeID := range metas {
		volumeIDs = append(volumeIDs, volumeID)
	}
	sort.Strings(volumeIDs)
	for _, volumeID := range volumeIDs {
		snapMeta := metas[volumeID]
		volumeStatus := lookupSnapshotVolume(ctx, volumeID)
		// A volume that is not created has no image, unless an error is
		// what kept volumemgr from taking it up. It is not waited for:
		// zedmanager does not ask for it while a snapshot is busy.
		notCreated := volumeStatus != nil && volumeStatus.State < types.CREATED_VOLUME
		gone := volumeStatus == nil || (notCreated && !volumeStatus.HasError())
		// A volume that is being destroyed, or will be once a worker is
		// done with it, takes its snapshots along.
		leaving := volumeStatus != nil && (volumeStatus.SubState == types.VolumeSubStateDeleting ||
			ctx.volumesAwaitingSnapshot[volumeStatus.Key()])
		switch {
		case volumeStatus == nil && !ctx.signalledRestartedStatus:
			// zedagent has not published the volumes yet.
			return nil, true, nil
		case (gone || leaving) && (action == snapshotDelete || action == snapshotFree):
			// The snapshot goes with the image.
			log.Noticef("snapshotVolumes: snapshot %s: volume %s is gone", status.SnapshotID, volumeID)
			delete(status.VolumeSnapshotMeta, volumeID)
			continue
		case (gone || leaving || notCreated) && action == snapshotVerify:
			// No image to check.
			continue
		case gone:
			return nil, false, fmt.Errorf("volume %s not found", volumeID)
		case notCreated:
			return nil, false, fmt.Errorf("volume %s is not created: %s", volumeID, volumeStatus.Error)
		}
		volumes = append(volumes, snapshotVolume{status: *volumeStatus, meta: snapMeta})
	}
	return volumes, false, nil
}

// startSnapshotAction hands the work to the worker pool. The work stays with
// the published state if it cannot start yet: only one snapshot action runs
// per app at a time, as they use the same disk images, the pool can be full,
// and after a boot the volumes take a moment. driveSnapshots takes it up
// again.
func startSnapshotAction(ctx *volumemgrContext, status *types.VolumesSnapshotStatus,
	action snapshotAction, config *types.VolumesSnapshotConfig) {
	if !ctx.snapshotDeletionRetries[status.SnapshotID] && snapshotRetryPending(ctx, status.AppUUID) {
		log.Noticef("startSnapshotAction(%s) %s waits for the deletions that are tried again",
			status.SnapshotID, action)
		ctx.snapshotsWaiting[status.SnapshotID] = true
		return
	}
	if snapshotID, busy := ctx.snapshotOpInFlight[status.AppUUID]; busy {
		log.Noticef("startSnapshotAction(%s) %s waits for the worker on the app (snapshot %q)",
			status.SnapshotID, action, snapshotID)
		ctx.snapshotsWaiting[status.SnapshotID] = true
		return
	}
	volumes, wait, err := snapshotVolumes(ctx, status, action, config)
	if wait {
		log.Noticef("startSnapshotAction(%s) %s waits for the volumes", status.SnapshotID, action)
		ctx.snapshotsWaiting[status.SnapshotID] = true
		return
	}
	if err != nil {
		failRollbackClean(status, action)
		snapshotError(status, "Failed to %s snapshot %s: %s", action, status.SnapshotID, err)
		_ = publishVolumesSnapshotStatus(ctx, status)
		return
	}
	need := snapshotSpace(ctx, status.AppUUID, action, volumes)
	if need > 0 && !ctx.globalConfig.GlobalValueBool(types.IgnoreDiskCheckForApps) {
		remaining, err := remainingDiskSpace(ctx)
		switch {
		case err != nil || remaining >= need:
		case action == snapshotFree:
			// The deletion of the snapshot gets to it.
			log.Warnf("startSnapshotAction(%s): no room to %s it: %d bytes needed, %d remain",
				status.SnapshotID, action, need, remaining)
			return
		default:
			snapshotError(status, "Failed to %s snapshot %s: it needs %d bytes of disk space, %d remain",
				action, status.SnapshotID, need, remaining)
			_ = publishVolumesSnapshotStatus(ctx, status)
			return
		}
	}
	if action == snapshotCreate {
		if err := nameSnapshotFiles(ctx, status, volumes); err != nil {
			snapshotError(status, "Failed to %s snapshot %s: %s", action, status.SnapshotID, err)
			_ = publishVolumesSnapshotStatus(ctx, status)
			return
		}
	}
	work := snapshotWork{action: action, appUUID: status.AppUUID, status: *status, volumes: volumes}
	// The worker counts a job as pending a moment longer than it takes to
	// deliver its result, so every job needs a key of its own.
	ctx.snapshotWorkCount++
	key := fmt.Sprintf("snapshot:%s#%d", status.SnapshotID, ctx.snapshotWorkCount)
	w := worker.Work{Kind: workSnapshot, Key: key, Description: work}
	if _, err := trySubmitWork(ctx, w); err != nil {
		var poolFull *worker.PoolFullError
		if errors.As(err, &poolFull) {
			log.Noticef("startSnapshotAction(%s) %s waits for a free worker",
				status.SnapshotID, action)
			ctx.snapshotsWaiting[status.SnapshotID] = true
			return
		}
		failRollbackClean(status, action)
		snapshotError(status, "Failed to %s snapshot %s: %s", action, status.SnapshotID, err)
		_ = publishVolumesSnapshotStatus(ctx, status)
		return
	}
	ctx.snapshotOpInFlight[status.AppUUID] = status.SnapshotID
	if ctx.snapshotVolumesInFlight == nil {
		ctx.snapshotVolumesInFlight = make(map[string]string)
	}
	for _, volume := range volumes {
		ctx.snapshotVolumesInFlight[volume.status.Key()] = status.SnapshotID
	}
}

// snapshotSpace returns how much disk space the action needs that volumemgr
// does not count for the volumes yet. A creation takes the data that the
// volumes have out of what the volumes can grow into, see UsageFromStatus of
// the file handler. A deletion needs room for its merges while it runs.
func snapshotSpace(ctx *volumemgrContext, appUUID uuid.UUID, action snapshotAction, volumes []snapshotVolume) uint64 {
	var vm *layers.VM
	if action == snapshotDelete || action == snapshotFree {
		vm, _ = runningVM(appUUID)
	}
	var need uint64
	for _, volume := range volumes {
		spacer, ok := snapshotVolumeHandler(ctx, &volume.status, vm).(snapshotSpacer)
		switch {
		case !ok:
		case action == snapshotCreate:
			need += spacer.SpaceToFreeze()
		case action == snapshotDelete || action == snapshotFree:
			need += spacer.SpaceToMerge(volume.meta)
		}
	}
	return need
}

// nameSnapshotFiles puts what the creation is going to make on the volumes
// into the record. A creation that a reboot cuts off cannot do that any more,
// and the deletion of the snapshot removes what the record names. So the
// creation must not start without this record.
func nameSnapshotFiles(ctx *volumemgrContext, status *types.VolumesSnapshotStatus, volumes []snapshotVolume) error {
	named := false
	for _, volume := range volumes {
		namer, ok := getSnapshotVolumeHandler(ctx, &volume.status).(snapshotNamer)
		if !ok {
			continue
		}
		if meta := namer.SnapshotMeta(status.SnapshotID); meta != nil {
			status.VolumeSnapshotMeta[volume.status.VolumeID.String()] = meta
			named = true
		}
	}
	if !named {
		return nil
	}
	return publishVolumesSnapshotStatus(ctx, status)
}

// refreshVolumePaths publishes the volumes whose path a snapshot action has
// changed: a raw volume has a qcow2 name while it has a layer.
func refreshVolumePaths(ctx *volumemgrContext, d *snapshotWork) {
	for _, volume := range d.volumes {
		vs := ctx.LookupVolumeStatus(volume.status.Key())
		if vs == nil {
			continue
		}
		path := layers.VolumePath(vs.FileLocation)
		if path == vs.FileLocation {
			continue
		}
		log.Noticef("refreshVolumePaths: volume %s is at %s now", vs.Key(), path)
		// The disk metric of a volume is known by its path.
		if metric := lookupAppDiskMetric(ctx, vs.FileLocation); metric != nil {
			unpublishAppDiskMetrics(ctx, metric)
		}
		vs.FileLocation = path
		vs.ContentFormat = zconfig.Format_QCOW2
		if filepath.Ext(path) == ".raw" {
			vs.ContentFormat = zconfig.Format_RAW
		}
		publishVolumeStatus(ctx, vs)
		updateVolumeRefStatus(ctx, vs)
		_ = createOrUpdateAppDiskMetrics(ctx, agentName, vs)
	}
}

// lookupSnapshotVolume returns the VolumeStatus that the volume of a
// snapshot stands for. The snapshot knows the volume by its UUID only, and a
// purge has two generations of it for a while: the one with an image is
// meant. Returns nil if volumemgr knows no generation of the volume.
func lookupSnapshotVolume(ctx *volumemgrContext, volumeID string) *types.VolumeStatus {
	var withImage, withError, other *types.VolumeStatus
	for _, st := range ctx.pubVolumeStatus.GetAll() {
		status := st.(types.VolumeStatus)
		if status.VolumeID.String() != volumeID {
			continue
		}
		switch {
		case status.State >= types.CREATED_VOLUME && status.SubState != types.VolumeSubStateDeleting:
			if withImage == nil || status.Key() > withImage.Key() {
				withImage = &status
			}
		case status.HasError():
			if withError == nil || status.Key() > withError.Key() {
				withError = &status
			}
		default:
			if other == nil || status.Key() > other.Key() {
				other = &status
			}
		}
	}
	switch {
	case withImage != nil:
		return withImage
	case withError != nil:
		return withError
	default:
		return other
	}
}

// deferDestroyForSnapshot tells if the volume cannot be destroyed yet, as a
// worker has its image in use for a snapshot. processSnapshotResult takes the
// destruction up again.
func deferDestroyForSnapshot(ctx *volumemgrContext, status *types.VolumeStatus) bool {
	snapshotID, busy := ctx.snapshotVolumesInFlight[status.Key()]
	if !busy {
		return false
	}
	log.Noticef("deferDestroyForSnapshot: volume %s waits for the work on snapshot %s",
		status.Key(), snapshotID)
	if ctx.volumesAwaitingSnapshot == nil {
		ctx.volumesAwaitingSnapshot = make(map[string]bool)
	}
	ctx.volumesAwaitingSnapshot[status.Key()] = true
	return true
}

// dropSnapshotsOf is for a volume that is about to be destroyed: a snapshot
// that covers it goes with it, and what it has on the other volumes is
// freed. Its status stays, like that of a creation that failed, with the
// reason: so it is not reported as good, not rolled back to and not taken
// again, until zedmanager does not want it any more.
func dropSnapshotsOf(ctx *volumemgrContext, volume *types.VolumeStatus) {
	volumeID := volume.VolumeID.String()
	var snapshotIDs []string
	for snapshotID, st := range ctx.pubVolumesSnapStatus.GetAll() {
		if _, covers := st.(types.VolumesSnapshotStatus).VolumeSnapshotMeta[volumeID]; covers {
			snapshotIDs = append(snapshotIDs, snapshotID)
		}
	}
	sort.Strings(snapshotIDs)
	for _, snapshotID := range snapshotIDs {
		status := lookupVolumesSnapshotStatus(ctx, snapshotID)
		// A layer names the generation of the volume that it is of.
		if layer, ok := status.VolumeSnapshotMeta[volumeID].(string); ok && filepath.IsAbs(layer) &&
			layer != layers.LayerPath(volume.PathName(), snapshotID) {
			continue
		}
		if status.State == types.VolumesSnapshotStateDeleting ||
			(lookupVolumesSnapshotConfig(ctx, snapshotID) == nil && ctx.snapshotConfigsComplete) {
			// Its deletion finds the volume gone.
			continue
		}
		delete(status.VolumeSnapshotMeta, volumeID)
		status.State = types.VolumesSnapshotStateCreating
		status.Verifying = false
		// Not a rollback that waits for another attempt any more.
		status.ErrorRetryCondition = ""
		snapshotError(status, "Snapshot %s is gone: volume %s, which it covers, was replaced or removed",
			snapshotID, volume.DisplayName)
		if err := publishVolumesSnapshotStatus(ctx, status); err != nil {
			continue
		}
		if len(status.VolumeSnapshotMeta) > 0 {
			startSnapshotAction(ctx, status, snapshotFree, nil)
		}
	}
}

// destroyVolumesAfterSnapshot destroys the volumes that waited for the work
// on the snapshot, unless something refers to them again.
func destroyVolumesAfterSnapshot(ctx *volumemgrContext, snapshotID string) {
	var keys []string
	for key, inFlight := range ctx.snapshotVolumesInFlight {
		if inFlight != snapshotID {
			continue
		}
		delete(ctx.snapshotVolumesInFlight, key)
		if ctx.volumesAwaitingSnapshot[key] {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	for _, key := range keys {
		delete(ctx.volumesAwaitingSnapshot, key)
		if vs := ctx.LookupVolumeStatus(key); vs != nil {
			maybeDeleteVolume(ctx, vs)
		}
	}
}

// snapshotWorker implementation of worker.WorkFunction that creates, rolls
// back to or deletes a snapshot of volumes. It runs outside the main loop:
// it must not touch ctx beyond handing it to the volume handlers.
func snapshotWorker(ctxPtr interface{}, w worker.Work) worker.WorkResult {
	ctx := ctxPtr.(*volumemgrContext)
	d := w.Description.(snapshotWork)
	snapshotID := d.status.SnapshotID
	// domainmgr holds the lock while it starts the app: under it the app
	// either runs or does not for the whole action.
	lock := layers.AppLock(d.appUUID.String())
	lock.Lock()
	defer lock.Unlock()
	vm, domainName := runningVM(d.appUUID)
	var failures []string
	switch {
	case d.action != snapshotRollback:
		failures = runSnapshotAction(ctx, &d, vm)
	case vm != nil:
		failures = []string{"the app, which has to be down"}
		failRollbackClean(&d.status, d.action)
	default:
		failures = rollBack(ctx, &d)
	}
	if d.action == snapshotCreate {
		d.status.Consistency = types.SnapshotConsistencyOffline
		if vm != nil && len(failures) == 0 {
			if err := switchToSnapshot(&d, vm, domainName); err != nil {
				failures = []string{"the running app, " + err.Error()}
			}
		}
	}
	if len(failures) > 0 && d.action == snapshotFree {
		// The error that tells why the snapshot is gone stays. Its deletion
		// gets to what is left.
		log.Errorf("snapshotWorker: failed to %s snapshot %s for %s", d.action, snapshotID,
			strings.Join(failures, "; "))
	} else if len(failures) > 0 && d.action != snapshotVerify {
		snapshotError(&d.status, "Failed to %s snapshot %s for %s",
			d.action, snapshotID, strings.Join(failures, "; "))
		if d.action == snapshotCreate {
			removePartialSnapshot(ctx, &d, vm)
		}
	}
	return worker.WorkResult{Key: w.Key, Description: d}
}

// failRollbackClean is for a rollback that fails without a change to a
// volume: the snapshot is what it was before. Not if an earlier rollback has
// left the volumes in a mix.
func failRollbackClean(status *types.VolumesSnapshotStatus, action snapshotAction) {
	if action == snapshotRollback && status.ErrorRetryCondition == "" {
		status.State = types.VolumesSnapshotStateCreated
	}
}

// rollBack rolls all volumes back or none, as far as it can: what may fail
// is done on every volume first, where the handler can do that. A rollback
// that fails after a volume has changed leaves some volumes on the snapshot
// and others not. It is tried again, and if that does not help, no volume of
// the snapshot is to be used: the error on them keeps the app down. Returns
// what failed.
func rollBack(ctx *volumemgrContext, d *snapshotWork) []string {
	d.mix = d.status.ErrorRetryCondition != ""
	var failures []string
	for try := 1; try <= rollbackTries; try++ {
		d.sound, d.unusable = nil, nil
		if failure := prepareRollback(ctx, d); failure != "" {
			failures = []string{failure}
		} else {
			failures = runSnapshotAction(ctx, d, nil)
		}
		if len(failures) == 0 {
			d.status.ErrorRetryCondition = ""
			return nil
		}
		if !d.mix {
			// An image that cannot be used is checked again at boot, which
			// goes by the state.
			if len(d.unusable) == 0 {
				failRollbackClean(&d.status, d.action)
			}
			return failures
		}
		if try < rollbackTries {
			log.Warnf("rollBack: snapshot %s, attempt %d: %s", d.status.SnapshotID, try, strings.Join(failures, "; "))
			time.Sleep(rollbackRetryPause)
		}
	}
	if d.unusable == nil {
		d.unusable = make(map[string]string)
	}
	for _, volume := range d.volumes {
		if _, noted := d.unusable[volume.status.Key()]; !noted {
			d.unusable[volume.status.Key()] = fmt.Sprintf(
				"The rollback to snapshot %s did not get to all volumes of the app", d.status.SnapshotID)
		}
	}
	d.status.ErrorRetryCondition = rollbackRetryCondition
	return failures
}

// prepareRollback does on every volume what may fail of the rollback and
// changes none. It takes that back and returns what failed if it fails on
// one.
func prepareRollback(ctx *volumemgrContext, d *snapshotWork) string {
	for i, volume := range d.volumes {
		preparer, ok := snapshotVolumeHandler(ctx, &volume.status, nil).(rollbackPreparer)
		if !ok {
			continue
		}
		err := preparer.PrepareRollback(volume.meta)
		if err == nil {
			continue
		}
		d.noteUnusable(&volume.status, err)
		for _, prepared := range d.volumes[:i] {
			if preparer, ok := snapshotVolumeHandler(ctx, &prepared.status, nil).(rollbackPreparer); ok {
				preparer.CancelRollback(prepared.meta)
			}
		}
		return fmt.Sprintf("volume %s, %s", volume.status.VolumeID, err)
	}
	return ""
}

// runSnapshotAction does the action on one volume after the other and returns
// what failed.
func runSnapshotAction(ctx *volumemgrContext, d *snapshotWork, vm *layers.VM) []string {
	snapshotID := d.status.SnapshotID
	var failures []string
	for i, volume := range d.volumes {
		volumeID := volume.status.VolumeID.String()
		volumeHandler := snapshotVolumeHandler(ctx, &volume.status, vm)
		log.Noticef("snapshotWorker: %s snapshot %s for volume %s", d.action, snapshotID, volumeID)
		var err error
		switch d.action {
		case snapshotCreate:
			var snapshotMeta interface{}
			var timeCreated time.Time
			snapshotMeta, timeCreated, err = volumeHandler.CreateSnapshot(snapshotID)
			if err == nil {
				d.status.TimeCreated = timeCreated
			}
			// A handler that failed returns the meta of what it may have
			// left on the volume.
			if err == nil || (snapshotMeta != nil && snapshotMeta != "") {
				d.status.VolumeSnapshotMeta[volumeID] = snapshotMeta
			}
		case snapshotRollback:
			err = volumeHandler.RollbackToSnapshot(volume.meta)
		case snapshotDelete, snapshotFree:
			err = volumeHandler.DeleteSnapshot(volume.meta)
		case snapshotVerify:
			if verifier, ok := volumeHandler.(imageVerifier); ok {
				err = verifier.VerifyImage()
			}
		}
		// A command that failed on an image which then passed its check
		// says as much about the image as one that worked.
		var sound *diskmetrics.SoundImageError
		if err == nil || errors.As(err, &sound) {
			d.sound = append(d.sound, volume.status.Key())
		}
		if err == nil {
			log.Noticef("snapshotWorker: %s snapshot %s for volume %s done", d.action, snapshotID, volumeID)
			if d.action == snapshotDelete || d.action == snapshotFree {
				// Not every handler takes a second deletion.
				delete(d.status.VolumeSnapshotMeta, volumeID)
			}
			continue
		}
		d.noteUnusable(&volume.status, err)
		failure := fmt.Sprintf("volume %s, %s", volumeID, err)
		if d.action == snapshotRollback {
			// A handler that prepares the rollback has changed the volume
			// if what comes after that fails.
			_, prepared := volumeHandler.(rollbackPreparer)
			d.mix = d.mix || i > 0 || prepared
			if i > 0 {
				failure += fmt.Sprintf(" (%d of %d volumes are rolled back)", i, len(d.volumes))
			}
		}
		failures = append(failures, failure)
		if d.action != snapshotDelete && d.action != snapshotFree {
			break
		}
		// Go on: every volume that loses the snapshot frees space.
	}
	return failures
}

// removePartialSnapshot deletes what a failed creation left on the volumes:
// nothing is going to refer to it.
func removePartialSnapshot(ctx *volumemgrContext, d *snapshotWork, vm *layers.VM) {
	for _, volume := range d.volumes {
		volumeID := volume.status.VolumeID.String()
		meta, ok := d.status.VolumeSnapshotMeta[volumeID]
		if !ok {
			continue
		}
		if _, unusable := d.unusable[volume.status.Key()]; unusable {
			// Not the image to work on some more. The deletion of the
			// snapshot gets to it.
			continue
		}
		if err := snapshotVolumeHandler(ctx, &volume.status, vm).DeleteSnapshot(meta); err != nil {
			log.Errorf("removePartialSnapshot: snapshot %s stays on volume %s: %s",
				d.status.SnapshotID, volumeID, err)
			d.noteUnusable(&volume.status, err)
			// Stays known, so that the deletion of the snapshot tries again.
			continue
		}
		delete(d.status.VolumeSnapshotMeta, volumeID)
	}
}

// processSnapshotResult publishes the outcome of a snapshot action and takes
// up the snapshots that had to wait.
func processSnapshotResult(ctxPtr interface{}, res worker.WorkResult) error {
	ctx := ctxPtr.(*volumemgrContext)
	ctx.worker.Pop(res.Key)
	d := res.Description.(snapshotWork)
	snapshotID := d.status.SnapshotID
	delete(ctx.snapshotOpInFlight, d.appUUID)
	refreshVolumePaths(ctx, &d)
	destroyVolumesAfterSnapshot(ctx, snapshotID)
	applyVolumeErrors(ctx, &d)
	finishSnapshotAction(ctx, &d.status, d.action)
	noteGuestThaw(ctx, &d)
	// The config can have changed while the worker was busy.
	reconcileSnapshot(ctx, snapshotID)
	driveSnapshots(ctx)
	// See processVolumeWorkResult: this frees a slot in the shared pool.
	reevaluatePendingVolumes(ctx)
	reevaluatePendingContentTrees(ctx, types.VERIFIED)
	return nil
}

// finishSnapshotAction tells zedmanager how the action ended. An action that
// failed leaves the snapshot in its state, with the error. A deletion that
// worked takes the status away.
func finishSnapshotAction(ctx *volumemgrContext, status *types.VolumesSnapshotStatus, action snapshotAction) {
	log.Noticef("finishSnapshotAction(%s): %s done, error: %q", status.SnapshotID, action, status.Error)
	if action == snapshotVerify {
		// The error is the one of the action that failed before the reboot.
		status.Verifying = false
		_ = publishVolumesSnapshotStatus(ctx, status)
		return
	}
	if status.HasError() {
		_ = publishVolumesSnapshotStatus(ctx, status)
		return
	}
	if action == snapshotDelete {
		_ = unpublishVolumesSnapshotStatus(ctx, status)
		return
	}
	previous := status.State
	status.State = types.VolumesSnapshotStateCreated
	if err := publishVolumesSnapshotStatus(ctx, status); err != nil && action == snapshotCreate {
		// It would be gone after a reboot, with its data left on the volumes.
		status.State = previous
		snapshotError(status, "Failed to save the record of snapshot %s, %s", status.SnapshotID, err)
		_ = publishVolumesSnapshotStatus(ctx, status)
	}
}

// applyVolumeErrors puts an error on the volumes whose image could not be
// repaired or checked, which keeps their app from starting, and takes it off
// those that passed the check. The error of the snapshot names the volumes of
// the snapshot that have such an error: the volumes are published apart from
// the snapshot, and zedmanager has to wait for them.
func applyVolumeErrors(ctx *volumemgrContext, d *snapshotWork) {
	for _, key := range d.sound {
		vs := ctx.LookupVolumeStatus(key)
		if vs == nil || !vs.IsErrorSource(types.VolumesSnapshotStatus{}) {
			continue
		}
		log.Noticef("applyVolumeErrors: volume %s can be used again", key)
		vs.ClearErrorWithSource()
		publishVolumeStatus(ctx, vs)
		updateVolumeRefStatus(ctx, vs)
		forgetVolumeError(ctx, d.status.SnapshotID, key)
	}
	for key, errStr := range d.unusable {
		vs := ctx.LookupVolumeStatus(key)
		if vs == nil {
			continue
		}
		log.Errorf("applyVolumeErrors: %s", errStr)
		vs.SetErrorWithSource(errStr, types.VolumesSnapshotStatus{}, time.Now())
		publishVolumeStatus(ctx, vs)
		updateVolumeRefStatus(ctx, vs)
	}
	if !d.status.HasError() {
		return
	}
	// That includes the volumes that this action did not get to.
	var keys []string
	for _, volume := range d.volumes {
		vs := ctx.LookupVolumeStatus(volume.status.Key())
		if vs != nil && vs.IsErrorSource(types.VolumesSnapshotStatus{}) {
			keys = append(keys, vs.Key())
		}
	}
	sort.Strings(keys)
	d.status.ErrorEntities = nil
	for _, key := range keys {
		d.status.ErrorEntities = append(d.status.ErrorEntities,
			&types.ErrorEntity{EntityType: types.ErrorEntityVolume, EntityID: key})
	}
}

// forgetVolumeError removes the volume from the errors of the other
// snapshots: zedmanager would wait for an error that is gone.
func forgetVolumeError(ctx *volumemgrContext, exceptSnapshotID string, volumeKey string) {
	for _, st := range ctx.pubVolumesSnapStatus.GetAll() {
		status := st.(types.VolumesSnapshotStatus)
		if status.SnapshotID == exceptSnapshotID {
			continue
		}
		var kept []*types.ErrorEntity
		for _, entity := range status.ErrorEntities {
			if entity.EntityType != types.ErrorEntityVolume || entity.EntityID != volumeKey {
				kept = append(kept, entity)
			}
		}
		if len(kept) != len(status.ErrorEntities) {
			status.ErrorEntities = kept
			_ = publishVolumesSnapshotStatus(ctx, &status)
		}
	}
}

// driveSnapshots takes up the snapshots that wait for another one of their
// app, for a free worker or for their volumes.
func driveSnapshots(ctx *volumemgrContext) {
	var waiting []string
	for snapshotID := range ctx.snapshotsWaiting {
		waiting = append(waiting, snapshotID)
	}
	sort.Strings(waiting)
	for _, snapshotID := range waiting {
		reconcileSnapshot(ctx, snapshotID)
	}
}

func snapshotInFlight(ctx *volumemgrContext, snapshotID string) bool {
	for _, inFlight := range ctx.snapshotOpInFlight {
		if inFlight == snapshotID {
			return true
		}
	}
	return false
}

func handleVolumesSnapshotConfigCreate(ctxArg interface{}, key string, _ interface{}) {
	ctx := ctxArg.(*volumemgrContext)
	log.Noticef("handleVolumesSnapshotConfigCreate(%s)", key)
	reconcileSnapshot(ctx, key)
}

func handleVolumesSnapshotConfigModify(ctxArg interface{}, key string, _, _ interface{}) {
	ctx := ctxArg.(*volumemgrContext)
	log.Noticef("handleVolumesSnapshotConfigModify(%s)", key)
	reconcileSnapshot(ctx, key)
}

func handleVolumesSnapshotConfigDelete(ctxArg interface{}, key string, _ interface{}) {
	ctx := ctxArg.(*volumemgrContext)
	log.Noticef("handleVolumesSnapshotConfigDelete(%s)", key)
	reconcileSnapshot(ctx, key)
}

// handleVolumesSnapshotConfigRestarted is how zedmanager says that it has
// published a config for every snapshot it wants to keep. A snapshot without
// one is to be deleted from here on.
func handleVolumesSnapshotConfigRestarted(ctxArg interface{}, restartCounter int) {
	ctx := ctxArg.(*volumemgrContext)
	log.Noticef("handleVolumesSnapshotConfigRestarted(%d)", restartCounter)
	if restartCounter == 0 || ctx.snapshotConfigsComplete {
		return
	}
	ctx.snapshotConfigsComplete = true
	var snapshotIDs []string
	for snapshotID := range ctx.pubVolumesSnapStatus.GetAll() {
		snapshotIDs = append(snapshotIDs, snapshotID)
	}
	sort.Strings(snapshotIDs)
	for _, snapshotID := range snapshotIDs {
		reconcileSnapshot(ctx, snapshotID)
	}
}

func lookupVolumesSnapshotConfig(ctx *volumemgrContext, key string) *types.VolumesSnapshotConfig {
	c, _ := ctx.subVolumesSnapConfig.Get(key)
	if c == nil {
		return nil
	}
	config := c.(types.VolumesSnapshotConfig)
	return &config
}

// publishVolumesSnapshotStatus saves the status as the record of the
// snapshot, which is what is known of it after a reboot, and publishes it.
// zedmanager acts on what is published, so a status that could not be saved
// is published only if it tells of an error.
func publishVolumesSnapshotStatus(ctx *volumemgrContext, status *types.VolumesSnapshotStatus) error {
	key := status.Key()
	log.Functionf("publishVolumesSnapshotStatus(%s)", key)
	err := saveVolumesSnapshotStatus(key, status)
	if err != nil {
		log.Errorf("publishVolumesSnapshotStatus(%s): no record: %s", key, err)
		if !status.HasError() {
			return err
		}
	}
	_ = ctx.pubVolumesSnapStatus.Publish(key, *status)
	return err
}

// unpublishVolumesSnapshotStatus takes away the status of a snapshot that is
// gone, and its record. If the record stays, so does the status: the snapshot
// would be back after a reboot.
func unpublishVolumesSnapshotStatus(ctx *volumemgrContext, status *types.VolumesSnapshotStatus) error {
	key := status.Key()
	log.Functionf("unpublishVolumesSnapshotStatus(%s)", key)
	if err := removeVolumesSnapshotStatus(key); err != nil {
		status.State = types.VolumesSnapshotStateDeleting
		snapshotError(status, "Failed to remove the record of snapshot %s, %s", key, err)
		_ = publishVolumesSnapshotStatus(ctx, status)
		return err
	}
	pub := ctx.pubVolumesSnapStatus
	pub.Unpublish(key)
	return nil
}

func lookupVolumesSnapshotStatus(ctx *volumemgrContext, key string) *types.VolumesSnapshotStatus {
	st, _ := ctx.pubVolumesSnapStatus.Get(key)
	if st == nil {
		return nil
	}
	status := st.(types.VolumesSnapshotStatus)
	return &status
}
