// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package zedmanager

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	zconfig "github.com/lf-edge/eve-api/go/config"
	"github.com/lf-edge/eve/pkg/pillar/layers"
	"github.com/lf-edge/eve/pkg/pillar/types"
	"github.com/lf-edge/eve/pkg/pillar/utils"
	"github.com/lf-edge/eve/pkg/pillar/utils/persist"
	uuid "github.com/satori/go.uuid"
)

// What zedmanager knows about the snapshots of an app is not kept in lists of
// its own. It follows from three things:
//   - the app config, which lists the snapshots the controller wants,
//   - the VolumesSnapshotStatus of volumemgr, which says what exists and what
//     volumemgr does with it,
//   - the VolumesSnapshotConfig, with which zedmanager tells volumemgr that a
//     snapshot is to exist.
//
// A snapshot that is listed and has no status is still to be created, and is
// by publishing its config, see takeSnapshots. One that has a status and is
// not listed is to be deleted, and is by taking its config away, see
// triggerSnapshotDeletion. Both are looked for in every pass over the app.

// Variables so that tests can do without /persist.
var (
	loadSnapshotRecord    = deserializeSnapshotInstanceStatus
	saveSnapshotRecord    = serializeSnapshotInstanceStatus
	saveSnapshotAppConfig = serializeAppInstanceConfigToSnapshot
	loadSnapshotAppConfig = func(snapshotID string) *types.AppInstanceConfig {
		if _, err := os.Stat(types.GetSnapshotAppInstanceConfigFile(snapshotID)); err != nil {
			return nil
		}
		return deserializeAppInstanceConfigFromSnapshot(snapshotID)
	}
	loadVolumesSnapshot = func(snapshotID string) (*types.VolumesSnapshotStatus, error) {
		var st types.VolumesSnapshotStatus
		dir := types.GetSnapshotDir(snapshotID)
		created := filepath.Join(dir, types.SnapshotVolumesSnapshotStatusFilename)
		creating := filepath.Join(dir, types.SnapshotVolumesSnapshotCreatingFilename)
		err := utils.DeserializeToStruct(created, &st)
		if errors.Is(err, os.ErrNotExist) {
			err = utils.DeserializeToStruct(creating, &st)
		}
		if errors.Is(err, os.ErrNotExist) {
			// Volumemgr can move the record while it is read. When a
			// snapshot gets created, it writes the first file and then
			// removes the second. So one of them is always there, but both
			// can be missed: the first is looked for before it is written,
			// and the second after it is removed. The first is there by
			// then, and it stays.
			err = utils.DeserializeToStruct(created, &st)
		}
		return &st, err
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

// snapshotsFromRecords returns the snapshots of the app as the records on
// disk have them: that of zedmanager for a snapshot that was created, and
// that of volumemgr, which also tells of an action that failed.
func snapshotsFromRecords(appUUID uuid.UUID) []types.SnapshotInstanceStatus {
	var snapshots []types.SnapshotInstanceStatus
	for _, snapshotID := range listSnapshotRecords() {
		st, stErr := loadVolumesSnapshot(snapshotID)
		record, err := loadSnapshotRecord(snapshotID)
		switch {
		case err == nil && record.AppInstanceID == appUUID:
		case err != nil && stErr == nil && st.AppUUID == appUUID && st.HasError():
			record = &types.SnapshotInstanceStatus{
				Snapshot:      types.SnapshotDesc{SnapshotID: snapshotID},
				AppInstanceID: appUUID,
			}
		default:
			continue
		}
		if stErr == nil && st.HasError() {
			record.Error = st.ErrorDescription
		}
		snapshots = append(snapshots, *record)
	}
	return snapshots
}

// snapshotStatuses returns what volumemgr reports for the snapshots of the
// app, by snapshot ID.
func snapshotStatuses(ctx *zedmanagerContext, appUUID uuid.UUID) map[string]types.VolumesSnapshotStatus {
	statuses := make(map[string]types.VolumesSnapshotStatus)
	for id, st := range ctx.subVolumesSnapStatus.GetAll() {
		status := st.(types.VolumesSnapshotStatus)
		if status.AppUUID == appUUID {
			statuses[id] = status
		}
	}
	return statuses
}

// snapshotConfig returns the config that zedmanager has published for the
// snapshot, if any.
func snapshotConfig(ctx *zedmanagerContext, snapshotID string) *types.VolumesSnapshotConfig {
	c, _ := ctx.pubVolumesSnapConfig.Get(snapshotID)
	if c == nil {
		return nil
	}
	config := c.(types.VolumesSnapshotConfig)
	return &config
}

// snapshotConfigsOfApp returns the configs that zedmanager has published for
// the snapshots of the app.
func snapshotConfigsOfApp(ctx *zedmanagerContext, appUUID uuid.UUID) []types.VolumesSnapshotConfig {
	var configs []types.VolumesSnapshotConfig
	for _, c := range ctx.pubVolumesSnapConfig.GetAll() {
		if config := c.(types.VolumesSnapshotConfig); config.AppUUID == appUUID {
			configs = append(configs, config)
		}
	}
	sort.Slice(configs, func(i, j int) bool { return configs[i].SnapshotID < configs[j].SnapshotID })
	return configs
}

// tooManySnapshots tells if the config lists more snapshots than its limit
// allows. Such a config is invalid: nothing is created or deleted for it.
func tooManySnapshots(config types.AppInstanceConfig) bool {
	return len(config.Snapshot.Snapshots) > int(config.Snapshot.MaxSnapshots)
}

// pendingSnapshots returns the snapshots that the config lists and that
// volumemgr knows nothing of. Until volumemgr has told which snapshots exist,
// none is taken for missing.
func pendingSnapshots(ctx *zedmanagerContext, config types.AppInstanceConfig) []types.SnapshotDesc {
	if !ctx.snapshotsRestored || tooManySnapshots(config) {
		return nil
	}
	statuses := snapshotStatuses(ctx, config.UUIDandVersion.UUID)
	var pending []types.SnapshotDesc
	for _, snap := range config.Snapshot.Snapshots {
		if _, ok := statuses[snap.SnapshotID]; !ok {
			pending = append(pending, snap)
		}
	}
	return pending
}

// snapshotsToTake returns the pending snapshots that volumemgr was not asked
// for yet.
func snapshotsToTake(ctx *zedmanagerContext, config types.AppInstanceConfig) []types.SnapshotDesc {
	var toTake []types.SnapshotDesc
	for _, snap := range pendingSnapshots(ctx, config) {
		if snapshotConfig(ctx, snap.SnapshotID) == nil {
			toTake = append(toTake, snap)
		}
	}
	return toTake
}

// snapshotInLayers tells if the snapshot is kept in layers on top of the
// volumes, which QEMU can merge away while the app runs. A snapshot inside
// the images, or of another kind of volume, is not.
func snapshotInLayers(st types.VolumesSnapshotStatus) bool {
	for _, meta := range st.VolumeSnapshotMeta {
		if file, ok := meta.(string); !ok || !filepath.IsAbs(file) {
			return false
		}
	}
	return len(st.VolumeSnapshotMeta) > 0
}

// liveSnapshots tells if a snapshot of the app can be taken and deleted
// while the app runs: every volume is a file with a layer directory.
func liveSnapshots(status *types.AppInstanceStatus) bool {
	for _, vrs := range status.VolumeRefStatusList {
		if vrs.ActiveFileLocation == "" || layers.Top(vrs.ActiveFileLocation) == vrs.ActiveFileLocation {
			return false
		}
	}
	return len(status.VolumeRefStatusList) > 0
}

// snapshotsToDelete returns the snapshots that volumemgr has and that have
// to go: those the config does not list.
// A config that was saved before a snapshot was created does not list it. So
// a snapshot is only deleted once the controller sent a config.
// None goes before every listed snapshot is created: with a limit of one,
// the snapshot that goes is the only one the app has until then. Of an app
// that runs, only a snapshot in layers goes.
func snapshotsToDelete(ctx *zedmanagerContext, config types.AppInstanceConfig, running bool) []string {
	if !ctx.snapshotsRestored || !ctx.configFromController || tooManySnapshots(config) {
		return nil
	}
	statuses := snapshotStatuses(ctx, config.UUIDandVersion.UUID)
	for _, snap := range config.Snapshot.Snapshots {
		if st, ok := statuses[snap.SnapshotID]; !ok || st.State != types.VolumesSnapshotStateCreated {
			return nil
		}
	}
	var toDelete []string
	for id, st := range statuses {
		if st.State == types.VolumesSnapshotStateDeleting || isSnapshotPresentInConfig(config, id) {
			continue
		}
		// One that is on no volume, as its volumes are gone, can go at any
		// time.
		if running && len(st.VolumeSnapshotMeta) > 0 && !snapshotInLayers(st) {
			continue
		}
		toDelete = append(toDelete, id)
	}
	sort.Strings(toDelete)
	return toDelete
}

func isSnapshotPresentInConfig(config types.AppInstanceConfig, id string) bool {
	for _, snapDesc := range config.Snapshot.Snapshots {
		if snapDesc.SnapshotID == id {
			return true
		}
	}
	return false
}

// updateSnapshotsInAIStatus takes in a config that may list other snapshots.
func updateSnapshotsInAIStatus(ctx *zedmanagerContext, status *types.AppInstanceStatus,
	config types.AppInstanceConfig) {
	snapState := &status.SnapStatus
	snapState.MaxSnapshots = config.Snapshot.MaxSnapshots
	if tooManySnapshots(config) {
		errDesc := types.ErrorDescription{}
		errDesc.Error = fmt.Sprintf("Too many snapshots requested, none is created or deleted. Max allowed: %d",
			snapState.MaxSnapshots)
		log.Warnf("updateSnapshotsInAIStatus: %s", errDesc.Error)
		errDesc.ErrorTime = time.Now()
		errDesc.ErrorSeverity = types.ErrorSeverityWarning
		status.ErrorDescription = errDesc
	}
	refreshSnapshots(ctx, status)
}

// refreshSnapshots rebuilds the list of the snapshots of the app, which is
// what the controller is told, from what volumemgr reports. A snapshot that
// is still being created is not in it. One whose creation, rollback or
// deletion failed is, with the error.
// The controller takes a snapshot that is not reported for deleted. So until
// volumemgr has told which snapshots exist, the list comes from the records
// on disk.
func refreshSnapshots(ctx *zedmanagerContext, status *types.AppInstanceStatus) {
	if !ctx.snapshotsRestored {
		status.SnapStatus.Snapshots = snapshotsFromRecords(status.UUIDandVersion.UUID)
		return
	}
	statuses := snapshotStatuses(ctx, status.UUIDandVersion.UUID)
	ids := make([]string, 0, len(statuses))
	for id, st := range statuses {
		if st.State != types.VolumesSnapshotStateCreating || st.HasError() {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	var snapshots []types.SnapshotInstanceStatus
	for _, id := range ids {
		st := statuses[id]
		snap := snapshotRecord(ctx, status, id)
		snap.TimeCreated = st.TimeCreated
		snap.Error = types.ErrorDescription{}
		if st.HasError() {
			snap.Error = st.ErrorDescription
		}
		snapshots = append(snapshots, snap)
	}
	status.SnapStatus.Snapshots = snapshots
}

// snapshotRecord returns what zedmanager knows of the snapshot by itself: from
// the record it saved when the snapshot was created, or else from its config.
func snapshotRecord(ctx *zedmanagerContext, status *types.AppInstanceStatus, snapshotID string) types.SnapshotInstanceStatus {
	if record, err := loadSnapshotRecord(snapshotID); err == nil {
		return *record
	}
	snap := types.SnapshotInstanceStatus{
		Snapshot:      types.SnapshotDesc{SnapshotID: snapshotID},
		AppInstanceID: status.UUIDandVersion.UUID,
	}
	if config := snapshotConfig(ctx, snapshotID); config != nil {
		snap.Snapshot.SnapshotType = config.SnapshotType
		snap.ConfigVersion = config.ConfigVersion
	}
	return snap
}

// lookupSnapshot returns the snapshot from the list that refreshSnapshots
// built.
func lookupSnapshot(status *types.AppInstanceStatus, id string) *types.SnapshotInstanceStatus {
	for i, snap := range status.SnapStatus.Snapshots {
		if snap.Snapshot.SnapshotID == id {
			return &status.SnapStatus.Snapshots[i]
		}
	}
	return nil
}

// keepSnapshotRecord saves what zedmanager knows of a snapshot that was
// created, which is what tells of its type and config version after a reboot.
// An older version takes every record for a snapshot that exists, so there is
// none before that.
func keepSnapshotRecord(ctx *zedmanagerContext, created types.VolumesSnapshotStatus) error {
	config := snapshotConfig(ctx, created.SnapshotID)
	if config == nil || uuid.Equal(config.ConfigVersion.UUID, uuid.Nil) {
		return nil
	}
	if _, err := loadSnapshotRecord(created.SnapshotID); err == nil {
		return nil
	}
	return saveSnapshotRecord(&types.SnapshotInstanceStatus{
		Snapshot: types.SnapshotDesc{
			SnapshotID:   created.SnapshotID,
			SnapshotType: config.SnapshotType,
		},
		Reported:      true,
		TimeTriggered: created.TimeCreated,
		TimeCreated:   created.TimeCreated,
		AppInstanceID: created.AppUUID,
		ConfigVersion: config.ConfigVersion,
	})
}

// restoreSnapshotConfigs publishes a config for every snapshot that volumemgr
// has restored after a boot, whether its app is known yet or not: volumemgr
// deletes a snapshot that has none. A snapshot that is to go loses its config
// when its app is down, see triggerSnapshotDeletion. One that is being deleted
// has none.
func restoreSnapshotConfigs(ctx *zedmanagerContext) {
	for id, s := range ctx.subVolumesSnapStatus.GetAll() {
		st := s.(types.VolumesSnapshotStatus)
		if st.State == types.VolumesSnapshotStateDeleting || snapshotConfig(ctx, id) != nil {
			continue
		}
		config := types.VolumesSnapshotConfig{
			SnapshotID:    id,
			AppUUID:       st.AppUUID,
			RollbackCount: st.RollbackCount,
		}
		for volumeID := range st.VolumeSnapshotMeta {
			if parsed, err := uuid.FromString(volumeID); err == nil {
				config.VolumeIDs = append(config.VolumeIDs, parsed)
			}
		}
		sort.Slice(config.VolumeIDs, func(i, j int) bool {
			return config.VolumeIDs[i].String() < config.VolumeIDs[j].String()
		})
		if record, err := loadSnapshotRecord(id); err == nil {
			config.SnapshotType = record.Snapshot.SnapshotType
			config.ConfigVersion = record.ConfigVersion
		}
		publishVolumesSnapshotConfig(ctx, &config)
		if appConfig := lookupAppInstanceConfig(ctx, st.AppUUID.String(), false); appConfig != nil {
			askForRollbackLeftOver(ctx, *appConfig)
		}
	}
}

// rollbackLeftOver tells if the config asks for a rollback that volumemgr
// has not taken up, which is the case after a reboot that came in between.
// The status of the snapshot has the counter of the last rollback to it.
func rollbackLeftOver(ctx *zedmanagerContext, config types.AppInstanceConfig) bool {
	snapshotID := config.Snapshot.ActiveSnapshot
	if snapshotID == "" || !isSnapshotPresentInConfig(config, snapshotID) {
		return false
	}
	st, ok := snapshotStatuses(ctx, config.UUIDandVersion.UUID)[snapshotID]
	if !ok || !st.RollbackCountKnown || !rollbackPossible(st) {
		// The record of an older version does not tell. Its counter can
		// be of a rollback that was done long ago.
		return false
	}
	return int(config.Snapshot.RollbackCmd.Counter) > st.RollbackCount
}

// askForRollbackLeftOver hands such a rollback to volumemgr. The app is down:
// it is only called before the app is started for the first time.
func askForRollbackLeftOver(ctx *zedmanagerContext, config types.AppInstanceConfig) {
	if !rollbackLeftOver(ctx, config) {
		return
	}
	request := snapshotConfig(ctx, config.Snapshot.ActiveSnapshot)
	if request == nil {
		return
	}
	log.Noticef("askForRollbackLeftOver(%s): rollback %d to snapshot %s was not done before the reboot",
		config.Key(), config.Snapshot.RollbackCmd.Counter, request.SnapshotID)
	request.RollbackCount = int(config.Snapshot.RollbackCmd.Counter)
	publishVolumesSnapshotConfig(ctx, request)
}

// rollbackPossible tells if the snapshot is one that can be rolled back to:
// one that all volumes have. A rollback to it may have failed before.
func rollbackPossible(st types.VolumesSnapshotStatus) bool {
	return st.State == types.VolumesSnapshotStateCreated ||
		st.State == types.VolumesSnapshotStateRollingBack
}

// rollbackAnswered tells if volumemgr is through with the rollback that
// zedmanager asked for. The error of the status tells how it went.
func rollbackAnswered(ctx *zedmanagerContext, st types.VolumesSnapshotStatus) bool {
	request := snapshotConfig(ctx, st.SnapshotID)
	return request != nil && st.RollbackCount >= request.RollbackCount && !st.Busy()
}

// keepConfigForNewSnapshots saves the config from before a change with the
// snapshots that the change lists: its volumes are the ones they are taken
// of, and a rollback to them restores it. It is only known now.
func keepConfigForNewSnapshots(oldConfig, config types.AppInstanceConfig) {
	for _, snap := range config.Snapshot.Snapshots {
		if isSnapshotPresentInConfig(oldConfig, snap.SnapshotID) || loadSnapshotAppConfig(snap.SnapshotID) != nil {
			continue
		}
		if err := saveSnapshotAppConfig(oldConfig, snap.SnapshotID); err != nil {
			// takeSnapshots keeps the config that the app has by then.
			log.Errorf("keepConfigForNewSnapshots(%s): snapshot %s: %s", config.Key(), snap.SnapshotID, err)
		}
	}
}

// snapshotWaitsForUpdateTest tells if a snapshot of the app is wanted that
// is not taken yet because an update of EVE is on trial: the EVE that the
// device falls back to may not know what to do with it. A restart or a purge
// of the app waits with it, as it would change what the snapshot is to keep.
func snapshotWaitsForUpdateTest(ctx *zedmanagerContext, config types.AppInstanceConfig) bool {
	return !ctx.updateTestOver && len(snapshotsToTake(ctx, config)) > 0
}

// takeSnapshots asks volumemgr for the snapshots that the config lists and
// that volumemgr knows nothing of, if they can be taken now. That follows
// from the state of the app alone, so nothing of it is lost with a reboot:
//   - one that is to be taken at once is, if the domain is down or if QEMU
//     can do it while the app runs. Else the app is brought down for it, as
//     for a purge. Not if a volume of the app cannot have a snapshot: it is
//     asked for at once then, and volumemgr tells why it fails.
//   - one that comes with an update of the app is when the domain is down,
//     which the restart or the purge of the update sees to.
//
// A rollback to a snapshot restores the app config that is saved with it,
// which is the current one if none is. Nothing is done for a snapshot
// without it, and the app tells why.
//
// Returns true if it asked for one. The app then waits for volumemgr.
func takeSnapshots(ctx *zedmanagerContext, config types.AppInstanceConfig, status *types.AppInstanceStatus,
	domainDown bool) bool {
	if !ctx.updateTestOver {
		return false
	}
	goingDown := status.RestartInprogress == types.BringDown ||
		(status.PurgeInprogress != types.NotInprogress && status.PurgeInprogress != types.BringUp)
	live := status.Activated && !goingDown && liveSnapshots(status)
	refused := !snapshotPossible(status)
	asked, unsaved := false, false
	for _, snap := range snapshotsToTake(ctx, config) {
		immediate := snap.SnapshotType == types.SnapshotTypeImmediate
		if !immediate && snap.SnapshotType != types.SnapshotTypeAppUpdate {
			continue
		}
		kept := loadSnapshotAppConfig(snap.SnapshotID)
		if kept == nil {
			if err := saveSnapshotAppConfig(config, snap.SnapshotID); err != nil {
				unsaved = true
				warnOfUnsavedSnapshotConfig(ctx, status, snap.SnapshotID, err)
				continue
			}
			kept = &config
		}
		switch {
		case domainDown || (immediate && (live || refused)):
			asked = askForSnapshot(ctx, config, *kept, snap) || asked
		case immediate && !goingDown:
			log.Noticef("takeSnapshots(%s): bringing the app down for snapshot %s", status.Key(), snap.SnapshotID)
			status.PurgeInprogress = types.DownloadAndVerify
			status.PurgeStartedAt = time.Now()
			publishAppInstanceStatus(ctx, status)
			goingDown = true
		}
	}
	if !unsaved && status.IsErrorSource(types.VolumesSnapshotConfig{}) {
		status.ClearErrorWithSource()
		publishAppInstanceStatus(ctx, status)
	}
	return asked
}

// warnOfUnsavedSnapshotConfig puts on the app why a snapshot is not taken.
// Another error of the app stays.
func warnOfUnsavedSnapshotConfig(ctx *zedmanagerContext, status *types.AppInstanceStatus, snapshotID string,
	err error) {
	errDesc := types.ErrorDescription{
		Error:         fmt.Sprintf("Snapshot %s is not taken: failed to save the config of the app, %s", snapshotID, err),
		ErrorTime:     time.Now(),
		ErrorSeverity: types.ErrorSeverityWarning,
	}
	if status.Error == errDesc.Error {
		return
	}
	log.Errorf("takeSnapshots(%s): %s", status.Key(), errDesc.Error)
	if status.HasError() && !status.IsErrorSource(types.VolumesSnapshotConfig{}) {
		return
	}
	status.SetErrorWithSourceAndDescription(errDesc, types.VolumesSnapshotConfig{})
	publishAppInstanceStatus(ctx, status)
}

// askForSnapshot publishes the config of the snapshot, which is how volumemgr
// is asked to take it, of the volumes of the app config that is kept with
// the snapshot. Returns false if the snapshot has to wait: volumemgr fails a
// snapshot of a volume that it has yet to create.
func askForSnapshot(ctx *zedmanagerContext, config, kept types.AppInstanceConfig, snap types.SnapshotDesc) bool {
	request := types.VolumesSnapshotConfig{
		SnapshotID:    snap.SnapshotID,
		AppUUID:       config.UUIDandVersion.UUID,
		SnapshotType:  snap.SnapshotType,
		ConfigVersion: kept.UUIDandVersion,
	}
	for _, vrc := range kept.VolumeRefConfigList {
		vrs := lookupVolumeRefStatus(ctx, vrc.Key())
		// A volume that the app no longer has is not waited for.
		if (vrs == nil && hasVolume(config, vrc)) ||
			(vrs != nil && vrs.State < types.CREATED_VOLUME && !vrs.HasError()) {
			log.Functionf("askForSnapshot(%s): snapshot %s waits for volume %s",
				config.Key(), snap.SnapshotID, vrc.VolumeID)
			return false
		}
		request.VolumeIDs = append(request.VolumeIDs, vrc.VolumeID)
	}
	log.Noticef("askForSnapshot(%s): snapshot %s", config.Key(), snap.SnapshotID)
	publishVolumesSnapshotConfig(ctx, &request)
	return true
}

func hasVolume(config types.AppInstanceConfig, volume types.VolumeRefConfig) bool {
	for _, vrc := range config.VolumeRefConfigList {
		if vrc.Key() == volume.Key() {
			return true
		}
	}
	return false
}

// persistType is a variable so that tests can choose.
var persistType = persist.ReadPersistType

// snapshotPossible tells if every volume of the app can have a snapshot: an
// image that gets layers, or a zvol. A container and an ISO image cannot,
// and neither can an image of another format on a filesystem.
func snapshotPossible(status *types.AppInstanceStatus) bool {
	for _, vrs := range status.VolumeRefStatusList {
		switch vrs.ContentFormat {
		case zconfig.Format_RAW, zconfig.Format_QCOW2:
		case zconfig.Format_CONTAINER, zconfig.Format_ISO:
			return false
		default:
			if persistType() != types.PersistZFS {
				return false
			}
		}
	}
	return true
}

// deleteSnapshotsNow tells if snapshots that the config no longer lists can
// be deleted now: the app is down, or QEMU can do it while the app runs. An
// app that is about to be restarted is restarted first: the merge would keep
// its guest waiting, which may have frozen filesystems.
func deleteSnapshotsNow(status *types.AppInstanceStatus, domainDown bool) bool {
	return domainDown || liveSnapshots(status) && status.RestartInprogress == types.NotInprogress
}

// triggerSnapshotDeletion takes away the config of the snapshots that have
// to go, which is how volumemgr is asked to delete them. A deletion that
// failed is tried again by volumemgr.
func triggerSnapshotDeletion(ctx *zedmanagerContext, config types.AppInstanceConfig, running bool) {
	for _, snapshotID := range snapshotsToDelete(ctx, config, running) {
		if request := snapshotConfig(ctx, snapshotID); request != nil {
			log.Noticef("Deleting snapshot %s", snapshotID)
			unpublishVolumesSnapshotConfig(ctx, request)
		}
	}
}

// snapshotOpInProgress reports whether the app has to stay down for a
// snapshot: QEMU and qemu-img cannot open the same disk image at once.
// That is the case
//   - until volumemgr has told which snapshots exist after a boot,
//   - while volumemgr has not taken up what the configs ask for: a snapshot
//     to create, to roll back to or to delete,
//   - while volumemgr works on a snapshot, which is a state other than
//     Created without an error,
//   - until zedmanager has the error of every volume that the error of a
//     snapshot names.
func snapshotOpInProgress(ctx *zedmanagerContext, appUUID uuid.UUID) bool {
	if !ctx.snapshotsRestored {
		return true
	}
	statuses := snapshotStatuses(ctx, appUUID)
	for id, c := range ctx.pubVolumesSnapConfig.GetAll() {
		request := c.(types.VolumesSnapshotConfig)
		if request.AppUUID != appUUID {
			continue
		}
		st, known := statuses[id]
		if !known {
			return true
		}
		if request.RollbackCount > st.RollbackCount && rollbackPossible(st) {
			return true
		}
	}
	for id, st := range statuses {
		if st.Busy() {
			return true
		}
		if st.State != types.VolumesSnapshotStateDeleting && snapshotConfig(ctx, id) == nil {
			return true
		}
		// The error of a volume comes in the VolumeRefStatus, which can
		// arrive after this status.
		for _, entity := range st.ErrorEntities {
			if entity.EntityType != types.ErrorEntityVolume {
				continue
			}
			vrs := lookupVolumeRefStatus(ctx, entity.EntityID+"#"+appUUID.String())
			if vrs != nil && !vrs.HasError() {
				return true
			}
		}
	}
	return false
}
