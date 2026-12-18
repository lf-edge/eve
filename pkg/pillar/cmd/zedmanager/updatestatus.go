// Copyright (c) 2017-2018 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package zedmanager

import (
	"fmt"
	"slices"
	"time"

	uuid "github.com/satori/go.uuid"

	"github.com/google/go-cmp/cmp"
	"github.com/lf-edge/eve/pkg/pillar/types"
)

// Update this AppInstanceStatus generate config updates to
// the microservices
func updateAIStatusUUID(ctx *zedmanagerContext, uuidStr string) {

	log.Functionf("updateAIStatusUUID(%s)", uuidStr)
	status := lookupAppInstanceStatus(ctx, uuidStr)
	if status == nil {
		log.Functionf("updateAIStatusUUID for %s: Missing AppInstanceStatus",
			uuidStr)
		return
	}
	config := lookupAppInstanceConfig(ctx, uuidStr, true)
	if config == nil || (status.PurgeInprogress == types.BringDown) {
		removeAIStatus(ctx, status)
		return
	}
	changed := doUpdate(ctx, *config, status)
	if changed {
		log.Functionf("updateAIStatusUUID status change %d for %s",
			status.State, uuidStr)
		publishAppInstanceStatus(ctx, status)
		publishAppInstanceSummary(ctx)
	}
}

// Activate this AppInstanceStatus generate config updates to
// the microservices
func activateAIStatusUUID(ctx *zedmanagerContext, uuidStr string) {

	log.Functionf("activateAIStatusUUID(%s)", uuidStr)
	status := lookupAppInstanceStatus(ctx, uuidStr)
	if status == nil {
		log.Functionf("activateAIStatusUUID for %s: Missing AppInstanceStatus",
			uuidStr)
		return
	}
	config := lookupAppInstanceConfig(ctx, uuidStr, true)
	if config == nil || (status.PurgeInprogress == types.BringDown) {
		removeAIStatus(ctx, status)
		return
	}
	doActivate(ctx, uuidStr, *config, status)

	log.Functionf("activateAIStatusUUID status %d for %s",
		status.State, uuidStr)
	publishAppInstanceStatus(ctx, status)
	publishAppInstanceSummary(ctx)

}

// Remove this AppInstanceStatus and generate config removes for
// the microservices
func removeAIStatusUUID(ctx *zedmanagerContext, uuidStr string) {

	log.Functionf("removeAIStatusUUID(%s)", uuidStr)
	status := lookupAppInstanceStatus(ctx, uuidStr)
	if status == nil {
		log.Functionf("removeAIStatusUUID for %s: Missing AppInstanceStatus",
			uuidStr)
		return
	}
	removeAIStatus(ctx, status)
}

func removeAIStatus(ctx *zedmanagerContext, status *types.AppInstanceStatus) {
	uuidStr := status.Key()
	uninstall := (status.PurgeInprogress != types.BringDown)

	domainStatus := lookupDomainStatus(ctx, uuidStr)
	// The VM has been just shutdown in a result of the purge&update command coming from the controller.
	if !uninstall && domainStatus != nil && !domainStatus.Activated {
		// We should do it before the doRemove is called, so that all the volumes are still available.
		if status.SnapStatus.SnapshotTakenType != types.NoSnapshotTake && len(status.SnapStatus.PreparedVolumesSnapshotConfigs) > 0 {
			// Check whether there are snapshots to be deleted first (not to exceed the maximum number of snapshots).
			if config := lookupAppInstanceConfig(ctx, uuidStr, true); config != nil {
				triggerSnapshotDeletion(ctx, *config)
			}
			triggerSnapshots(ctx, status)
		}
	}

	if !uninstall && snapshotOpInProgress(ctx, status.UUIDandVersion.UUID) {
		log.Noticef("removeAIStatus(%s): PurgeInprogress waiting for snapshot",
			uuidStr)
		return
	}

	changed, done := doRemove(ctx, status, uninstall)
	if changed {
		log.Functionf("removeAIStatus status change for %s",
			uuidStr)
		publishAppInstanceStatus(ctx, status)
	}
	if !done {
		if uninstall {
			log.Functionf("removeAIStatus(%s) waiting for removal",
				status.Key())
		} else {
			log.Functionf("removeAIStatus(%s): PurgeInprogress waiting for removal",
				status.Key())
		}
		return
	}

	if uninstall {
		log.Functionf("removeAIStatus(%s) remove done", uuidStr)
		// Write out what we modified to AppInstanceStatus aka delete
		unpublishAppInstanceStatus(ctx, status)
		return
	}
	log.Functionf("removeAIStatus(%s): PurgeInprogress RecreateVolumes",
		status.Key())
	status.PurgeInprogress = types.RecreateVolumes
	// doInactivate does not follow the state of the domain, and what comes
	// next can take long or leave the app down.
	status.State = types.HALTED
	publishAppInstanceStatus(ctx, status)
	config := lookupAppInstanceConfig(ctx, uuidStr, true)
	if config != nil {
		changed := purgeCmdDone(ctx, *config, status)
		if changed {
			publishAppInstanceStatus(ctx, status)
		}
		changed = doUpdate(ctx, *config, status)
		if changed {
			publishAppInstanceStatus(ctx, status)
			publishAppInstanceSummary(ctx)
		}
	} else {
		// The app was deleted while it was brought down.
		log.Warnf("removeAIStatus(%s): no config after the purge, removing the app",
			status.Key())
		removeAIStatus(ctx, status)
	}
}

// doUpdate takes the app as far as its state allows, then works out what
// waits for a restart or a purge. It sets ctx.checkFreedResources when memory
// may have come free.
func doUpdate(ctx *zedmanagerContext,
	config types.AppInstanceConfig,
	status *types.AppInstanceStatus) bool {

	changed := doUpdateSteps(ctx, &config, status)
	publishPendingConfig(ctx, config)
	// Also when doUpdateSteps stops early, so that a pending purge lists only
	// what the purge applies.
	if followPendingConfig(ctx, config, status) {
		changed = true
	}
	if updatePendingCondition(ctx, config, status) {
		changed = true
	}
	return changed
}

// doUpdateSteps takes the app as far as its state allows. A rollback that
// cannot be started goes back to the config of the controller, which it
// leaves in configPtr for the rest of doUpdate.
func doUpdateSteps(ctx *zedmanagerContext,
	configPtr *types.AppInstanceConfig,
	status *types.AppInstanceStatus) bool {

	config := *configPtr
	uuidStr := status.Key()
	changed := false
	done := false

	log.Functionf("doUpdate: UUID:%s, Name", uuidStr)

	// Manage events necessitating VM shutdown (such as snapshot removal, rollback).
	// This is different from instances where the VM is deactivated due to a purge&update
	// command from the controller, which is taken care of in the removeAIStatus function.
	domainStatus := lookupDomainStatus(ctx, uuidStr)
	// Is the VM already shutdown? An app that was not started since boot
	// has no DomainStatus at all. A domain that domainmgr is starting is
	// BOOTING and not yet Activated, but QEMU may have the disks open.
	domainDown := !status.Activated && !status.ActivateInprogress
	if domainStatus != nil {
		domainDown = !domainStatus.Activated && domainStatus.State != types.BOOTING
	}
	if domainDown && ctx.snapshotsRestored {
		// Trigger snapshot removal
		// Note, that we do not restart the VM explicitly for the snapshot removal, we just wait for the next restart,
		// which ends in this line of code.
		triggerSnapshotDeletion(ctx, config)

		// Trigger the rollback process
		if status.SnapStatus.HasRollbackRequest {
			status.SnapStatus.HasRollbackRequest = false
			err := triggerRollback(ctx, status)
			if err == nil {
				publishAppInstanceStatus(ctx, status)
				return true
			}
			// There is nothing to wait for, so the rollback ends here and
			// the app goes on with the config of the controller.
			errDesc := types.ErrorDescription{}
			errDesc.ErrorTime = time.Now()
			errStr := fmt.Sprintf("doUpdate(%s) triggerRollback failed: %s", uuidStr, err)
			errDesc.Error = errStr
			log.Error(errStr)
			errDesc.ErrorSeverity = types.ErrorSeverityWarning
			setCondition(&status.Conditions.Rollback, errDesc)
			status.SnapStatus.RollbackInProgress = false
			unpublishLocalAppInstanceConfig(ctx, uuidStr)
			publishAppInstanceStatus(ctx, status)
			if controllerConfig := lookupAppInstanceConfig(ctx, uuidStr, false); controllerConfig != nil {
				config = *controllerConfig
				*configPtr = config
			}
			changed = true
		}
	}

	// handleVolumesSnapshotStatusImpl comes back here once volumemgr is done.
	if snapshotOpInProgress(ctx, status.UUIDandVersion.UUID) {
		log.Noticef("doUpdate(%s): waiting for snapshot", uuidStr)
		return changed
	}

	// An app that was not active before the reboot is low-priority, but it is
	// only held back while high-priority apps are still coming up. Outside that
	// window (steady state, or no high-priority apps at all) it starts at once.
	activeMap := loadActiveAppInstanceMap()
	_, hasPriority := activeMap[config.UUIDandVersion.UUID.String()]
	if !hasPriority && !status.NoBootPriority && highPriorityAppsPending(ctx, activeMap) {
		log.Functionf("low priority app %s", uuidStr)
		status.NoBootPriority = true
		return true
	}

	// The existence of Config is interpreted to mean the
	// AppInstance should be INSTALLED. Activate is checked separately.
	changed, done = doInstall(ctx, config, status)
	if !done {
		return changed
	}

	// Are we doing a purge?
	if status.PurgeInprogress == types.DownloadAndVerify {
		log.Functionf("PurgeInprogress(%s) volumemgr done",
			status.Key())
		changed = true
		// Temporarily set BringDown so that doRemove/doInactivate treats
		// this as a purge (keep volumes) rather than an uninstall.
		// We only persist this state if the removal cannot complete
		// immediately, i.e. there is an active domain that must be halted.
		status.PurgeInprogress = types.BringDown
		// Keep the old volumes in place
		_, done := doRemove(ctx, status, false)
		if !done {
			// A domain is actively running; record HALTING and publish
			// BringDown. removeAIStatus will drive the
			// BringDown→RecreateVolumes transition once the domain stops.
			status.State = types.HALTING
			log.Functionf("PurgeInprogress(%s) waiting for removal",
				status.Key())
			return changed
		}
		// No active domain to halt (e.g. app never started due to a prior
		// download error): skip persisting BringDown and transition
		// directly to RecreateVolumes so that purgeCmdDone is called,
		// the purge counter is saved, and volumes are recreated cleanly.
		log.Functionf("PurgeInprogress(%s) no domain to halt, RecreateVolumes",
			status.Key())
		status.PurgeInprogress = types.RecreateVolumes
		publishAppInstanceStatus(ctx, status)
		c := purgeCmdDone(ctx, config, status)
		changed = changed || c
		// Re-run doInstall with RecreateVolumes so that VerifyOnly is
		// cleared and volumemgr is told to create the volumes.  Without
		// this call the RecreateVolumes→BringUp transition below would
		// fire before volumemgr has been asked to create the volume,
		// leaving the app stuck at LOADED with VerifyOnly=true forever.
		c, done = doInstall(ctx, config, status)
		changed = changed || c
		if !done {
			log.Functionf("PurgeInprogress(%s) RecreateVolumes waiting for volumes",
				status.Key())
			return changed
		}
		log.Functionf("PurgeInprogress(%s) bringing it up",
			status.Key())
	}

	if status.PurgeInprogress == types.RecreateVolumes {
		status.PurgeInprogress = types.BringUp
		changed = true
	}

	// BringDown is the purge still tearing the old domain down, and
	// doInstall deliberately skips its "volumes are CREATED_VOLUME" gate in
	// that phase. Activating here would bring the app up on volumes that are
	// being recreated -- a PVC exists and attaches from the moment it is
	// bound, so the domain can boot on one with no content in it yet.
	// updateAIStatusUUID already routes BringDown to removeAIStatus; every
	// other caller of doUpdate needs the same answer.
	if status.PurgeInprogress == types.BringDown {
		log.Functionf("doUpdate(%s): purge bringing down, not activating", uuidStr)
		return changed
	}

	c, done := doPrepare(ctx, config, status)
	changed = changed || c
	if !done {
		return changed
	}

	// Check if we are still rolling back. Should not activate in that case.
	if status.SnapStatus.RollbackInProgress {
		log.Functionf("Rollback in progress for %s", uuidStr)
		return changed
	}

	effectiveActivate := effectiveActivateCombined(config, ctx)

	if !effectiveActivate {
		// An app that is not to run does not wait for memory.
		if clearCondition(&status.Conditions.Memory) {
			changed = true
		}
		if status.Activated || status.ActivateInprogress {
			c := doInactivateHalt(ctx, config, status)
			changed = changed || c
		}
		// Activated and ActivateInprogress flags may be changed during doInactivateHalt call
		if !status.Activated && !status.ActivateInprogress {
			// Since we are not activating we set the state to
			// HALTED to indicate it is not running since it
			// might have been halted before the device was rebooted
			if status.State == types.INSTALLED || status.State == types.START_DELAYED {
				status.State = types.HALTED
				changed = true
			}
		}
		log.Functionf("Waiting for config.Activate for %s", uuidStr)
		return changed
	}
	log.Functionf("Have config.Activate for %s", uuidStr)

	c = doActivate(ctx, uuidStr, config, status)
	changed = changed || c
	log.Functionf("doUpdate done for %s", uuidStr)
	return changed
}

// triggerRollback asks volumemgr to roll the volumes back to the active
// snapshot, which it does when the config of the snapshot has a higher
// RollbackCount than its status. The app has to be down.
func triggerRollback(ctx *zedmanagerContext, status *types.AppInstanceStatus) error {
	snapshotID := status.SnapStatus.ActiveSnapshot
	log.Noticef("Triggering rollback with snapshot %s", snapshotID)
	st, ok := snapshotStatuses(ctx, status.UUIDandVersion.UUID)[snapshotID]
	request := snapshotConfig(ctx, snapshotID)
	if !ok || request == nil {
		return fmt.Errorf("snapshot %s not found", snapshotID)
	}
	if !rollbackPossible(st) {
		return fmt.Errorf("snapshot %s is in the state %s", snapshotID, st.State)
	}
	// volumemgr keeps the count with the snapshot, which tells after a
	// reboot whether the rollback of the controller was done. A controller
	// can use the same counter again, so it is not always higher.
	request.RollbackCount = max(int(status.SnapStatus.RollbackCmdCounter), st.RollbackCount+1)
	publishVolumesSnapshotConfig(ctx, request)
	return nil
}

func doInstall(ctx *zedmanagerContext,
	config types.AppInstanceConfig,
	status *types.AppInstanceStatus) (bool, bool) {

	uuidStr := status.Key()

	log.Functionf("doInstall: UUID: %s", uuidStr)
	var volumeErrors []string
	var errorTime time.Time
	var entities []*types.ErrorEntity
	var severity types.ErrorSeverity
	var retryCondition string //propagate only one
	changed := false

	// Volumes change only with a purge: outside one, the installed volumes
	// stay, and a change to them waits as a pending change.
	if status.PurgeInprogress == types.NotInprogress {
		config.VolumeRefConfigList = slices.Clone(status.RunningConfig.Volumes)
	}

	// Removing VolumeRefConfig which are removed from the AppInstanceConfig
	// and not used by any domain while purging. VolumeRefConfig which are
	// not in AppInstanceConfig but used by some running domain will be
	// removed as part of purgeCmdDone.
	if status.PurgeInprogress == types.DownloadAndVerify {
		domainVolMap := make(map[string]bool)
		domainConfig := lookupDomainConfig(ctx, status.Key())
		if domainConfig != nil {
			for _, dc := range domainConfig.DiskConfigList {
				domainVolMap[dc.VolumeKey] = true
			}
		}
		removed := false
		newVrs := []types.VolumeRefStatus{}
		for i := range status.VolumeRefStatusList {
			vrs := &status.VolumeRefStatusList[i]
			_, ok := domainVolMap[vrs.VolumeKey()]
			vrc := getVolumeRefConfigFromAIConfig(&config, *vrs)
			if vrc != nil || ok {
				newVrs = append(newVrs, *vrs)
				continue
			}
			log.Functionf("Removing potentially bad VolumeRefStatus %v",
				vrs)
			MaybeRemoveVolumeRefConfig(ctx, config.UUIDandVersion.UUID,
				vrs.VolumeID, vrs.GenerationCounter, vrs.LocalGenerationCounter)
			if !vrs.PendingAdd {
				if lookupVolumeRefStatus(ctx, vrs.Key()) == nil {
					// volumemgr has no live VolumeRefStatus for this key
					// at all, so there is nothing to wait for: either it
					// was already deleted, or (e.g. after a reboot wiped
					// ephemeral state) it was never republished this
					// boot to begin with, in which case no delete event
					// will ever arrive. Drop it now instead of parking
					// on PendingAdd forever.
					log.Functionf("No volumemgr VolumeRefStatus for %s; dropping immediately",
						vrs.Key())
				} else {
					vrs.PendingAdd = true
					// Keep in VolumeRefStatus until we get an update
					// from volumemgr
					newVrs = append(newVrs, *vrs)
					removed = true
				}
			}
		}
		log.Functionf("purge inactive (%s) volumeRefStatus from %d to %d",
			config.Key(), len(status.VolumeRefStatusList), len(newVrs))
		status.VolumeRefStatusList = newVrs
		if removed {
			log.Functionf("Waiting for bad VolumeRefStatus to go away for AppInst %s",
				status.Key())
			return removed, false
		}
	}

	// Any VolumeRefStatus to add?
	for _, vrc := range config.VolumeRefConfigList {
		vrs := getVolumeRefStatusFromAIStatus(status, vrc)
		if vrs != nil {
			continue
		}
		newVrs := types.VolumeRefStatus{
			VolumeID:               vrc.VolumeID,
			GenerationCounter:      vrc.GenerationCounter,
			LocalGenerationCounter: vrc.LocalGenerationCounter,
			AppUUID:                vrc.AppUUID,
			PendingAdd:             true,
			State:                  types.INITIAL,
			VerifyOnly:             vrc.VerifyOnly,
		}
		log.Functionf("Adding new VolumeRefStatus %v", newVrs)
		status.VolumeRefStatusList = append(status.VolumeRefStatusList, newVrs)
		changed = true
	}

	if status.PurgeInprogress == types.NotInprogress || status.PurgeInprogress == types.RecreateVolumes {
		for i := range config.VolumeRefConfigList {
			vrc := &config.VolumeRefConfigList[i]
			vrsPubSub := lookupVolumeRefStatus(ctx, vrc.Key())
			if vrsPubSub == nil {
				continue
			}
			if vrsPubSub.VerifyOnly && vrsPubSub.State == types.LOADED {
				vrc.VerifyOnly = false
				publishVolumeRefConfig(ctx, vrc)
			}
		}
	}

	for i := range status.VolumeRefStatusList {
		vrs := &status.VolumeRefStatusList[i]
		// install volume ref again if we had an error, or if volumemgr
		// found one on a volume that was fine before
		reported := lookupVolumeRefStatus(ctx, vrs.Key())
		if status.State < types.CREATED_VOLUME || status.PurgeInprogress != types.NotInprogress || vrs.HasError() ||
			(reported != nil && reported.HasError()) {
			c := doInstallVolumeRef(ctx, config, status, vrs)
			if c {
				changed = true
			}
		}
	}
	// Determine minimum state and errors across all of VolumeRefStatus
	minState := types.MAXSTATE
	for _, vrs := range status.VolumeRefStatusList {
		if vrs.State < minState {
			minState = vrs.State
		}
		// A purge is about to replace the volumes the config dropped.
		replaced := status.PurgeInprogress == types.DownloadAndVerify &&
			getVolumeRefConfigFromAIConfig(&config, vrs) == nil
		if vrs.HasError() && !replaced {
			errorTime = vrs.ErrorTime
			volumeErrors = append(volumeErrors, vrs.Error)
			entities = append(entities, &types.ErrorEntity{EntityID: vrs.VolumeID.String(), EntityType: types.ErrorEntityVolume})
			if vrs.ErrorSeverity > severity {
				severity = vrs.ErrorSeverity
			}
			if vrs.ErrorRetryCondition != "" {
				retryCondition = vrs.ErrorRetryCondition
			}
		}
	}
	if minState == types.MAXSTATE {
		// No VolumeRefStatus
		minState = types.INITIAL
	}
	if status.State >= types.BOOTING {
		// Leave unchanged
	} else {
		status.State = minState
		changed = true
	}

	// Every volume's own error travels in VolumeRefStatusList already; the
	// app-level error is their bounded sum, not another full copy of each.
	allErrors := types.JoinMaxErrorStrings(volumeErrors, "\n\n", types.MaxErrorLen)
	if allErrors == "" {
		clearCondition(&status.Conditions.Volumes)
	} else {
		if retryCondition == "" {
			// if no retry condition it is an error
			severity = types.ErrorSeverityError
		}
		setCondition(&status.Conditions.Volumes, types.ErrorDescription{
			Error:               allErrors,
			ErrorEntities:       entities,
			ErrorSeverity:       severity,
			ErrorRetryCondition: retryCondition,
			ErrorTime:           errorTime,
		})
	}
	if allErrors != "" {
		log.Errorf("Volumemgr error for %s: %s", uuidStr, allErrors)
		return changed, false
	}

	if status.PurgeInprogress != types.DownloadAndVerify && status.PurgeInprogress != types.BringDown && minState < types.CREATED_VOLUME {
		log.Functionf("Waiting for all new volumes for %s", uuidStr)
		return changed, false
	}

	if status.PurgeInprogress == types.DownloadAndVerify && minState < types.LOADED {
		log.Functionf("Waiting for all volumes to be loaded for %s", uuidStr)
		return changed, false
	}

	log.Functionf("Done with volumes for %s", uuidStr)
	log.Functionf("doInstall done for %s", uuidStr)
	return changed, true
}

// If VolumeRefStatus was updated we return true
func doInstallVolumeRef(ctx *zedmanagerContext, config types.AppInstanceConfig,
	status *types.AppInstanceStatus, vrs *types.VolumeRefStatus) bool {

	changed := false
	vrc := getVolumeRefConfigFromAIConfig(&config, *vrs)
	if vrc == nil {
		log.Functionf("doInstallVolumeRef: VolumeRefConfig not found. key: %s", vrs.Key())
		return changed
	}

	if vrs.PendingAdd {
		MaybeAddVolumeRefConfig(ctx, config.UUIDandVersion.UUID,
			vrs.VolumeID, vrs.GenerationCounter, vrs.LocalGenerationCounter,
			vrc.MountDir, vrs.VerifyOnly)
		vrs.PendingAdd = false
		changed = true
	}
	log.Functionf("doInstallVolumeRef: VolumeRefStatus volumeID %s, "+
		"generationCounter %d, localGenerationCounter %d",
		vrs.VolumeID, vrs.GenerationCounter, vrs.LocalGenerationCounter)

	// VolumeRefStatus in app instance status is updated with the volume
	// ref status published from the volumemgr if status gets changed
	pubsubVrs := lookupVolumeRefStatus(ctx, vrs.Key())
	if pubsubVrs == nil {
		log.Functionf("doInstallVolumeRef: Volumemgr VolumeRefStatus not found. key: %s", vrs.Key())
		return changed
	}
	if !cmp.Equal(vrs, pubsubVrs) {
		*vrs = *pubsubVrs
		changed = true
		log.Functionf("VolumeRefStatus updated for %s", vrs.Key())
	}
	return changed
}

func doPrepare(ctx *zedmanagerContext,
	config types.AppInstanceConfig, status *types.AppInstanceStatus) (bool, bool) {

	uuidStr := status.Key()
	log.Functionf("doPrepare for %s", uuidStr)
	changed := false

	// Automatically move from VERIFIED to INSTALLED
	if status.State >= types.BOOTING {
		// Leave unchanged
	} else {
		status.State = types.INSTALLED
		changed = true
	}
	changed = true
	log.Functionf("doPrepare done for %s", uuidStr)
	return changed, true
}

// doActivate - Returns if the status has changed. Doesn't publish any changes.
// It is caller's responsibility to publish.
func doActivate(ctx *zedmanagerContext, uuidStr string,
	config types.AppInstanceConfig, status *types.AppInstanceStatus) bool {

	log.Functionf("doActivate for %s", uuidStr)
	changed := false

	// Are we doing a restart and it came down?
	switch status.RestartInprogress {
	case types.BringDown:
		ds := lookupDomainStatus(ctx, config.Key())
		if ds != nil {
			if status.DomainName != ds.DomainName {
				status.DomainName = ds.DomainName
				changed = true
			}
			if status.BootTime != ds.BootTime {
				log.Functionf("Update boottime to %s for %s",
					ds.BootTime.Format(time.RFC3339Nano),
					status.Key())
				status.BootTime = ds.BootTime
				changed = true
			}
			c := updateVifUsed(status, *ds)
			if c {
				changed = true
			}
		}
		// Nothing to bring down: the instance never started, or its
		// domain came down.
		if !instanceStarted(ctx, status) || (ds != nil && !ds.Activated && !ds.HasError()) {
			log.Functionf("RestartInprogress(%s) came down - set bring up",
				status.Key())
			status.RestartInprogress = types.BringUp
			changed = true
		}
	}

	// A restart that has brought the domain down starts the instance anew.
	started := instanceStarted(ctx, status) && !restartComesUp(ctx, status)
	if !started && startInstance(ctx, config, status) {
		changed = true
	}

	// Until the instance starts, it has to fit in memory: also once it is on
	// its way, since what it starts with may still change.
	if !started && !ctx.globalConfig.GlobalValueBool(types.IgnoreMemoryCheckForApps) {

		// The memory overhead of an adapter is known once domainmgr has
		// told which adapters the device has.
		if len(status.RunningConfig.IoAdapterList) > 0 && !ctx.assignableAdapters.Initialized {
			waitToStart(ctx, status, types.ErrorDescription{
				Error:               "Waiting for the adapters of the device to be known",
				ErrorSeverity:       types.ErrorSeverityNotice,
				ErrorRetryCondition: "Will retry when the adapters of the device are known",
			})
			return true
		}

		// Until the whole config has arrived, a holder may still be
		// unknown, so only holders start, once the holders ahead of them
		// in the memory check are known.
		if !ctx.subAppInstanceConfig.Restarted() &&
			(!status.Holder || holderAheadUnknown(ctx, status)) {
			waitToStart(ctx, status, types.ErrorDescription{
				Error:               "Waiting for the configuration of all applications",
				ErrorSeverity:       types.ErrorSeverityNotice,
				ErrorRetryCondition: "Will retry when the configuration of all applications has arrived",
			})
			return true
		}
		remaining, latent, halting, err := getRemainingMemory(ctx, status)
		if err != nil {
			errStr := fmt.Sprintf("getRemainingMemory failed: %s\n",
				err)
			log.Errorf("doActivate(%s) failed: %s",
				status.Key(), errStr)
			ctx.checkFreedResources = true
			waitToStart(ctx, status, types.ErrorDescription{
				Error:               errStr,
				ErrorSeverity:       types.ErrorSeverityNotice,
				ErrorRetryCondition: "Will retry when information about memory will be available in zedmanager",
			})
			return true
		}
		need := memoryOf(status.RunningConfig.FixedResources, status.MemOverhead)
		if remaining < need {
			var errStr string
			var entities []*types.ErrorEntity
			errSeverity := types.ErrorSeverityError
			if remaining+halting < need {
				errStr = fmt.Sprintf("Remaining memory bytes %d app instance needs %d",
					remaining, need)
			} else {
				errStr = fmt.Sprintf("App instance needs %d bytes but only have %d; waiting for one or more halting app instances to free up %d bytes",
					need, remaining, halting)
				errSeverity = types.ErrorSeverityNotice
			}
			for _, st := range ctx.pubAppInstanceStatus.GetAll() {
				other := st.(types.AppInstanceStatus)
				if other.Key() == status.Key() {
					continue
				}
				if other.Activated || other.ActivateInprogress || other.Holder {
					entities = append(entities, &types.ErrorEntity{EntityID: other.UUIDandVersion.UUID.String(), EntityType: types.ErrorEntityAppInstance})
				}
			}
			retryCondition := ""
			if len(entities) > 0 {
				if errSeverity == types.ErrorSeverityError {
					// Other apps run or hold their memory: this app waits for them.
					errSeverity = types.ErrorSeverityWarning
				}
				retryCondition = "Retry will be triggered when one or more apps will shutdown"
			}
			log.Errorf("doActivate(%s) failed: %s",
				status.Key(), errStr)
			waitToStart(ctx, status, types.ErrorDescription{
				Error:               errStr,
				ErrorSeverity:       errSeverity,
				ErrorRetryCondition: retryCondition,
				ErrorEntities:       entities,
			})
			return true
		}
		if remaining < latent+need {
			log.Warnf("Deploying %s memory %d kB remaining %d kB but latent memory use %d kB",
				config.DisplayName, status.RunningConfig.FixedResources.Memory,
				remaining>>10, latent>>10)
		} else {
			log.Functionf("Deploying %s memory %d kB remaining %d kB latent %d kB",
				config.DisplayName, status.RunningConfig.FixedResources.Memory,
				remaining>>10, latent>>10)
		}
	}
	if clearCondition(&status.Conditions.Memory) {
		changed = true
	}
	// Commit that we will be using memory and
	// Track that we have cleanup work in case something fails
	status.ActivateInprogress = true

	// Make sure we have an AppNetworkConfig
	MaybeAddAppNetworkConfig(ctx, config, status)

	// Check AppNetworkStatus
	ns := lookupAppNetworkStatus(ctx, uuidStr)
	if ns == nil {
		log.Functionf("Waiting for AppNetworkStatus for %s", uuidStr)
		return changed
	}
	if ns.Pending() {
		log.Functionf("Waiting for AppNetworkStatus !Pending for %s", uuidStr)
		return changed
	}
	if ns.HasError() {
		log.Errorf("Received error from zedrouter for %s: %s",
			uuidStr, ns.Error)
		setCondition(&status.Conditions.Network, ns.ErrorDescription)
		changed = true
		return changed
	}
	if clearCondition(&status.Conditions.Network) {
		changed = true
	}
	if ns.AwaitNetworkInstance {
		log.Functionf("Waiting for required network instances to arrive for %s", uuidStr)
		status.State = types.AWAITNETWORKINSTANCE
		changed = true
		return changed
	}
	updateAppNetworkStatus(status, ns)
	if !ns.Activated {
		log.Functionf("Waiting for AppNetworkStatus Activated for %s", uuidStr)
		return changed
	}
	// Before the domain is created, zedrouter has to have applied the
	// adapters of the running config, which follow the config until the
	// instance starts and change when a restart has brought it down: the
	// VIFs are built from them.
	if (!started || status.RestartInprogress == types.BringUp) &&
		!appNetAdaptersApplied(ctx, uuidStr, *ns) {
		log.Noticef("doActivate(%s) waiting for zedrouter to apply "+
			"the network adapters", status.Key())
		return changed
	}
	log.Tracef("Done with AppNetworkStatus for %s", uuidStr)

	// Do we try to activate an application earlier than it's configured to start?
	if time.Now().Before(status.StartTime) {
		// Check that we delay a not yet active VM or a VM in the bring-up state after restarting/purging
		if !status.Activated || status.RestartInprogress == types.BringUp || status.PurgeInprogress == types.BringUp {
			// If we try to activate it for the first time - mark is with the corresponding state
			if status.State != types.START_DELAYED {
				status.State = types.START_DELAYED
				return true
			}
			// if the VM is already in the START_DELAYED state - just return from the doActivate now
			return changed
		}
		// if the VM already active or in restarting/purging state - continue with the doActivate logic
	}

	// delay this if referencename is not set
	if ctx.hvTypeKube && status.RunningConfig.FixedResources.VirtualizationMode == types.NOHYPER {
		var findcontainer bool
		for _, vrc := range status.RunningConfig.Volumes {
			vrs := lookupVolumeRefStatus(ctx, vrc.Key())
			if vrs == nil || !vrs.IsContainer() {
				continue
			}
			findcontainer = true
			if vrs.ReferenceName == "" {
				log.Noticef("doActivate: waiting for referencename ")
				if status.State != types.START_DELAYED {
					status.State = types.START_DELAYED
					return true
				}
				return changed
			}
		}
		if !findcontainer {
			log.Noticef("doActivate: no container found, wait")
			if status.State != types.START_DELAYED {
				status.State = types.START_DELAYED
				return true
			}
			return changed
		}
	}

	// Make sure we have a DomainConfig
	// We modify it below and then publish it
	dc, err := MaybeAddDomainConfig(ctx, config, *status, ns)
	if err != nil {
		log.Errorf("Error from MaybeAddDomainConfig for %s: %s",
			uuidStr, err)
		setCondition(&status.Conditions.Domain, types.ErrorDescription{Error: err.Error()})
		changed = true
		log.Functionf("Waiting for DomainStatus Activated for %s",
			uuidStr)
		if dc != nil {
			publishDomainConfig(ctx, dc)
		}
		return changed
	}

	// Check DomainStatus; update AppInstanceStatus if error
	ds := lookupDomainStatus(ctx, uuidStr)
	if ds == nil {
		log.Functionf("Waiting for DomainStatus for %s", uuidStr)
		publishDomainConfig(ctx, dc)
		return changed
	}
	if status.DomainName != ds.DomainName {
		status.DomainName = ds.DomainName
		changed = true
	}
	if status.BootTime != ds.BootTime {
		log.Functionf("Update boottime to %s for %s",
			ds.BootTime.Format(time.RFC3339Nano), status.Key())
		status.BootTime = ds.BootTime
		changed = true
	}
	c := updateVifUsed(status, *ds)
	if c {
		changed = true
	}
	// Where it stands with its CPUs, reported like the adapters assigned to
	// it. A placement worse than planned or a part in a repack is advisory, so
	// it travels apart from the error.
	if !status.Placement.Equal(ds.Placement) {
		status.Placement = ds.Placement
		changed = true
	}
	// Are we doing a restart?
	if status.RestartInprogress == types.BringDown {
		if dc.Activate {
			// Refresh RestartCounter from the current AppInstanceConfig
			// before publishing. This BringDown does not go through
			// MaybeAddDomainConfig, so without this the published
			// DomainConfig carries a stale RestartCounter and domainmgr
			// cannot distinguish a real restart teardown from a
			// cluster-status cascade — leaving the old VMIRS up.
			if cfg := lookupAppInstanceConfig(ctx, uuidStr, true); cfg != nil {
				dc.RestartCounter = cfg.RestartCmd.Counter + cfg.LocalRestartCmd.Counter
			}
			log.Functionf("RestartInprogress(%s) Clear Activate",
				status.Key())
			dc.Activate = false
		}
	}
	publishDomainConfig(ctx, dc)
	// Look for domain errors. Ignore if we are going down
	if status.RestartInprogress != types.BringDown {
		if ds.HasError() {
			log.Errorf("Received error from domainmgr for %s: %s",
				uuidStr, ds.Error)
			setCondition(&status.Conditions.Domain, ds.ErrorDescription)
			changed = true
		} else if clearCondition(&status.Conditions.Domain) {
			changed = true
		}
	} else {
		if ds.HasError() {
			log.Warnf("bringDown sees error from domainmgr for %s: %s",
				uuidStr, ds.Error)
		}
		if clearCondition(&status.Conditions.Domain) {
			changed = true
		}
	}
	if ds.State != status.State {
		log.Functionf("Set State from DomainStatus from %d to %d",
			status.State, ds.State)
		status.State = ds.State
		changed = true
	}
	// XXX compare with equal before setting changed?
	status.IoAdapterList = ds.IoAdapterList
	changed = true
	// Until domainmgr boots the domain for a new start, it reports the state
	// the last stop left, HALTING or HALTED, also while it waits for or
	// refuses the app's CPUs or adapters.
	stopLeft := ds.State == types.HALTING || ds.State == types.HALTED
	if ds.State < types.BOOTING || (!status.Activated && stopLeft) {
		log.Functionf("Waiting for DomainStatus to BOOTING for %s",
			uuidStr)
		return changed
	}
	if ds.Pending() {
		log.Functionf("Waiting for DomainStatus !Pending for %s", uuidStr)
		return changed
	}
	log.Functionf("Done with DomainStatus for %s", uuidStr)

	if !status.Activated {
		status.Activated = true
		status.ActivateInprogress = false
		changed = true
	} else if status.ActivateInprogress {
		// Failback: domain is running but ActivateInprogress was re-set
		// during a prior failover cycle where Activated was already true.
		status.ActivateInprogress = false
		changed = true
	}
	// Are we doing a restart?
	if status.RestartInprogress == types.BringUp {
		if ds.Activated {
			log.Functionf("RestartInprogress(%s) activated",
				status.Key())
			status.RestartInprogress = types.NotInprogress
			status.State = types.RUNNING
			changed = true
		} else {
			log.Functionf("RestartInprogress(%s) waiting for Activated",
				status.Key())
		}
	}
	if status.PurgeInprogress == types.BringUp {
		if ds.Activated {
			log.Functionf("PurgeInprogress(%s) activated",
				status.Key())
			status.PurgeInprogress = types.NotInprogress
			status.State = types.RUNNING
			changed = true
		} else {
			log.Functionf("PurgeInprogress(%s) waiting for Activated",
				status.Key())
		}
	}
	log.Functionf("doActivate done for %s", uuidStr)
	return changed
}

// Check if VifUsed has changed and return true if it has
func updateVifUsed(statusPtr *types.AppInstanceStatus, ds types.DomainStatus) bool {
	changed := false
	for i := range statusPtr.AppNetAdapters {
		adapterStatus := &statusPtr.AppNetAdapters[i]
		net := ds.VifInfoByVif(adapterStatus.Vif)
		if net != nil && net.VifUsed != adapterStatus.VifUsed {
			log.Functionf("Found VifUsed %s for Vif %s", net.VifUsed, adapterStatus.Vif)
			adapterStatus.VifUsed = net.VifUsed
			changed = true
		}
	}
	return changed
}

func purgeCmdDone(ctx *zedmanagerContext, config types.AppInstanceConfig,
	status *types.AppInstanceStatus) bool {

	log.Functionf("purgeCmdDone(%s) for %s", config.Key(), config.DisplayName)
	installVolumes(config, status)

	changed := false
	// Process the StorageStatusList items which are not in StorageConfigList
	newVrs := []types.VolumeRefStatus{}
	for i := range status.VolumeRefStatusList {
		vrs := &status.VolumeRefStatusList[i]
		vrc := getVolumeRefConfigFromAIConfig(&config, *vrs)
		if vrc != nil {
			newVrs = append(newVrs, *vrs)
			continue
		}
		log.Functionf("purgeCmdDone(%s) unused volume ref %s "+
			"generationCounter %d localGenerationCounter %d",
			config.Key(), vrs.VolumeID, vrs.GenerationCounter, vrs.LocalGenerationCounter)
		MaybeRemoveVolumeRefConfig(ctx, config.UUIDandVersion.UUID,
			vrs.VolumeID, vrs.GenerationCounter, vrs.LocalGenerationCounter)
		changed = true
	}
	log.Functionf("purgeCmdDone(%s) volumeRefStatus from %d to %d",
		config.Key(), len(status.VolumeRefStatusList), len(newVrs))
	status.VolumeRefStatusList = newVrs
	// Update persistent counter
	mapKey := types.UuidToNumKey{UUID: config.UUIDandVersion.UUID}
	purgeCounter := int(config.PurgeCmd.Counter + config.LocalPurgeCmd.Counter)
	err := ctx.appToPurgeCounterMap.Assign(mapKey, purgeCounter, false)
	if err != nil {
		log.Errorf("Failed to update persisted purge counter for app %s-%s: %v",
			config.DisplayName, config.UUIDandVersion.UUID, err)
	}
	return changed
}

func doRemove(ctx *zedmanagerContext,
	status *types.AppInstanceStatus, uninstall bool) (bool, bool) {

	appInstID := status.UUIDandVersion.UUID
	uuidStr := appInstID.String()
	log.Functionf("doRemove for %s uninstall %t", appInstID, uninstall)

	changed := false
	done := false
	c, done := doInactivate(ctx, appInstID, status)
	changed = changed || c
	if !done {
		log.Functionf("doRemove waiting for deactivate for %s", uuidStr)
		return changed, done
	}
	if !status.Activated {
		c := doUnprepare(ctx, uuidStr, status)
		changed = changed || c
		if uninstall {
			c, d := doUninstall(ctx, appInstID, status)
			changed = changed || c
			done = d
		} else {
			done = true
		}
	}
	log.Functionf("doRemove done for %s", uuidStr)
	return changed, done
}

func doInactivate(ctx *zedmanagerContext, appInstID uuid.UUID,
	status *types.AppInstanceStatus) (bool, bool) {

	uuidStr := appInstID.String()
	log.Functionf("doInactivate for %s", uuidStr)
	changed := false
	done := false
	uninstall := (status.PurgeInprogress != types.BringDown)

	if uninstall {
		log.Functionf("doInactivate uninstall for %s", uuidStr)
		// First halt the domain by deleting
		if lookupDomainConfig(ctx, uuidStr) != nil {
			unpublishDomainConfig(ctx, uuidStr)
		}

	} else {
		log.Functionf("doInactivate NOT uninstall for %s", uuidStr)
		// First half the domain by clearing Activate
		dc := lookupDomainConfig(ctx, uuidStr)
		if dc == nil {
			log.Warnf("doInactivate: No DomainConfig for %s",
				uuidStr)
		} else if dc.Activate {
			// Refresh PurgeCounter and RestartCounter from the current
			// AppInstanceConfig before publishing. This path
			// (PurgeInprogress=BringDown) does not go through
			// MaybeAddDomainConfig, so without this the published
			// DomainConfig carries stale counters and domainmgr cannot
			// distinguish a real teardown from a cluster-status cascade
			// — leaving the old VMIRS up.
			if cfg := lookupAppInstanceConfig(ctx, uuidStr, true); cfg != nil {
				dc.PurgeCounter = cfg.PurgeCmd.Counter + cfg.LocalPurgeCmd.Counter
				dc.RestartCounter = cfg.RestartCmd.Counter + cfg.LocalRestartCmd.Counter
			}
			log.Functionf("doInactivate: Clearing Activate for DomainConfig for %s",
				uuidStr)
			dc.Activate = false
			publishDomainConfig(ctx, dc)
		}
	}
	// Check if DomainStatus !Activated; update AppInstanceStatus if error
	ds := lookupDomainStatus(ctx, uuidStr)
	if ds != nil && (uninstall || ds.Activated) {
		if uninstall {
			log.Functionf("Waiting for DomainStatus removal for %s",
				uuidStr)
		} else {
			log.Functionf("Waiting for DomainStatus !Activated for %s",
				uuidStr)
		}
		// Update state
		if status.DomainName != ds.DomainName {
			status.DomainName = ds.DomainName
			changed = true
		}
		if status.BootTime != ds.BootTime {
			log.Functionf("Update boottime to %v for %s",
				ds.BootTime.Format(time.RFC3339Nano),
				status.Key())
			status.BootTime = ds.BootTime
			changed = true
		}
		c := updateVifUsed(status, *ds)
		if c {
			changed = true
		}
		// Look for errors
		if ds.HasError() {
			log.Errorf("Received error from domainmgr for %s: %s",
				uuidStr, ds.Error)
			setCondition(&status.Conditions.Domain, ds.ErrorDescription)
			changed = true
		} else if clearCondition(&status.Conditions.Domain) {
			changed = true
		}
		return changed, done
	}
	log.Functionf("Done with DomainStatus removal/deactivate for %s", uuidStr)
	// The domain is down: what it reported is over, a crash included.
	if clearCondition(&status.Conditions.Domain) {
		changed = true
	}

	// The workload holds no CPUs any more, so there is no placement to judge.
	if !status.Placement.Equal(types.CPUPlacementState{}) {
		status.Placement = types.CPUPlacementState{}
		changed = true
	}

	if uninstall {
		if lookupAppNetworkConfig(ctx, uuidStr) != nil {
			unpublishAppNetworkConfig(ctx, uuidStr)
		}
	} else {
		m := lookupAppNetworkConfig(ctx, status.Key())
		if m == nil {
			log.Warnf("doInactivate: No AppNetworkConfig for %s",
				uuidStr)
		} else if m.Activate {
			log.Functionf("doInactivate: Clearing Activate for AppNetworkConfig for %s",
				uuidStr)
			m.Activate = false
			publishAppNetworkConfig(ctx, m)
		}
	}
	// Check if AppNetworkStatus gone or !Activated
	ns := lookupAppNetworkStatus(ctx, uuidStr)
	if ns != nil && (uninstall || ns.Activated) {
		if uninstall {
			log.Functionf("Waiting for AppNetworkStatus removal for %s",
				uuidStr)
		} else {
			log.Functionf("Waiting for AppNetworkStatus !Activated for %s",
				uuidStr)
		}
		if ns.HasError() {
			log.Errorf("Received error from zedrouter for %s: %s",
				uuidStr, ns.Error)
			setCondition(&status.Conditions.Network, ns.ErrorDescription)
			changed = true
		} else if clearCondition(&status.Conditions.Network) {
			changed = true
		}
		return changed, done
	}
	log.Functionf("Done with AppNetworkStatus removal/deactivate for %s", uuidStr)
	if clearCondition(&status.Conditions.Network) {
		changed = true
	}
	done = true
	status.Activated = false
	status.ActivateInprogress = false
	ctx.checkFreedResources = true
	log.Functionf("doInactivate done for %s", uuidStr)
	return changed, done
}

func doUnprepare(ctx *zedmanagerContext, uuidStr string,
	status *types.AppInstanceStatus) bool {

	log.Functionf("doUnprepare for %s", uuidStr)
	changed := false

	log.Functionf("doUnprepare done for %s", uuidStr)
	return changed
}

func doUninstall(ctx *zedmanagerContext, appInstID uuid.UUID,
	status *types.AppInstanceStatus) (bool, bool) {

	log.Functionf("doUninstall for %s", appInstID)
	changed := false
	del := false

	for i := range status.VolumeRefStatusList {
		vrs := &status.VolumeRefStatusList[i]
		MaybeRemoveVolumeRefConfig(ctx, appInstID,
			vrs.VolumeID, vrs.GenerationCounter, vrs.LocalGenerationCounter)
		changed = true
	}
	log.Tracef("Done with all volume refs removes for %s",
		appInstID)

	// The snapshots go with the app, whatever volumemgr is doing with them.
	// It deletes a snapshot whose config is gone, and does that without
	// working on the images if nothing refers to the volumes any more. So
	// the configs are taken away once volumemgr has let go of the volumes.
	if configs := snapshotConfigsOfApp(ctx, appInstID); len(configs) > 0 {
		for i := range status.VolumeRefStatusList {
			vrs := &status.VolumeRefStatusList[i]
			// The key as in VolumeRefConfig.Key()
			key := fmt.Sprintf("%s#%d#%s", vrs.VolumeID.String(),
				vrs.GenerationCounter+vrs.LocalGenerationCounter, appInstID.String())
			if lookupVolumeRefStatus(ctx, key) != nil {
				log.Noticef("doUninstall(%s): waiting for volumemgr to let go of volume %s",
					appInstID, vrs.VolumeID)
				return changed, false
			}
		}
		for i := range configs {
			log.Noticef("doUninstall(%s): snapshot %s goes with the app",
				appInstID, configs[i].SnapshotID)
			unpublishVolumesSnapshotConfig(ctx, &configs[i])
		}
	}
	// volumemgr removes the record of a snapshot with its status, and
	// handleVolumesSnapshotStatusDelete what zedmanager saved for it. A
	// snapshot that volumemgr does not know has only the latter.
	for _, snap := range status.SnapStatus.Snapshots {
		if _, known := snapshotStatuses(ctx, appInstID)[snap.Snapshot.SnapshotID]; known {
			continue
		}
		log.Noticef("doUninstall: DeleteSnapshotFiles(%s)", snap.Snapshot.SnapshotID)
		if err := DeleteSnapshotFiles(snap.Snapshot.SnapshotID); err != nil {
			log.Warnf("doUninstall: DeleteSnapshotFiles(%s) failed: %s", snap.Snapshot.SnapshotID, err)
		}
	}

	del = true
	log.Functionf("doUninstall done for %s", appInstID)
	return changed, del
}

// Handle Activate=false which is different than doInactivate
// Keep DomainConfig around so the vdisks stay around
// Keep AppInstanceConfig around and with Activate set.
func doInactivateHalt(ctx *zedmanagerContext,
	config types.AppInstanceConfig, status *types.AppInstanceStatus) bool {

	uuidStr := status.Key()
	log.Functionf("doInactivateHalt for %s", uuidStr)
	changed := false

	// Nothing runs yet: halting gives back the memory its start committed.
	if !instanceStarted(ctx, status) {
		log.Functionf("doInactivateHalt(%s): not started", uuidStr)
		status.ActivateInprogress = false
		ctx.checkFreedResources = true
		return true
	}

	// Check AppNetworkStatus
	ns := lookupAppNetworkStatus(ctx, uuidStr)
	if ns == nil {
		log.Functionf("Waiting for AppNetworkStatus for %s", uuidStr)
		return changed
	}
	updateAppNetworkStatus(status, ns)
	if ns.Pending() {
		log.Functionf("Waiting for AppNetworkStatus !Pending for %s", uuidStr)
		return changed
	}
	// XXX should we make it not Activated?
	if ns.HasError() {
		log.Errorf("Received error from zedrouter for %s: %s",
			uuidStr, ns.Error)
		setCondition(&status.Conditions.Network, ns.ErrorDescription)
		changed = true
		return changed
	} else if clearCondition(&status.Conditions.Network) {
		changed = true
	}
	log.Tracef("Done with AppNetworkStatus for %s", uuidStr)

	// Make sure we have a DomainConfig. Clears dc.Activate based
	// on the AppInstanceConfig's Activate
	dc, err := MaybeAddDomainConfig(ctx, config, *status, ns)
	if dc != nil {
		publishDomainConfig(ctx, dc)
	}
	if err != nil {
		log.Errorf("Error from MaybeAddDomainConfig for %s: %s",
			uuidStr, err)
		setCondition(&status.Conditions.Domain, types.ErrorDescription{Error: err.Error()})
		changed = true
		log.Functionf("Waiting for DomainStatus Activated for %s",
			uuidStr)
		return changed
	}

	// Check DomainStatus; update AppInstanceStatus if error
	ds := lookupDomainStatus(ctx, uuidStr)
	if ds == nil {
		log.Functionf("Waiting for DomainStatus for %s", uuidStr)
		return changed
	}
	if status.DomainName != ds.DomainName {
		status.DomainName = ds.DomainName
		changed = true
	}
	if status.BootTime != ds.BootTime {
		log.Functionf("Update boottime to %v for %s",
			ds.BootTime.Format(time.RFC3339Nano), status.Key())
		status.BootTime = ds.BootTime
		changed = true
	}
	c := updateVifUsed(status, *ds)
	if c {
		changed = true
	}
	if ds.State != status.State {
		log.Functionf("Set State from DomainStatus from %d to %d",
			status.State, ds.State)
		status.State = ds.State
		changed = true
	}
	// Ignore errors during a halt
	if ds.HasError() {
		log.Warnf("doInactivateHalt sees error from domainmgr for %s: %s",
			uuidStr, ds.Error)
	}
	if clearCondition(&status.Conditions.Domain) {
		changed = true
	}
	// XXX compare with equal before setting changed?
	status.IoAdapterList = ds.IoAdapterList
	changed = true
	if ds.Pending() {
		log.Functionf("Waiting for DomainStatus !Pending for %s", uuidStr)
		return changed
	}
	if ds.Activated {
		log.Functionf("Waiting for Not Activated for DomainStatus %s",
			uuidStr)
		return changed
	}
	// XXX network is still around! Need to call doInactivate in doRemove?
	// XXX fix asymmetry?
	status.Activated = false
	status.ActivateInprogress = false
	ctx.checkFreedResources = true
	changed = true
	log.Functionf("doInactivateHalt done for %s", uuidStr)
	return changed
}
