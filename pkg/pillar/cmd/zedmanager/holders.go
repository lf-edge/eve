// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package zedmanager

import (
	"slices"

	"github.com/lf-edge/eve/pkg/pillar/activeapp"
	"github.com/lf-edge/eve/pkg/pillar/types"
)

// An app holds the memory, adapters and CPUs it runs with from the moment its
// instance has them (status.Activated) until the user's intent to run it ends,
// and keeps holding while it runs. The user's intent ends when the app is
// deleted, or stopped by the controller, the local profile or, on EVE-k, the
// cluster. A holder that does not run, such as one after a reboot, also stops
// holding when something it waits for has failed: an Error in its config, its
// domain, its network or its volumes. And it stops holding when it does not fit
// in memory even when only the holders ahead of it by UUID are counted
// (getRemainingMemory): when holders no longer fit together, say after one
// asked for more memory, the first ones keep holding. A restart, a purge, a
// reboot, a shutdown and a power loss do not end holding, so after a reboot a
// holder gets its resources again ahead of the apps that were not running.
// zedmanager is the only writer of the record: status.Holder, and a file per
// holder in ctx.holderDir that carries it across the reboot. status.Holder
// changes only once the file does, so the two agree.

// holderSet is the apps that hold their resources: the record on disk, which
// also names the holders from before a reboot that have no status yet, and
// the statuses, which stand if the record cannot be read.
func holderSet(ctx *zedmanagerContext) (map[string]bool, error) {
	holders := map[string]bool{}
	for _, st := range ctx.pubAppInstanceStatus.GetAll() {
		if status := st.(types.AppInstanceStatus); status.Holder {
			holders[status.Key()] = true
		}
	}
	onDisk, err := activeapp.LoadActiveAppInstanceUUIDs(log, ctx.holderDir)
	for _, appUUID := range onDisk {
		holders[appUUID] = true
	}
	return holders, err
}

// isHolderOnDisk tells whether the record kept on disk lists the app, which
// is how a holder from before a reboot is known again. A record that cannot
// be read is read again on the next freeResourceChecker tick (syncHolders).
func isHolderOnDisk(ctx *zedmanagerContext, appUUID string) bool {
	holders, err := activeapp.LoadActiveAppInstanceUUIDs(log, ctx.holderDir)
	if err != nil {
		log.Errorf("isHolderOnDisk(%s): %v", appUUID, err)
		ctx.holdersOutOfStep = true
		return false
	}
	return slices.Contains(holders, appUUID)
}

// syncHolders brings the statuses and the record back in step after the
// record could not be read or written: each status takes the record's word
// again, and its publish works out whether it holds and writes the record to
// match (updateHolder).
func syncHolders(ctx *zedmanagerContext) {
	onDisk, err := activeapp.LoadActiveAppInstanceUUIDs(log, ctx.holderDir)
	if err != nil {
		log.Errorf("syncHolders: %v", err)
		return
	}
	ctx.holdersOutOfStep = false
	for _, st := range ctx.pubAppInstanceStatus.GetAll() {
		status := st.(types.AppInstanceStatus)
		status.Holder = slices.Contains(onDisk, status.Key())
		publishAppInstanceStatus(ctx, &status)
	}
	if ctx.subAppInstanceConfig.Restarted() {
		forgetUnconfiguredHolders(ctx)
	}
	publishCPUDemandSet(ctx)
	ctx.checkFreedResources = true
}

// updateHolder works out whether the app holds its resources, from its
// config (nil once the app is deleted) and its status, keeps the record in
// step and tells whether status.Holder changed.
func updateHolder(ctx *zedmanagerContext, config *types.AppInstanceConfig,
	status *types.AppInstanceStatus) bool {
	holds := status.Holder || status.Activated
	switch {
	case config == nil:
		holds = false
	case ctx.hvTypeKube && !config.IsDesignatedNodeID &&
		lookupENClusterAppStatus(ctx, config.Key()) == nil:
		// Until zedkube says where the cluster runs the app, the intent
		// is not known.
		return false
	case !effectiveActivateCombined(userIntent(*config), ctx):
		holds = false
	case status.Activated:
	case failedToStart(status):
		holds = false
	}
	return setHolder(ctx, status, holds)
}

// userIntent is the config as the user means it: an app zedagent stops for a
// device operation (a reboot, a shutdown) is still to run. The local profile
// and the cluster still have their say.
func userIntent(config types.AppInstanceConfig) types.AppInstanceConfig {
	if config.StopForDeviceOperation {
		config.Activate = true
	}
	return config
}

// failedToStart tells whether something a holder that does not run waits for
// has failed, or it does not fit in memory even ahead of the holders after it.
// A snapshot or a rollback that failed does not keep the app from running.
func failedToStart(status *types.AppInstanceStatus) bool {
	for _, cond := range []types.ErrorDescription{status.Conditions.Config,
		status.Conditions.Domain, status.Conditions.Network, status.Conditions.Volumes} {
		if cond.Error != "" && cond.ErrorSeverity != types.ErrorSeverityNotice &&
			cond.ErrorSeverity != types.ErrorSeverityWarning {
			return true
		}
	}
	memory := status.Conditions.Memory
	return memory.Error != "" && memory.ErrorSeverity != types.ErrorSeverityNotice
}

// setHolder records whether the app holds its resources and tells whether
// status.Holder changed; the caller tells domainmgr once the status is
// published, since the demand set reads the published statuses. Once the app
// no longer holds, apps waiting for memory try again. A record that cannot be
// written is tried again on the next freeResourceChecker tick (syncHolders).
func setHolder(ctx *zedmanagerContext, status *types.AppInstanceStatus, holds bool) bool {
	if holds == status.Holder {
		return false
	}
	appUUID := status.UUIDandVersion.UUID.String()
	if holds {
		if err := activeapp.CreateLocalAppActiveFile(ctx.holderDir, appUUID); err != nil {
			log.Errorf("setHolder(%s): %v", status.Key(), err)
			ctx.holdersOutOfStep = true
			return false
		}
		log.Noticef("setHolder(%s): %s holds its resources", status.Key(), status.DisplayName)
	} else {
		if err := activeapp.DelLocalAppActiveFile(ctx.holderDir, appUUID); err != nil {
			log.Errorf("setHolder(%s): %v", status.Key(), err)
			ctx.holdersOutOfStep = true
			return false
		}
		log.Noticef("setHolder(%s): %s no longer holds its resources", status.Key(), status.DisplayName)
		ctx.checkFreedResources = true
	}
	status.Holder = holds
	return true
}

// dropHolder takes the app out of the record as its status goes, also when
// the status does not know the record names it (a read that failed): an app
// the record does not name is no error. It tells whether status.Holder
// changed.
func dropHolder(ctx *zedmanagerContext, status *types.AppInstanceStatus) bool {
	changed := setHolder(ctx, status, false)
	if err := activeapp.DelLocalAppActiveFile(ctx.holderDir,
		status.UUIDandVersion.UUID.String()); err != nil {
		log.Errorf("dropHolder(%s): %v", status.Key(), err)
		ctx.holdersOutOfStep = true
	}
	return changed
}

// forgetUnconfiguredHolders removes from the record the apps that have no
// config once the whole config has arrived, such as an app deleted while the
// device was off.
func forgetUnconfiguredHolders(ctx *zedmanagerContext) {
	holders, err := activeapp.LoadActiveAppInstanceUUIDs(log, ctx.holderDir)
	if err != nil {
		log.Errorf("forgetUnconfiguredHolders: %v", err)
		ctx.holdersOutOfStep = true
		return
	}
	for _, appUUID := range holders {
		if lookupAppInstanceConfig(ctx, appUUID, false) == nil {
			log.Noticef("forgetUnconfiguredHolders: %s has no config", appUUID)
			if err := activeapp.DelLocalAppActiveFile(ctx.holderDir, appUUID); err != nil {
				log.Errorf("forgetUnconfiguredHolders: %v", err)
				ctx.holdersOutOfStep = true
			}
		}
	}
}
