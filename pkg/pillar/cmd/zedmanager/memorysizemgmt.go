// Copyright (c) 2021 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package zedmanager

import (
	"fmt"
	"strings"

	"github.com/lf-edge/eve/pkg/pillar/types"
	"github.com/lf-edge/eve/pkg/pillar/utils/persist"
)

// getMemoryReservedForEveInBytes returns the amount of memory reserved for eve
// in bytes. There are two sources for this value:
// 1. Global config value `EveMemoryLimitInBytes`
// 2. Global config value `EveMemoryLimitInMiB`
// The first onve is the legacy config, as it does not support values more than 4GB.
// But we still support it for backward compatibility. If it's set to valid value,
// we use it. If it's set to 0 (which means the value set might be too high),
// we fallback to the second one.
func getMemoryReservedForEveInBytes(ctxPtr *zedmanagerContext) (uint64, error) {
	// First, check the legacy config
	memoryReservedForEveInBytes := ctxPtr.globalConfig.GlobalValueInt(types.EveMemoryLimitInBytes)
	if memoryReservedForEveInBytes != 0 {
		return uint64(memoryReservedForEveInBytes), nil
	}
	// If the legacy config is not set, or contains 0 (which means the value set might be too high),
	// fallback to the new config
	memoryReservedForEveInMiB := ctxPtr.globalConfig.GlobalValueInt(types.EveMemoryLimitInMiB)
	if memoryReservedForEveInMiB != 0 {
		return uint64(memoryReservedForEveInMiB) << 20, nil
	}
	return 0, fmt.Errorf("memoryReservedForEveInMiB is not set")

}

// getRemainingMemory returns how many bytes remain for the app instance
// self, which is not counted: the memory of the running and about to run
// instances, and of the holders that have not started yet (holders.go) at
// the memory of their config. A holder counts only the holders ahead of it
// by UUID, so when holders no longer fit together the first ones get their
// memory and the others give up holding (updateHolder).
// It also returns a count for the app instances which are not in those
// categories
// The amount of memory which is used but will soon be freed from halting
// app instances is returned as a third counter.
func getRemainingMemory(ctxPtr *zedmanagerContext, self *types.AppInstanceStatus) (uint64, uint64, uint64, error) {

	var usedMemorySize uint64    // Sum of Activated || ActivateInprogress || Holder
	var latentMemorySize uint64  // For others
	var haltingMemorySize uint64 // Subset of used which are halting
	var accountedApps []string

	holders, err := holderSet(ctxPtr)
	if err != nil {
		return 0, 0, 0, err
	}
	counted := map[string]bool{}
	for _, st := range ctxPtr.pubAppInstanceStatus.GetAll() {
		status := st.(types.AppInstanceStatus)
		if status.Key() == self.Key() {
			continue
		}
		config := lookupAppInstanceConfig(ctxPtr, status.Key(), true)
		if status.Activated || status.ActivateInprogress {
			// What the instance was started with, not what a change
			// waiting for a restart asks for.
			mem := memoryOf(status.RunningConfig.FixedResources, status.MemOverhead)
			usedMemorySize += mem
			accountedApps = append(accountedApps, status.Key())
			counted[status.Key()] = true
			if config == nil || !config.Activate {
				haltingMemorySize += mem
			}
		} else if !holders[status.Key()] && config != nil {
			latentMemorySize += memoryOf(config.FixedResources, status.MemOverhead)
		}
	}
	// The holders that have not started, some without a status yet after a
	// boot, at the memory of their config.
	for appUUID := range holders {
		if appUUID == self.Key() || counted[appUUID] ||
			(self.Holder && appUUID > self.Key()) {
			continue
		}
		config := lookupAppInstanceConfig(ctxPtr, appUUID, true)
		if config == nil {
			// Not configured yet: doActivate waits for the whole config.
			continue
		}
		overhead := memOverhead(ctxPtr, config.UUIDandVersion.UUID, config.DisplayName,
			config.FixedResources, config.IoAdapterList)
		usedMemorySize += memoryOf(config.FixedResources, overhead)
		accountedApps = append(accountedApps, appUUID)
	}
	memoryReservedForEve, err := getMemoryReservedForEveInBytes(ctxPtr)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("getMemoryReservedForEveInBytes failed: %v", err)
	}
	if persist.ReadPersistType() == types.PersistZFS {
		zfsArcMaxLimit, err := types.GetZFSArcMaxSizeInBytes()
		if err != nil {
			return 0, 0, 0, fmt.Errorf("failed to get data from zfs_arc_max. error: %v", err)
		}
		memoryReservedForEve += zfsArcMaxLimit
	}
	usedMemorySize += memoryReservedForEve
	deviceMemorySize, err := sysTotalMemory(ctxPtr)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("sysTotalMemory failed: %v", err)
	}
	if usedMemorySize > deviceMemorySize {
		// Nothing is left. Retrying at once would find the same: the apps
		// that wait try again when an app stops or the memory changes.
		log.Errorf("getRemainingMemory discrepancy: accounted apps: %s; usedMemorySize: %d; deviceMemorySize: %d",
			strings.Join(accountedApps, ", "), usedMemorySize, deviceMemorySize)
		return 0, latentMemorySize, haltingMemorySize, nil
	} else {
		return deviceMemorySize - usedMemorySize, latentMemorySize, haltingMemorySize, nil
	}
}

func sysTotalMemory(ctx *zedmanagerContext) (uint64, error) {
	sub := ctx.subHostMemory
	m, err := sub.Get("global")
	if err != nil {
		return 0, err
	}
	if m != nil {
		memory := m.(types.HostMemory)
		return uint64(memory.TotalMemoryMB) << 20, nil
	}
	return 0, fmt.Errorf("Global host memory is empty")
}

// waitToStart reports why the instance waits to start, in its Memory
// condition. An instance on its way to start gives back the memory it
// committed to, as a halt does, so apps that wait for memory try again.
func waitToStart(ctx *zedmanagerContext, status *types.AppInstanceStatus,
	desc types.ErrorDescription) {
	setCondition(&status.Conditions.Memory, desc)
	if status.ActivateInprogress {
		log.Noticef("waitToStart(%s): gives back its memory: %s", status.Key(), desc.Error)
		status.ActivateInprogress = false
		ctx.checkFreedResources = true
	}
}

// holderAheadUnknown tells whether a holder that comes before the app in the
// memory check has no config yet, so the app cannot know what it leaves. A
// record that cannot be read is left to the memory check, which reports it.
func holderAheadUnknown(ctx *zedmanagerContext, status *types.AppInstanceStatus) bool {
	holders, err := holderSet(ctx)
	if err != nil {
		return false
	}
	for appUUID := range holders {
		if appUUID != status.Key() && (!status.Holder || appUUID < status.Key()) &&
			lookupAppInstanceConfig(ctx, appUUID, true) == nil {
			return true
		}
	}
	return false
}
