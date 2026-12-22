// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package zedmanager

import (
	"reflect"
	"slices"

	"github.com/lf-edge/eve/pkg/pillar/hypervisor"
	"github.com/lf-edge/eve/pkg/pillar/types"
	uuid "github.com/satori/go.uuid"
)

// pendingConfig is what the instance runs with after its next start and,
// for the volumes, after its next purge: the parts of the app's current
// config that AppInstanceRunningConfig holds for the running instance.
func pendingConfig(config types.AppInstanceConfig) types.AppInstancePendingConfig {
	return types.AppInstancePendingConfig{
		FixedResources:    config.FixedResources,
		IoAdapterList:     slices.Clone(config.IoAdapterList),
		AppNetAdapterList: slices.Clone(config.AppNetAdapterList),
		Volumes:           slices.Clone(config.VolumeRefConfigList),
	}
}

// instanceStarted tells whether the instance runs or is being started:
// zedmanager has asked domainmgr to run it, or domainmgr still runs or boots
// it. Until then nothing runs with the running config, so it follows the
// pending one (followPendingConfig, doActivate).
func instanceStarted(ctx *zedmanagerContext, status *types.AppInstanceStatus) bool {
	if status.Activated {
		return true
	}
	key := status.Key()
	if dc := lookupDomainConfig(ctx, key); dc != nil && dc.Activate {
		return true
	}
	ds := lookupDomainStatus(ctx, key)
	return ds != nil && (ds.Activated || ds.State == types.BOOTING)
}

// restartComesUp tells whether a restart has brought the domain down and
// has not yet asked domainmgr to run it again: the restart starts the
// instance anew, like its first start.
func restartComesUp(ctx *zedmanagerContext, status *types.AppInstanceStatus) bool {
	if status.RestartInprogress != types.BringUp {
		return false
	}
	dc := lookupDomainConfig(ctx, status.Key())
	return dc == nil || !dc.Activate
}

// followPendingConfig takes the pending config as the running one while the
// instance has not started, and reports whether that changed anything.
func followPendingConfig(ctx *zedmanagerContext, config types.AppInstanceConfig,
	status *types.AppInstanceStatus) bool {
	if instanceStarted(ctx, status) {
		return false
	}
	return startInstance(ctx, config, status)
}

// startInstance takes the pending config as what the instance runs with,
// and reports whether that changed anything. It runs until the instance has
// started, from every doUpdate (followPendingConfig) and from doActivate
// before the start, which includes the start after a restart has brought the
// domain down. Of the volumes it takes only where each is mounted; the
// volumes themselves change only with a purge (installVolumes). When the
// instance needs less memory than before, the apps that wait for memory try
// again.
func startInstance(ctx *zedmanagerContext, config types.AppInstanceConfig,
	status *types.AppInstanceStatus) bool {
	pending := pendingConfig(config)
	running := status.RunningConfig
	running.FixedResources = pending.FixedResources
	running.IoAdapterList = pending.IoAdapterList
	running.AppNetAdapterList = pending.AppNetAdapterList
	running.Volumes = withMountDirs(running.Volumes, pending.Volumes)
	var overhead uint64
	if !ctx.globalConfig.GlobalValueBool(types.IgnoreMemoryCheckForApps) {
		overhead = memOverhead(ctx, status.UUIDandVersion.UUID, status.DisplayName,
			running.FixedResources, running.IoAdapterList)
	}
	if reflect.DeepEqual(running, status.RunningConfig) && overhead == status.MemOverhead {
		return false
	}
	if memoryOf(running.FixedResources, overhead) <
		memoryOf(status.RunningConfig.FixedResources, status.MemOverhead) {
		ctx.checkFreedResources = true
	}
	status.RunningConfig = running
	status.MemOverhead = overhead
	log.Noticef("startInstance(%s): runs with the config of version %s",
		status.Key(), config.UUIDandVersion.Version)
	return true
}

// memoryOf is the memory an instance with these settings is counted at.
func memoryOf(fixed types.VmConfig, overhead uint64) uint64 {
	return uint64(fixed.Memory)<<10 + overhead
}

// withMountDirs is the installed volumes, each mounted where the pending
// config mounts the same volume.
func withMountDirs(installed, pending []types.VolumeRefConfig) []types.VolumeRefConfig {
	volumes := slices.Clone(installed)
	for i := range volumes {
		for _, vrc := range pending {
			if sameVolume(volumes[i], vrc) {
				volumes[i].MountDir = vrc.MountDir
			}
		}
	}
	return volumes
}

// sameVolume tells whether two volume references are the same volume, of
// the same generation.
func sameVolume(a, b types.VolumeRefConfig) bool {
	return a.VolumeID == b.VolumeID && a.GenerationCounter == b.GenerationCounter &&
		a.LocalGenerationCounter == b.LocalGenerationCounter
}

// installVolumes takes the volumes of the config as what is installed: when
// the app is created, and when a purge recreates its volumes.
func installVolumes(config types.AppInstanceConfig, status *types.AppInstanceStatus) {
	status.RunningConfig.Volumes = pendingConfig(config).Volumes
}

// memOverhead is the memory the hypervisor needs besides the guest's own for
// these settings. NOHYPER runs containers directly without a VMM, so there is
// none. An adapter the device does not know (or whose PCI resources cannot be
// read) is left out: domainmgr reports it when it assigns the adapters, and
// the instance does not start with it.
func memOverhead(ctx *zedmanagerContext, appUUID uuid.UUID, name string,
	fixed types.VmConfig, adapters []types.IoAdapter) uint64 {
	if fixed.VirtualizationMode == types.NOHYPER {
		return 0
	}
	overhead, err := countMemOverhead(ctx, appUUID, name, fixed, adapters)
	if err == nil {
		return overhead
	}
	withoutAdapters, err2 := countMemOverhead(ctx, appUUID, name, fixed, nil)
	if err2 != nil {
		log.Errorf("memOverhead(%s): cannot work out the memory overhead of %s: %v; %v",
			appUUID, name, err, err2)
		return 0
	}
	log.Warnf("memOverhead(%s): the memory overhead of %s leaves its adapters out: %v",
		appUUID, name, err)
	return withoutAdapters
}

// countMemOverhead asks the hypervisor; a variable so tests can stand in for
// it.
var countMemOverhead = func(ctx *zedmanagerContext, appUUID uuid.UUID, name string,
	fixed types.VmConfig, adapters []types.IoAdapter) (uint64, error) {
	hyp, err := hypervisor.GetHypervisor(*ctx.hypervisorPtr)
	if err != nil {
		log.Fatalf("Cannot get hypervisor: %s", err)
	}
	return hyp.CountMemOverhead(name, appUUID,
		int64(fixed.Memory), int64(fixed.VMMMaxMem),
		int64(fixed.MaxCpus), int64(fixed.VCpus),
		adapters, ctx.assignableAdapters, ctx.globalConfig)
}

// runningAdapters is the list of network adapters zedrouter is given: the
// adapters the instance was started with, each with the ACLs of the current
// config where nothing a restart applies has changed (netAdapterChanges, the
// rule the pending warning lists by), since zedrouter applies ACL changes at
// once.
func runningAdapters(running, configured []types.AppNetAdapterConfig) []types.AppNetAdapterConfig {
	adapters := slices.Clone(running)
	for i := range adapters {
		if i < len(configured) && len(netAdapterChanges(adapters[i:i+1], configured[i:i+1])) == 0 {
			adapters[i].ACLs = configured[i].ACLs
		}
	}
	return adapters
}

// publishPendingConfig publishes the app's pending config for debugging:
// next to AppInstanceStatus/<uuid>.json, which holds the running config, so
// a diff of the two shows what waits for a restart or a purge. Nothing
// subscribes to it and zedmanager never reads it back.
func publishPendingConfig(ctx *zedmanagerContext, config types.AppInstanceConfig) {
	key := config.Key()
	if err := ctx.pubAppInstancePendingConfig.Publish(key, pendingConfig(config)); err != nil {
		log.Errorf("publishPendingConfig(%s): %v", key, err)
	}
}
