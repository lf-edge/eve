// Copyright (c) 2020 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package volumemgr

import (
	"fmt"

	"github.com/lf-edge/eve/pkg/pillar/diskmetrics"
	"github.com/lf-edge/eve/pkg/pillar/types"
	"github.com/lf-edge/eve/pkg/pillar/vault"
	"github.com/lf-edge/eve/pkg/pillar/volumehandlers"
	"github.com/lf-edge/eve/pkg/pillar/zfs"
)

// diskSpace is what getDiskSpace works out about the space left on the device.
type diskSpace struct {
	// admission is how many bytes remain for volume and content tree usage.
	// It is what new volumes and content trees are admitted against.
	admission uint64
	// remaining is like admission but does not count as EVE overhead the blocks
	// that the vault filesystem has freed and a scheduled vault trim will
	// release. It is meant for the decision whether the device has run out of
	// disk space, not for admitting new data.
	remaining uint64
	// trimmable and poolAvail are what remaining was derived with, see
	// trimmableVaultSpace.
	trimmable, poolAvail uint64
}

// getRemainingDiskSpace returns how many bytes remain for volume and content
// tree usage, the amount that new volumes and content trees are admitted
// against.
func getRemainingDiskSpace(ctxPtr *volumemgrContext) (uint64, error) {
	space, err := getDiskSpace(ctxPtr, false)
	return space.admission, err
}

// getDiskSpace computes the remaining space. The blocks that a vault trim
// would release are only looked up, and the second value computed, when
// creditTrimmable is set.
func getDiskSpace(ctxPtr *volumemgrContext, creditTrimmable bool) (diskSpace, error) {
	reservedAppDiskUsage := reservedContentTreeDiskUsage(ctxPtr)

	pubVolume := ctxPtr.pubVolumeStatus
	itemsVolume := pubVolume.GetAll()
	for _, iterVolumeStatusJSON := range itemsVolume {
		iterVolumeStatus := iterVolumeStatusJSON.(types.VolumeStatus)
		// we start consume space when moving into CREATING_VOLUME state
		if iterVolumeStatus.State < types.CREATING_VOLUME {
			log.Tracef("Volume %s State %d < CREATING_VOLUME",
				iterVolumeStatus.Key(), iterVolumeStatus.State)
			continue
		}
		reservedAppDiskUsage += volumehandlers.GetVolumeHandler(log, ctxPtr, &iterVolumeStatus).UsageFromStatus()
	}
	deviceDiskUsage, err := diskmetrics.PersistUsageStat(log)
	if err != nil {
		err := fmt.Errorf("Failed to get diskUsage for /persist. err: %s", err)
		log.Error(err)
		return diskSpace{}, err
	}
	// Subtract the current storage for the volumes and content trees, and
	// also /persist/newlog. Dom0DiskReservedSize will take into account
	// the max size for /persist/newlog
	appDiskUsage := currentAppDiskUsage(ctxPtr)
	admission, err := computeRemainingSpace(ctxPtr.globalConfig, deviceDiskUsage,
		appDiskUsage, reservedAppDiskUsage, 0, 0)
	if err != nil {
		log.Errorf("***getRemainingDiskSpace: err: %s", err)
		return diskSpace{}, err
	}
	space := diskSpace{admission: admission, remaining: admission}
	if !creditTrimmable {
		return space, nil
	}
	space.trimmable, space.poolAvail = trimmableVaultSpace()
	if space.trimmable == 0 {
		return space, nil
	}
	space.remaining, err = computeRemainingSpace(ctxPtr.globalConfig,
		deviceDiskUsage, appDiskUsage, reservedAppDiskUsage,
		space.trimmable, space.poolAvail)
	if err != nil {
		log.Errorf("***getRemainingDiskSpace: err: %s", err)
		return diskSpace{}, err
	}
	return space, nil
}

// trimmableVaultSpace returns the blocks the vault filesystem has freed that
// are still held by the storage below it, and the free space of the ZFS pool.
// Both are 0 unless the vault is a zvol, and also when they cannot be
// determined.
func trimmableVaultSpace() (trimmable, poolAvail uint64) {
	trimmable, err := vault.GetHandler(log).TrimmableBytes()
	if err != nil {
		log.Warnf("trimmableVaultSpace: %v", err)
		return 0, 0
	}
	if trimmable == 0 {
		return 0, 0
	}
	poolAvail, err = zfs.GetDatasetAvailableBytes(types.PersistDataset)
	if err != nil {
		log.Warnf("trimmableVaultSpace: %v", err)
		return 0, 0
	}
	return trimmable, poolAvail
}

// computeRemainingSpace is the arithmetic of getDiskSpace, kept free of pubsub
// state so that it can be tested on its own.
//
// The trimmable bytes are blocks that the vault filesystem has freed and will
// reuse, but that the ZFS zvol below it still holds until the next vault trim.
// They are counted in the used space of /persist, hence as EVE overhead. When
// trimmable is not zero they are taken out of that overhead, but only as far as
// the free space of the ZFS pool stays above a margin: the zvol is sparse, so
// the filesystem can still write to blocks that the pool has not allocated yet,
// and the pool running out of space would fail writes of apps that are already
// running.
func computeRemainingSpace(globalConfig *types.ConfigItemValueMap,
	deviceDiskUsage *types.UsageStat, appDiskUsage, reservedAppDiskUsage,
	trimmable, poolAvail uint64) (uint64, error) {
	deviceDiskSize := deviceDiskUsage.Total // This excludes any ZFS reserved space
	var usedByDom0 uint64
	if deviceDiskUsage.Used < appDiskUsage {
		// The appDiskUsage could be several minutes old hence stale
		log.Noticef("dynamic dom0 disk overhead would be negative %d vs. %d",
			deviceDiskUsage.Used, appDiskUsage)
	} else {
		usedByDom0 = deviceDiskUsage.Used - appDiskUsage
	}
	margin := deviceDiskSize / 100 *
		uint64(globalConfig.GlobalValueInt(types.VaultTrimCreditMarginPercent))
	credit := trimCredit(trimmable, poolAvail, margin, usedByDom0)
	if credit > 0 {
		log.Noticef("computeRemainingSpace: not counting %d trimmable bytes as EVE overhead (trimmable %d, pool available %d)",
			credit, trimmable, poolAvail)
		usedByDom0 -= credit
	}
	diskReservedForDom0 := diskmetrics.Dom0DiskReservedSize(log, globalConfig, deviceDiskSize, usedByDom0)
	if deviceDiskSize < diskReservedForDom0 {
		return 0, fmt.Errorf("Total Disk Size(%d) <=  diskReservedForDom0(%d)",
			deviceDiskSize, diskReservedForDom0)
	}
	allowedDeviceDiskSize := deviceDiskSize - diskReservedForDom0
	log.Noticef("getRemainingDiskSpace device total %d used %d free %d, allowed %d reservedAppDiskUsage %d trimmableCredit %d",
		deviceDiskUsage.Total, deviceDiskUsage.Used, deviceDiskUsage.Free,
		allowedDeviceDiskSize, reservedAppDiskUsage, credit)
	if allowedDeviceDiskSize < reservedAppDiskUsage {
		log.Noticef("getRemainingDiskSpace: ZERO (trimmableCredit %d)", credit)
		return 0, nil
	}
	log.Noticef("getRemainingDiskSpace: %d (trimmableCredit %d)",
		allowedDeviceDiskSize-reservedAppDiskUsage, credit)
	return allowedDeviceDiskSize - reservedAppDiskUsage, nil
}

// trimCredit is how much of the trimmable bytes may be left out of the EVE
// overhead: no more than the free space of the pool beyond the margin, and no
// more than the overhead itself.
func trimCredit(trimmable, poolAvail, margin, usedByDom0 uint64) uint64 {
	var room uint64
	if poolAvail > margin {
		room = poolAvail - margin
	}
	return min(trimmable, room, usedByDom0)
}

// reservedContentTreeDiskUsage returns the disk space used by the blobs of
// all content trees in LOADED state or later. Blobs are keyed by sha256 and
// stored once in the CAS even when several content trees reference them (e.g.
// one content tree per app instance using the same image), so each blob is
// counted only once instead of summing ContentTreeStatus.CurrentSize.
func reservedContentTreeDiskUsage(ctxPtr *volumemgrContext) uint64 {
	var reserved uint64
	counted := make(map[string]struct{})

	for _, iterContentTreeStatusJSON := range ctxPtr.pubContentTreeStatus.GetAll() {
		iterContentTreeStatus := iterContentTreeStatusJSON.(types.ContentTreeStatus)
		if iterContentTreeStatus.State < types.LOADED {
			log.Tracef("Content tree %s State %d < LOADED",
				iterContentTreeStatus.Key(), iterContentTreeStatus.State)
			continue
		}
		for _, blobSha := range iterContentTreeStatus.Blobs {
			if _, ok := counted[blobSha]; ok {
				continue
			}
			counted[blobSha] = struct{}{}
			blob := ctxPtr.LookupBlobStatus(blobSha)
			if blob == nil {
				log.Warnf("reservedContentTreeDiskUsage: content tree %s blob %s not found",
					iterContentTreeStatus.Key(), blobSha)
				continue
			}
			reserved += uint64(blob.CurrentSize)
		}
	}
	return reserved
}

// Everything in /persist except these directories/datasets counts
// as EVE overhead.
// Note that we also exclude /persist/newlog here since it maintains its own
// size limit (GlobalValueInt(types.LogRemainToSendMBytes)) the caller
// needs to consider as EVE overhead.
var excludeDirs = append(types.AppPersistPaths, types.NewlogDir)

func currentAppDiskUsage(ctx *volumemgrContext) uint64 {
	// Use the periodically updated DiskMetric
	var appUsage uint64
	for _, dir := range excludeDirs {
		item, err := ctx.pubDiskMetric.Get(types.PathToKey(dir))
		if err != nil {
			log.Warnf("Missing AppUsage directory info for %s", dir)
			continue
		}
		dm := item.(types.DiskMetric)
		appUsage += dm.UsedBytes
	}
	return appUsage
}
