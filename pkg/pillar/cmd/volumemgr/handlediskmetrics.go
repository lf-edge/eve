/*
 * Copyright (c) 2020. Zededa, Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package volumemgr

import (
	"fmt"
	"time"

	"github.com/lf-edge/eve/pkg/pillar/diskmetrics"
	"github.com/lf-edge/eve/pkg/pillar/flextimer"
	"github.com/lf-edge/eve/pkg/pillar/types"
	"github.com/lf-edge/eve/pkg/pillar/volumehandlers"
	"github.com/shirou/gopsutil/disk"
)

func publishDiskMetrics(ctx *volumemgrContext, statuses ...*types.DiskMetric) {
	for _, status := range statuses {
		key := status.Key()
		log.Tracef("publishDiskMetrics(%s)", key)
		pub := ctx.pubDiskMetric
		pub.Publish(key, *status)
		log.Tracef("publishDiskMetrics(%s) Done", key)
	}
}

func unpublishDiskMetrics(ctx *volumemgrContext, statuses ...*types.DiskMetric) {
	for _, status := range statuses {
		key := status.Key()
		log.Tracef("unpublishDiskMetrics(%s)", key)
		pub := ctx.pubDiskMetric
		c, _ := pub.Get(key)
		if c == nil {
			log.Errorf("unpublishDiskMetrics(%s) not found", key)
			continue
		}
		pub.Unpublish(key)
		log.Tracef("unpublishDiskMetrics(%s) Done", key)
	}
}

// diskScanGroup is a kind of disk metric that the disk scan lists in one
// go, so that what a listing leaves out is gone.
type diskScanGroup int

const (
	scanBlockDevices diskScanGroup = iota
	scanLargeFiles
	scanDatasets
)

// unpublishGoneDiskMetrics unpublishes the metrics of group that the last
// listing of group found and this one did not: a disk that was removed, a
// large file that was deleted, a dataset that was destroyed. Call it only
// after a listing that succeeded: a failed one finds nothing. The reported
// paths, measured by every scan, and the PVC metrics, cleaned up where they
// are published, belong to no group and are never touched.
func unpublishGoneDiskMetrics(ctx *volumemgrContext, group diskScanGroup, found []*types.DiskMetric) {
	current := make(map[string]struct{}, len(found))
	for _, metric := range found {
		current[metric.Key()] = struct{}{}
	}
	for key := range ctx.scannedDiskMetrics[group] {
		if _, ok := current[key]; ok {
			continue
		}
		if c, _ := ctx.pubDiskMetric.Get(key); c != nil {
			metric := c.(types.DiskMetric)
			unpublishDiskMetrics(ctx, &metric)
		}
	}
	if ctx.scannedDiskMetrics == nil {
		ctx.scannedDiskMetrics = make(map[diskScanGroup]map[string]struct{})
	}
	ctx.scannedDiskMetrics[group] = current
}

func lookupDiskMetric(ctx *volumemgrContext, key string) *types.DiskMetric {
	key = types.PathToKey(key)
	log.Tracef("lookupDiskMetric(%s)", key)
	pub := ctx.pubDiskMetric
	c, _ := pub.Get(key)
	if c == nil {
		log.Tracef("lookupDiskMetric(%s) not found", key)
		return nil
	}
	status := c.(types.DiskMetric)
	log.Tracef("lookupDiskMetric(%s) Done", key)
	return &status
}

func publishAppDiskMetrics(ctx *volumemgrContext, statuses ...*types.AppDiskMetric) {
	for _, status := range statuses {
		key := status.Key()
		log.Tracef("publishAppDiskMetrics(%s)", key)
		pub := ctx.pubAppDiskMetric
		pub.Publish(key, *status)
		log.Tracef("publishAppDiskMetrics(%s) Done", key)
	}
}

func unpublishAppDiskMetrics(ctx *volumemgrContext, statuses ...*types.AppDiskMetric) {
	for _, status := range statuses {
		key := status.Key()
		log.Tracef("unpublishAppDiskMetrics(%s)", key)
		pub := ctx.pubAppDiskMetric
		c, _ := pub.Get(key)
		if c == nil {
			log.Errorf("unpublishAppDiskMetrics(%s) not found", key)
			continue
		}
		pub.Unpublish(key)
		log.Tracef("unpublishAppDiskMetrics(%s) Done", key)
	}
}

func lookupAppDiskMetric(ctx *volumemgrContext, key string) *types.AppDiskMetric {
	key = types.PathToKey(key)
	log.Tracef("lookupAppDiskMetric(%s)", key)
	pub := ctx.pubAppDiskMetric
	c, _ := pub.Get(key)
	if c == nil {
		log.Tracef("lookupAppDiskMetric(%s) not found", key)
		return nil
	}
	status := c.(types.AppDiskMetric)
	log.Tracef("lookupAppDiskMetric(%s) Done", key)
	return &status
}

// diskMetricsTimerTask calculates and publishes disk metrics periodically.
// The remaining space nodeagent uses to decide on MaintenanceMode is reported
// by volumeMgrStatusTask, which reads the metrics published here.
func diskMetricsTimerTask(ctx *volumemgrContext, handleChannel chan interface{}) {
	log.Functionln("starting report diskMetricsTimerTask timer task")

	wdName := agentName + "metrics"
	ctx.ps.StillRunning(wdName, warningTime, errorTime)
	ctx.ps.RegisterFileWatchdog(wdName)

	createOrUpdateDiskMetrics(ctx, wdName)

	diskMetricInterval := time.Duration(ctx.globalConfig.GlobalValueInt(types.DiskScanMetricInterval)) * time.Second
	max := float64(diskMetricInterval)
	min := max * 0.3
	diskMetricTicker := flextimer.NewRangeTicker(time.Duration(min), time.Duration(max))
	// Return handle to caller
	handleChannel <- diskMetricTicker

	// Run a periodic timer so we always update StillRunning
	stillRunning := time.NewTicker(25 * time.Second)
	ctx.ps.StillRunning(wdName, warningTime, errorTime)

	for {
		select {
		case <-diskMetricTicker.C:
			start := time.Now()
			createOrUpdateDiskMetrics(ctx, wdName)
			createOrUpdatePvcDiskMetrics(ctx)
			ctx.ps.CheckMaxTimeTopic(wdName, "createOrUpdateDiskMetrics", start,
				warningTime, errorTime)

		case <-stillRunning.C:
		}
		ctx.ps.StillRunning(wdName, warningTime, errorTime)
	}
}

// createOrUpdateDiskMetrics creates or updates metrics for all disks, mountpaths and volumeStatuses
func createOrUpdateDiskMetrics(ctx *volumemgrContext, wdName string) {
	log.Functionf("createOrUpdateDiskMetrics")
	var diskMetricList []*types.DiskMetric
	startPubTime := time.Now()

	// Measuring a single directory can take longer than the watchdog tolerates,
	// so the walks report progress as they go rather than only between paths.
	wdTick := func() { ctx.ps.StillRunning(wdName, warningTime, errorTime) }

	// The metrics of each group whose listing succeeded, for
	// unpublishGoneDiskMetrics.
	listed := make(map[diskScanGroup][]*types.DiskMetric)

	disks, err := diskmetrics.FindDisksPartitions(log)
	if err != nil {
		log.Errorf("createOrUpdateDiskMetrics: %v", err)
	} else {
		listed[scanBlockDevices] = []*types.DiskMetric{}
	}
	for _, d := range disks {
		ctx.ps.StillRunning(wdName, warningTime, errorTime)
		log.Tracef("createOrUpdateDiskMetrics: Disk/partition %s size %d", d.Name, d.Size)
		var metric *types.DiskMetric
		metric = lookupDiskMetric(ctx, d.Name)
		if metric == nil {
			log.Functionf("createOrUpdateDiskMetrics: creating new DiskMetric for %s", d.Name)
			metric = &(types.DiskMetric{DiskPath: d.Name, IsDir: false})
		} else {
			log.Functionf("createOrUpdateDiskMetrics: updating DiskMetric for %s", d.Name)
		}
		metric.TotalBytes = d.Size
		metric.PartitionLabel = d.PartitionLabel
		metric.PartitionType = d.PartitionType
		metric.PartitionUUID = d.PartitionUUID
		stat, err := disk.IOCounters(d.Name)
		if err == nil {
			metric.ReadBytes = stat[d.Name].ReadBytes
			metric.WriteBytes = stat[d.Name].WriteBytes
			metric.ReadCount = stat[d.Name].ReadCount
			metric.WriteCount = stat[d.Name].WriteCount
		}
		// XXX do we have a mountpath? Combine with paths below if same?
		diskMetricList = append(diskMetricList, metric)
		listed[scanBlockDevices] = append(listed[scanBlockDevices], metric)
	}

	var persistUsage uint64
	for _, path := range types.ReportDiskPaths {
		var u *types.UsageStat
		var err error
		ctx.ps.StillRunning(wdName, warningTime, errorTime)
		if path == types.PersistDir {
			// dedicated handler for PersistDir as we have to use PersistType dependent calculations
			u, err = diskmetrics.PersistUsageStat(log)
			if err != nil {
				// Happens e.g., if we don't have a /persist
				log.Errorf("createOrUpdateDiskMetrics: persistUsageStat: %s", err)
				continue
			}
			// We can not run diskmetrics.SizeFromDir("/persist") below in reportDirPaths, get the usage
			// data here for persistUsage
			persistUsage = u.Used
		} else {
			usage, err := disk.Usage(path)
			if err != nil {
				// Happens e.g., if we don't have a /persist
				log.Errorf("createOrUpdateDiskMetrics: disk.Usage: %s", err)
				continue
			}
			u = &types.UsageStat{
				Total: usage.Total,
				Used:  usage.Used,
				Free:  usage.Free,
			}
		}
		log.Tracef("createOrUpdateDiskMetrics: Path %s total %d used %d free %d",
			path, u.Total, u.Used, u.Free)
		var metric *types.DiskMetric
		metric = lookupDiskMetric(ctx, path)
		if metric == nil {
			log.Functionf("createOrUpdateDiskMetrics: creating new DiskMetric for %s", path)
			metric = &(types.DiskMetric{DiskPath: path, IsDir: true})
		} else {
			log.Functionf("createOrUpdateDiskMetrics: updating DiskMetric for %s", path)
		}
		metric.TotalBytes = u.Total
		metric.UsedBytes = u.Used
		metric.FreeBytes = u.Free
		diskMetricList = append(diskMetricList, metric)
	}
	log.Tracef("createOrUpdateDiskMetrics: persistUsage %d, elapse sec %v", persistUsage, time.Since(startPubTime).Seconds())

	for _, path := range types.ReportDirPaths {
		ctx.ps.StillRunning(wdName, warningTime, errorTime)
		usage, err := diskmetrics.DirUsage(log, path, wdTick)
		log.Tracef("createOrUpdateDiskMetrics: ReportDirPath %s usage %d err %v", path, usage, err)
		if err != nil {
			// Do not report
			continue
		}
		var metric *types.DiskMetric
		metric = lookupDiskMetric(ctx, path)
		if metric == nil {
			log.Functionf("createOrUpdateDiskMetrics: creating new DiskMetric for %s", path)
			metric = &(types.DiskMetric{DiskPath: path, IsDir: true})
		} else {
			log.Functionf("createOrUpdateDiskMetrics: updating DiskMetric for %s", path)
		}

		metric.UsedBytes = usage

		diskMetricList = append(diskMetricList, metric)
	}
	log.Tracef("createOrUpdateDiskMetrics: DirPaths in persist, elapse sec %v", time.Since(startPubTime).Seconds())

	for _, path := range types.AppPersistPaths {
		ctx.ps.StillRunning(wdName, warningTime, errorTime)
		usage, err := diskmetrics.DirUsage(log, path, wdTick)
		log.Tracef("createOrUpdateDiskMetrics: AppPersistPath %s usage %d err %v", path, usage, err)
		if err != nil {
			// Do not report
			continue
		}
		var metric *types.DiskMetric
		metric = lookupDiskMetric(ctx, path)
		if metric == nil {
			log.Functionf("createOrUpdateDiskMetrics: creating new DiskMetric for %s", path)
			metric = &(types.DiskMetric{DiskPath: path, IsDir: true})
		} else {
			log.Functionf("createOrUpdateDiskMetrics: updating DiskMetric for %s", path)
		}

		metric.UsedBytes = usage

		diskMetricList = append(diskMetricList, metric)
	}
	// Walk all of /persist and look for files above 1 Mbyte in size which
	// are not under one of the paths already reported.
	var excludeDirs []string
	excludeDirs = append(excludeDirs, types.ReportDirPaths...)
	excludeDirs = append(excludeDirs, types.AppPersistPaths...)
	list, err := diskmetrics.FindLargeFiles(types.PersistDir, 1024*1024,
		excludeDirs, wdTick)
	if err != nil {
		log.Errorf("FindLargeFiles Failed: %s", err)
	} else {
		listed[scanLargeFiles] = []*types.DiskMetric{}
		for _, item := range list {
			metric := &(types.DiskMetric{
				DiskPath:  item.Path,
				UsedBytes: uint64(item.Size),
				IsDir:     false,
			})
			diskMetricList = append(diskMetricList, metric)
			listed[scanLargeFiles] = append(listed[scanLargeFiles], metric)
		}
	}

	// If we have ZFS dataset, report their info from the ZFS perspective.
	// The enumeration waits for any other agent already inside libzfs, so
	// report liveness before entering it rather than only after publishing.
	if handler := volumehandlers.GetZFSVolumeHandler(log, ctx); handler != nil {
		ctx.ps.StillRunning(wdName, warningTime, errorTime)
		items, err := handler.GetAllDataSets()
		if err != nil {
			log.Error(err)
		} else {
			listed[scanDatasets] = []*types.DiskMetric{}
			for _, img := range items {
				metric := &types.DiskMetric{
					DiskPath:   "dataset " + img.Filename,
					TotalBytes: img.VirtualSize,
					UsedBytes:  img.ActualSize,
					IsDir:      true,
				}
				diskMetricList = append(diskMetricList, metric)
				listed[scanDatasets] = append(listed[scanDatasets], metric)
			}
		}
	}

	publishDiskMetrics(ctx, diskMetricList...)
	for group, found := range listed {
		unpublishGoneDiskMetrics(ctx, group, found)
	}
	for _, volumeStatus := range getAllVolumeStatus(ctx) {
		ctx.ps.StillRunning(wdName, warningTime, errorTime)
		if err := createOrUpdateAppDiskMetrics(ctx, wdName, volumeStatus); err != nil {
			log.Errorf("CreateOrUpdateCommonDiskMetrics: exception while publishing diskmetric. %s", err.Error())
		}
	}
}

func createOrUpdateAppDiskMetrics(ctx *volumemgrContext, wdName string, volumeStatus *types.VolumeStatus) error {
	log.Functionf("createOrUpdateAppDiskMetrics(%s, %s)", volumeStatus.VolumeID, volumeStatus.FileLocation)
	if volumeStatus.FileLocation == "" {
		if !ctx.hvTypeKube {
			// Nothing we can do? XXX can we retrieve size from CAS?
			return nil
		} else {
			// Kubevirt eve volumes have no location on /persist, they are PVCs
			volumeStatus.FileLocation = volumeStatus.GetPVCName()
		}
	}
	// Some handlers (csi) can have http timeouts, update the watchdog
	ctx.ps.StillRunning(wdName, warningTime, errorTime)
	actualSize, maxSize, diskType, dirtyFlag, err := volumehandlers.GetVolumeHandler(log, ctx, volumeStatus).GetVolumeDetails()
	if err != nil {
		err = fmt.Errorf("createOrUpdateAppDiskMetrics(%s, %s): exception while getting volume size. %s",
			volumeStatus.VolumeID, volumeStatus.FileLocation, err)
		log.Error(err.Error())
		return err
	}
	appDiskMetric := types.AppDiskMetric{DiskPath: volumeStatus.FileLocation,
		ProvisionedBytes: maxSize,
		UsedBytes:        actualSize,
		DiskType:         diskType,
		Dirty:            dirtyFlag,
	}
	publishAppDiskMetrics(ctx, &appDiskMetric)
	return nil
}
