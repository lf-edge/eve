// Copyright (c) 2018-2024 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package diskmetrics

// #include <sys/param.h>
import "C"

import (
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/containerd/containerd/mount"
	"github.com/lf-edge/eve/pkg/pillar/base"
	"github.com/lf-edge/eve/pkg/pillar/types"
	"github.com/lf-edge/eve/pkg/pillar/utils/persist"
	"github.com/lf-edge/eve/pkg/pillar/zfs"
	"github.com/shirou/gopsutil/disk"
)

// StatAllocatedBytes returns the allocated size of a file in bytes
// This value will be less than fileInfo.Size() for thinly allocated files
func StatAllocatedBytes(path string) (uint64, error) {
	var stat syscall.Stat_t
	err := syscall.Stat(path, &stat)
	if err != nil {
		return uint64(0), err
	}
	// From POSIX standard for st_blocks block size:
	// Traditionally, some implementations defined
	// the multiplier for st_blocks in <sys/param.h>
	// as the symbol DEV_BSIZE.
	return uint64(stat.Blocks * C.DEV_BSIZE), nil
}

// walkTickInterval bounds how often a walk reports progress. Reporting per
// directory entry would cost more than the walk itself, while the watchdog
// tolerates minutes of silence, so seconds of granularity are ample.
const walkTickInterval = 5 * time.Second

// walkHeartbeat rate-limits the progress callback threaded through a directory
// walk. A nil *walkHeartbeat is usable and reports nothing.
type walkHeartbeat struct {
	tick func()
	next time.Time
}

func newWalkHeartbeat(tick func()) *walkHeartbeat {
	if tick == nil {
		return nil
	}
	return &walkHeartbeat{tick: tick}
}

func (h *walkHeartbeat) beat() {
	if h == nil {
		return
	}
	now := time.Now()
	if now.Before(h.next) {
		return
	}
	h.next = now.Add(walkTickInterval)
	h.tick()
}

// SizeFromDir performs a du -s equivalent operation.
// Didn't use os.ReadDir and filepath.Walk because they sort (quick_sort) all files per directory
// which is an unnecessary costly operation.
// tick, when not nil, is called as the walk advances, at most once every
// walkTickInterval; a caller whose goroutine is watched by the watchdog uses it
// to report liveness while measuring a tree that takes minutes. It fires only
// after a directory read returns, so a walk stuck in the kernel stays silent and
// the watchdog still catches it.
func SizeFromDir(log *base.LogObject, dirname string, tick func()) (uint64, error) {
	return sizeFromDir(log, dirname, newWalkHeartbeat(tick))
}

// deviceOf returns the device a file lives on; a variable so tests can
// simulate a mount.
var deviceOf = func(fi os.FileInfo) (uint64, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return uint64(st.Dev), true //nolint:unconvert // Dev is not uint64 on every arch
}

// isKube reports whether this is EVE-K; a variable so tests can choose.
var isKube = base.IsHVTypeKube

// dirWalk is the state of one sizeFromDir walk.
type dirWalk struct {
	hb *walkHeartbeat
	// dev is the starting directory's device, when haveDev says the walk
	// stays on it.
	dev     uint64
	haveDev bool
	// seen holds the files with several hard links counted so far; nil
	// when each link counts.
	seen map[fileID]struct{}
}

// fileID identifies a file by device and inode.
type fileID struct {
	dev, ino uint64
}

// sizeFromDir walks like du -x under EVE-K: it stays on the starting
// directory's filesystem and counts a file with several hard links once.
// The layers containerd's EROFS snapshotter mounts under
// /persist/vault/containerd are visible here, and counting their files
// would report their uncompressed size; and the copy kube-init makes of
// the system images before a reboot hard-links each snapshot's
// layer.erofs to its content-store blob.
func sizeFromDir(log *base.LogObject, dirname string, hb *walkHeartbeat) (uint64, error) {
	fileInfo, err := os.Stat(dirname)
	if err != nil {
		err = fmt.Errorf("Stat %s: %v", dirname, err)
		return 0, err
	}
	if !fileInfo.IsDir() {
		return uint64(fileInfo.Size()), nil
	}
	w := &dirWalk{hb: hb}
	if isKube() {
		w.dev, w.haveDev = deviceOf(fileInfo)
		w.seen = make(map[fileID]struct{})
	}
	return w.size(log, dirname)
}

// countedBefore reports whether fi is a file with several hard links that
// the walk has counted already, and records it otherwise.
func (w *dirWalk) countedBefore(fi os.FileInfo) bool {
	if w.seen == nil {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Nlink < 2 {
		return false
	}
	id := fileID{dev: uint64(st.Dev), ino: st.Ino} //nolint:unconvert // Dev is not uint64 on every arch
	if _, ok := w.seen[id]; ok {
		return true
	}
	w.seen[id] = struct{}{}
	return false
}

func (w *dirWalk) size(log *base.LogObject, dirname string) (uint64, error) {
	var totalUsed uint64
	f, err := os.Open(dirname)
	if err != nil {
		err = fmt.Errorf("Exception while opening %s: %v", dirname, err)
		return totalUsed, err
	}
	defer func() {
		if err := f.Close(); err != nil {
			log.Errorf("cannot close dir %s: %s", dirname, err)
		}
	}()
	for {
		locations, err := f.Readdir(10)
		if err == io.EOF {
			break
		}
		if err != nil {
			return totalUsed, err
		}
		w.hb.beat()
		for _, location := range locations {
			filename := dirname + "/" + location.Name()
			log.Tracef("Looking in %s\n", filename)
			if location.IsDir() {
				if w.haveDev {
					if d, ok := deviceOf(location); ok && d != w.dev {
						log.Tracef("Skipping %s on another filesystem\n", filename)
						continue
					}
				}
				size, _ := w.size(log, filename)
				log.Tracef("Dir %s size %d\n", filename, size)
				totalUsed += size
			} else if w.countedBefore(location) {
				log.Tracef("File %s counted already\n", filename)
			} else {
				// The selection of these two persist directories is intended to pick a balance
				// between:
				// 		- calling syscall.Stat() on every file which is heavy on time and compute
				//		- not calling syscall.Stat() on anything which can overestimate storage allocated
				//			because the difference between allocated and provisioned storage is
				//			not accounted for.
				//
				// It is believed that the majority of sparsefile usage (by provisioned GB)
				// will be in the clear and vault volumes base directories so a lot of compute time
				// can be saved by not checking detailed allocated bytes information in deeper
				// directories.
				if strings.HasPrefix(dirname, types.VolumeEncryptedDirName) ||
					strings.HasPrefix(dirname, types.VolumeClearDirName) {
					// FileInfo.Size() returns the provisioned size
					// Sparse files will have a smaller allocated size than provisioned
					// Use full syscall.Stat_t to get the allocated size
					allocatedBytes, err := StatAllocatedBytes(filename)
					if err != nil {
						allocatedBytes = uint64(location.Size())
					}
					// Fully Allocated: don't use allocated bytes
					// stat math of %b*%B as it will over-account space
					if allocatedBytes >= uint64(location.Size()) {
						allocatedBytes = uint64(location.Size())
					}
					log.Tracef("File %s Size %d\n", filename, allocatedBytes)
					totalUsed += allocatedBytes
				} else {
					log.Tracef("File %s Size %d\n", filename, location.Size())
					totalUsed += uint64(location.Size())
				}
			}
		}
	}
	return totalUsed, nil
}

// PartitionSize - Given "sdb1" return the size of the partition; "sdb"
// to size of disk. Returns size and a bool to indicate that it is a partition.
func PartitionSize(log *base.LogObject, part string) (uint64, bool) {
	out, err := base.Exec(log, "lsblk", "-nbdo", "SIZE", "/dev/"+part).Output()
	if err != nil {
		log.Errorf("lsblk -nbdo SIZE %s failed %s\n", "/dev/"+part, err)
		return 0, false
	}
	res := strings.Split(string(out), "\n")
	val, err := strconv.ParseUint(strings.TrimSpace(res[0]), 10, 64)
	if err != nil {
		log.Errorf("parseUint(%s) failed %s\n", strings.TrimSpace(res[0]), err)
		return 0, false
	}
	isPart := strings.EqualFold(diskType(log, part), "part")
	return val, isPart
}

// diskType returns a string like "disk", "part", "loop"
func diskType(log *base.LogObject, part string) string {
	out, err := base.Exec(log, "lsblk", "-nbdo", "TYPE", "/dev/"+part).Output()
	if err != nil {
		log.Errorf("lsblk -nbdo TYPE %s failed %s\n", "/dev/"+part, err)
		return ""
	}
	return strings.TrimSpace(string(out))
}

// DiskPartition is a block device or partition discovered by lsblk,
// optionally enriched with GPT identity fields.
type DiskPartition struct {
	Name           string // E.g., "sda3"
	PartitionLabel string // GPT PARTLABEL; "" for non-GPT
	PartitionType  string // GPT partition type GUID; "" for non-GPT
	PartitionUUID  string // GPT PARTUUID; "" for non-GPT
}

// FindDisksPartitions returns every block device and partition the kernel
// exposes, enriched with GPT identity when available. Whole-disk entries
// and partitions on non-GPT disks leave the partition* fields empty.
func FindDisksPartitions(log *base.LogObject) []DiskPartition {
	out, err := base.Exec(log, "lsblk", "-J", "-l",
		"-o", "NAME,PARTLABEL,PARTTYPE,PARTUUID").Output()
	if err != nil {
		log.Errorf("lsblk -J -l -o NAME,PARTLABEL,PARTTYPE,PARTUUID failed: %s", err)
		return nil
	}
	parts, err := parseLsblkPartitions(out)
	if err != nil {
		log.Errorf("lsblk JSON decode failed: %s", err)
		return nil
	}
	return parts
}

// parseLsblkPartitions decodes the JSON produced by
// `lsblk -J -l -o NAME,PARTLABEL,PARTTYPE,PARTUUID` into DiskPartition
// records. Split out from FindDisksPartitions so the parsing can be
// unit-tested without shelling out to lsblk.
func parseLsblkPartitions(out []byte) ([]DiskPartition, error) {
	var parsed struct {
		BlockDevices []struct {
			Name      string `json:"name"`
			PartLabel string `json:"partlabel"`
			PartType  string `json:"parttype"`
			PartUUID  string `json:"partuuid"`
		} `json:"blockdevices"`
	}
	if err := json.Unmarshal(out, &parsed); err != nil {
		return nil, err
	}
	result := make([]DiskPartition, 0, len(parsed.BlockDevices))
	for _, e := range parsed.BlockDevices {
		result = append(result, DiskPartition{
			Name:           e.Name,
			PartitionLabel: e.PartLabel,
			PartitionType:  e.PartType,
			PartitionUUID:  e.PartUUID,
		})
	}
	return result, nil
}

// FindLargestDisk determines the name of the largest disk
// The assumption is that this is not a removalable disk like a USB disk
// with the installer image
func FindLargestDisk(log *base.LogObject) string {

	var maxsize uint64
	var maxdisk string
	disksAndPartitions := FindDisksPartitions(log)
	for _, part := range disksAndPartitions {
		if !strings.EqualFold(diskType(log, part.Name), "disk") {
			continue
		}
		size, _ := PartitionSize(log, part.Name)
		if size > maxsize {
			maxsize = size
			maxdisk = part.Name
		}
	}
	return maxdisk
}

// DirUsage calculates usage of directory.
// When dir holds a whole filesystem, usage comes from that filesystem - one
// dataset query for ZFS, one statfs otherwise - rather than from walking the
// tree. Anything else is walked with SizeFromDir, which is what tick is for.
func DirUsage(log *base.LogObject, dir string, tick func()) (uint64, error) {
	mi, err := mount.Lookup(dir)
	if err != nil {
		// Lookup do not return error in case of dir is not mountpoint
		// it returns the longest found parent mountpoint for provided dir
		log.Errorf("dirUsage: Lookup returns error (%s), fallback to SizeFromDir", err)
		return SizeFromDir(log, dir, tick)
	}
	if isWholeFilesystem(mi, dir) {
		// The dataset name is derived from the path, which only holds inside
		// the persist pool.
		if mi.FSType == types.PersistZFS.String() &&
			strings.HasPrefix(dir, types.PersistDir) {
			usageStat, err := zfs.GetDatasetUsageStat(strings.TrimPrefix(dir, "/"))
			if err != nil {
				return 0, err
			}
			return usageStat.Used, nil
		}
		usage, err := disk.Usage(dir)
		if err == nil {
			return usage.Used, nil
		}
		log.Errorf("dirUsage: disk.Usage(%s) returns error (%s), fallback to SizeFromDir",
			dir, err)
	}
	return SizeFromDir(log, dir, tick)
}

// isWholeFilesystem reports whether mi describes a filesystem mounted in its
// entirety at dir, so that filesystem-wide usage accounts for exactly the tree
// under dir. A Root other than "/" is a bind mount of a subtree, whose backing
// filesystem also holds data outside dir.
func isWholeFilesystem(mi mount.Info, dir string) bool {
	return mi.Mountpoint == dir && mi.Root == "/"
}

// Dom0DiskReservedSize returns reserved space for EVE-OS
// We check that the currently used aka dynamic number does not exceed
// the statically configured percentage and number
func Dom0DiskReservedSize(log *base.LogObject, globalConfig *types.ConfigItemValueMap, deviceDiskSize uint64, dynamicUsedByDom0 uint64) uint64 {
	dom0MinDiskUsagePercent := globalConfig.GlobalValueInt(
		types.Dom0MinDiskUsagePercent)
	diskReservedForDom0 := uint64(float64(deviceDiskSize) *
		(float64(dom0MinDiskUsagePercent) * 0.01))
	staticMaxDom0DiskSize := uint64(globalConfig.GlobalValueInt(
		types.Dom0DiskUsageMaxBytes))
	// The config item is in MBytes. newlogd clamps its own quota to a tenth
	// of /persist, so anything above that could never be used.
	newlogReserved := min(
		1000000*uint64(globalConfig.GlobalValueInt(types.LogRemainToSendMBytes)),
		deviceDiskSize/10)
	// Always leave space for /persist/newlogd
	maxDom0DiskSize := newlogReserved
	// Select the larger of the current overhead usage and the configured
	// max overhead. If using the static then ensure that we do not exceed
	// the dom0MinDiskUsagePercent percentage of /persist
	if staticMaxDom0DiskSize < dynamicUsedByDom0 {
		log.Noticef("Dom0DiskReservedSize using dynamic %d",
			dynamicUsedByDom0)
		maxDom0DiskSize += dynamicUsedByDom0
	} else if diskReservedForDom0 > staticMaxDom0DiskSize {
		maxDom0DiskSize += staticMaxDom0DiskSize
		log.Noticef("Dom0DiskReservedSize using static %d",
			staticMaxDom0DiskSize)
	} else {
		log.Noticef("Dom0DiskReservedSize %d percent of %d = %d, HIT max %d",
			dom0MinDiskUsagePercent, deviceDiskSize, diskReservedForDom0, maxDom0DiskSize)
		maxDom0DiskSize += diskReservedForDom0
	}
	return maxDom0DiskSize
}

// PersistUsageStat returns usage stat for persist
// We need to handle ZFS differently since the mounted /persist does not indicate
// usage of zvols and snapshots
// Note that we subtract usage of persist/reserved dataset (about 20% of persist capacity)
func PersistUsageStat(log *base.LogObject) (*types.UsageStat, error) {
	if persist.ReadPersistType() != types.PersistZFS {
		deviceDiskUsage, err := disk.Usage(types.PersistDir)
		if err != nil {
			return nil, err
		}
		usageStat := &types.UsageStat{
			Total: deviceDiskUsage.Total,
			Used:  deviceDiskUsage.Used,
			Free:  deviceDiskUsage.Free,
		}
		return usageStat, nil
	}
	usageStat, err := zfs.GetDatasetUsageStat(types.PersistDataset)
	if err != nil {
		return nil, err
	}
	usageStatReserved, err := zfs.GetDatasetUsageStat(types.PersistReservedDataset)
	if err != nil {
		log.Errorf("GetDatasetUsageStat: %s", err)
	} else {
		// subtract reserved dataset Total from persist Total
		// we use LogicalUsed for usageStat.Total of persist for usageStat.Free calculation
		// so need to subtract
		usageStat.Free -= usageStatReserved.Total
		usageStat.Total -= usageStatReserved.Total
	}
	return usageStat, nil
}

// PathAndSize is returned by FindLargeFiles
type PathAndSize struct {
	Path string
	Size int64
}

// FindLargeFiles walks a directory and reports all files larger than minSize
// unless they are in an excluded (sub)directory.
// tick has the same meaning as in SizeFromDir.
func FindLargeFiles(root string, minSize int64, excludePaths []string,
	tick func()) ([]PathAndSize, error) {
	var list []PathAndSize
	hb := newWalkHeartbeat(tick)
	walkErr := filepath.WalkDir(filepath.Clean(root), func(path string, di fs.DirEntry, err error) error {
		// if there is any problem with path we stop
		if err != nil {
			return err
		}
		hb.beat()

		// Part of excludePath?
		for _, ex := range excludePaths {
			if filepath.HasPrefix(path, ex) {
				return filepath.SkipDir
			}
		}
		// We don't report any directories
		if di.IsDir() {
			return nil
		}

		info, err := os.Stat(path)
		if err != nil {
			if !os.IsNotExist(err) {
				return err
			}
			// Ignore if a file disappeared while we walk
			return nil
		}
		if info.Size() > minSize {
			list = append(list,
				PathAndSize{Path: path, Size: info.Size()})
		}
		return nil
	})

	return list, walkErr
}
