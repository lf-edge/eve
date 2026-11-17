// Copyright (c) 2017-2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

// zboot APIs for IMGA  & IMGB

package zboot

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/lf-edge/edge-containers/pkg/registry"
	"github.com/lf-edge/eve/pkg/pillar/base"
	"github.com/lf-edge/eve/pkg/pillar/cas"
	"github.com/lf-edge/eve/pkg/pillar/types"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"github.com/sirupsen/logrus" // Used for log.Fatal only
)

// MountFlags used in zbootMount calls
type MountFlags uint

const (
	// MountFlagRDONLY readOnly mount
	MountFlagRDONLY MountFlags = 0x01
	casClientType              = "containerd"
)

// mutex for zboot/dd APIs
// XXX not bullet proof since this can be invoked by different agents/processes
var zbootMutex *sync.Mutex

// validPartitionLabels is cached list of valid partition labels for this platform
var validPartitionLabels []string

func init() {
	zbootMutex = new(sync.Mutex)
	if zbootMutex == nil {
		logrus.Fatal("Mutex Init")
	}

	// Initialize valid partition labels
	validPartitionLabels = []string{"IMGA", "IMGB"}
	logrus.Infof("zboot: initialized valid partitions: %v", validPartitionLabels)
}

// GetValidPartitionLabels returns list of valid partition names for this platform
func GetValidPartitionLabels() []string {
	return validPartitionLabels
}

// Reset routine
// it runs reboot -n -f
func Reset(log *base.LogObject) {
	_, err := execWithRetry(log, "zboot", "reset")
	if err != nil {
		logrus.Fatalf("zboot reset: err %v\n", err)
	}
}

// Poweroff routine
// it runs poweroff -f
func Poweroff(log *base.LogObject) {
	_, err := execWithRetry(log, "zboot", "poweroff")
	if err != nil {
		logrus.Fatalf("zboot poweroff: err %v\n", err)
	}
}

// If log is nil there is no logging
func execWithRetry(log *base.LogObject, command string, args ...string) ([]byte, error) {
	retrySignals := map[syscall.Signal]struct{}{
		syscall.SIGUSR1: {},
		syscall.SIGUSR2: {},
	}

	for {
		out, done, err := execWithTimeout(log, command, args...)
		execErr, isExecErr := err.(*exec.ExitError)
		if isExecErr {
			waitStatus := execErr.Sys().(syscall.WaitStatus)
			_, doRetrySignal := retrySignals[waitStatus.Signal()]
			if doRetrySignal {
				if log != nil {
					log.Errorf("Retrying %s %v because of signal %s", command, args, waitStatus.Signal())
				}
				continue
			}
		}
		if err != nil {
			return out, err
		}
		if done {
			return out, nil
		}
		if log != nil {
			log.Errorf("Retrying %s %v", command, args)
		}
	}
}

// If log is nil there is no logging
func execWithTimeout(log *base.LogObject, command string, args ...string) ([]byte, bool, error) {

	if log != nil {
		log.Functionf("Waiting for zbootMutex.lock for %s %+v\n",
			command, args)
	}
	zbootMutex.Lock()
	if log != nil {
		log.Functionf("Got zbootMutex.lock. Executing %s %+v\n",
			command, args)
	}
	// initialize context after getting lock
	// it uses the current time on initialization step
	// Handle slow zboot due to bad disks by waiting for a while
	ctx, cancel := context.WithTimeout(context.Background(),
		30*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, command, args...)

	out, err := cmd.Output()

	zbootMutex.Unlock()
	if log != nil {
		log.Functionf("Released zbootMutex.lock for %s %+v\n",
			command, args)
	}

	if ctx.Err() == context.DeadlineExceeded {
		return nil, false, nil
	}
	return out, true, err
}

// Cache since it never changes on a running system
// XXX lsblk seems to hang in kernel so avoid calling zboot curpart more
// than once per process.
var currentPartition string

// SetCurpart set current partition to curpart
func SetCurpart(curpart string) {
	currentPartition = curpart
}

// partition routines

// GetCurrentPartition determine current active partition
func GetCurrentPartition() string {
	if currentPartition != "" {
		return currentPartition
	}
	ret, err := execWithRetry(nil, "zboot", "curpart")
	if err != nil {
		logrus.Fatalf("zboot curpart: err %v\n", err)
	}

	partName := string(ret)
	partName = strings.TrimSpace(partName)
	validatePartitionLabel(partName)
	currentPartition = partName
	return partName
}

// GetOtherPartition get the partition that is not currently active
func GetOtherPartition() string {

	partName := GetCurrentPartition()

	switch partName {
	case "IMGA":
		partName = "IMGB"
	case "IMGB":
		partName = "IMGA"
	default:
		logrus.Fatalf("GetOtherPartition unknown partName %s\n", partName)
	}
	return partName
}

// IsValidPartitionLabel returns true if the partition name is valid for this platform
func IsValidPartitionLabel(partName string) bool {
	partName = strings.TrimSpace(partName)
	validNames := GetValidPartitionLabels()
	return slices.Contains(validNames, partName)
}

func validatePartitionLabel(partName string) {
	if IsValidPartitionLabel(partName) {
		return
	}
	errStr := fmt.Sprintf("invalid partition %s", partName)
	logrus.Fatal(errStr)
}

func validatePartitionState(partState string) {
	if partState == "active" || partState == "inprogress" ||
		partState == "unused" || partState == "updating" {
		return
	}
	errStr := fmt.Sprintf("invalid partition state %s", partState)
	logrus.Fatal(errStr)
}

// IsCurrentPartition determine if partName is the currently active partition
func IsCurrentPartition(partName string) bool {
	validatePartitionLabel(partName)
	curPartName := GetCurrentPartition()
	return curPartName == partName
}

// IsOtherPartition determine if partName is the other, not-currently-active, partition
func IsOtherPartition(partName string) bool {
	validatePartitionLabel(partName)
	otherPartName := GetOtherPartition()
	return otherPartName == partName
}

//  get/set api routines

// GetPartitionState get the state of partition partName
func GetPartitionState(partName string) string {

	validatePartitionLabel(partName)
	ret, err := execWithRetry(nil, "zboot", "partstate", partName)
	if err != nil {
		logrus.Fatalf("zboot partstate %s: err %v\n", partName, err)
	}
	partState := string(ret)
	partState = strings.TrimSpace(partState)
	return partState
}

// IsPartitionState determine if partition partName is in the state partState
func IsPartitionState(partName string, partState string) bool {

	validatePartitionLabel(partName)
	validatePartitionState(partState)

	curPartState := GetPartitionState(partName)
	res := curPartState == partState
	return res
}

func setPartitionState(log *base.LogObject, partName string, partState string) {

	log.Functionf("setPartitionState(%s, %s)\n", partName, partState)
	validatePartitionLabel(partName)
	validatePartitionState(partState)

	_, err := execWithRetry(log, "zboot", "set_partstate",
		partName, partState)
	if err != nil {
		logrus.Fatalf("zboot set_partstate %s %s: err %v\n",
			partName, partState, err)
	}
}

// Cache - doesn't change in running system
var partDev = make(map[string]string)

// GetPartitionDevname get the device name for partition partName
func GetPartitionDevname(partName string) string {
	validatePartitionLabel(partName)
	dev, ok := partDev[partName]
	if ok {
		return dev
	}
	ret, err := execWithRetry(nil, "zboot", "partdev", partName)
	if err != nil {
		logrus.Fatalf("zboot partdev %s: err %v\n", partName, err)
	}

	devName := string(ret)
	devName = strings.TrimSpace(devName)
	partDev[partName] = devName
	return devName
}

// GetPartitionSizeInBytes get the partition size for partition partName
func GetPartitionSizeInBytes(partName string) uint64 {
	validatePartitionLabel(partName)
	_, ok := partDev[partName]
	if ok {
		ret, err := execWithRetry(nil, "zboot", "partdevsize", partName)
		if err != nil {
			logrus.Fatalf("zboot partdevsize %s: err %v\n", partName, err)
		}
		partsize := string(ret)
		partsize = strings.TrimSpace(partsize)
		logrus.Infof("partsize in bytes %s", partsize)
		value, err := strconv.ParseUint(partsize, 10, 64)
		if err != nil {
			logrus.Errorf("Strconv failed for partsize err %v\n", err)
			return 0
		}

		return value
	}

	// Invalid partition
	return 0
}

// set routines
func setPartitionStateActive(log *base.LogObject, partName string) {
	setPartitionState(log, partName, "active")
}

func setPartitionStateUnused(log *base.LogObject, partName string) {
	setPartitionState(log, partName, "unused")
}

func setPartitionStateUpdating(log *base.LogObject, partName string) {
	setPartitionState(log, partName, "updating")
}

// check routines, for current partition

// IsCurrentPartitionStateActive determine if the current partition is active
func IsCurrentPartitionStateActive() bool {
	partName := GetCurrentPartition()
	return IsPartitionState(partName, "active")
}

// IsCurrentPartitionStateInProgress determine if the current partition state is in progress
func IsCurrentPartitionStateInProgress() bool {
	partName := GetCurrentPartition()
	return IsPartitionState(partName, "inprogress")
}

// IsCurrentPartitionStateUpdating determine if the current partition state is updating
func IsCurrentPartitionStateUpdating() bool {
	partName := GetCurrentPartition()
	return IsPartitionState(partName, "updating")
}

// check routines, for other partition

// IsOtherPartitionStateActive determine if the other partition state is active
func IsOtherPartitionStateActive() bool {
	partName := GetOtherPartition()
	return IsPartitionState(partName, "active")
}

// IsOtherPartitionStateInProgress determine if the other partition state is in progress
func IsOtherPartitionStateInProgress() bool {
	partName := GetOtherPartition()
	return IsPartitionState(partName, "inprogress")
}

// IsOtherPartitionStateUnused determine if the other partition state is in unused
func IsOtherPartitionStateUnused() bool {
	partName := GetOtherPartition()
	return IsPartitionState(partName, "unused")
}

// IsOtherPartitionStateUpdating determine if the other partition state is updating
func IsOtherPartitionStateUpdating() bool {
	partName := GetOtherPartition()
	return IsPartitionState(partName, "updating")
}

func setCurrentPartitionStateActive(log *base.LogObject) {
	partName := GetCurrentPartition()
	setPartitionState(log, partName, "active")
}

func setCurrentPartitionStateUpdating(log *base.LogObject) {
	partName := GetCurrentPartition()
	setPartitionState(log, partName, "updating")
}

func setCurrentPartitionStateUnused(log *base.LogObject) {
	partName := GetCurrentPartition()
	setPartitionState(log, partName, "unused")
}

// set routines, for other partition
func setOtherPartitionStateActive(log *base.LogObject) {
	partName := GetOtherPartition()
	setPartitionState(log, partName, "active")
}

// SetOtherPartitionStateUpdating set the other partition state to updating
func SetOtherPartitionStateUpdating(log *base.LogObject) {
	partName := GetOtherPartition()
	setPartitionState(log, partName, "updating")
}

// SetOtherPartitionStateUnused set the other partition state to unused
func SetOtherPartitionStateUnused(log *base.LogObject) {
	partName := GetOtherPartition()
	setPartitionState(log, partName, "unused")
}

// SetPartitionState sets the state of a specific partition
func SetPartitionState(log *base.LogObject, partName string, partState string) {
	setPartitionState(log, partName, partState)
}

// GetCurrentPartitionDevName get the device name for the current partition
func GetCurrentPartitionDevName() string {
	partName := GetCurrentPartition()
	return GetPartitionDevname(partName)
}

// GetOtherPartitionDevName get the device name for the other partition
func GetOtherPartitionDevName() string {
	partName := GetOtherPartition()
	return GetPartitionDevname(partName)
}

// diskRootLayerSize returns the size in bytes of the image's disk-root layer —
// the rootfs that WriteToPartition writes to this partition. For a split-rootfs
// image this is only the Core (rootfs); the Extension and any other disks the
// image carries are not written here, so the whole-image size is not a valid
// bound. The rootfs is a squashfs stored as a raw (uncompressed) OCI layer, so
// the manifest descriptor size equals the bytes written to the partition.
//
// found is false when the image has no disk-root layer (an unexpected manifest
// shape); the caller then skips the size check rather than blocking the install.
func diskRootLayerSize(casClient cas.CAS, image string) (size int64, found bool, err error) {
	layers, err := casClient.GetImageLayers(image)
	if err != nil {
		return 0, false, err
	}
	for _, l := range layers {
		if l.Annotations[registry.AnnotationRole] == registry.RoleRootDisk {
			return l.Size, true, nil
		}
	}
	return 0, false, nil
}

// errRootfsTooLarge is returned by boundedWriter once the limit is exceeded.
var errRootfsTooLarge = errors.New("rootfs exceeds the partition size")

// boundedWriter refuses to write more than remaining bytes to w.
type boundedWriter struct {
	w         io.Writer
	remaining uint64
}

func (b *boundedWriter) Write(p []byte) (int, error) {
	if uint64(len(p)) > b.remaining {
		b.remaining = 0
		return 0, errRootfsTooLarge
	}
	n, err := b.w.Write(p)
	b.remaining -= uint64(n)
	return n, err
}

// WriteToPartition write the image to partition partName
func WriteToPartition(log *base.LogObject, image string, partName string) error {

	var (
		casClient cas.CAS
		err       error
	)

	if !IsOtherPartition(partName) {
		errStr := fmt.Sprintf("not other partition %s", partName)
		log.Errorf("WriteToPartition failed %s\n", errStr)
		return errors.New(errStr)
	}

	devName := GetPartitionDevname(partName)
	if devName == "" {
		errStr := fmt.Sprintf("null devname for partition %s", partName)
		log.Errorf("WriteToPartition failed %s\n", errStr)
		return errors.New(errStr)
	}

	log.Functionf("WriteToPartition %s, %s: %v\n", partName, devName, image)

	// use the edge-containers library to extract the data we need
	puller := registry.Puller{
		Image: image,
	}
	if casClient, err = cas.NewCAS(casClientType); err != nil {
		err = fmt.Errorf("Run: exception while initializing CAS client: %s", err.Error())
		log.Fatal(err)
	}

	defer casClient.CloseClient()

	ctrdCtx, done := casClient.CtrNewUserServicesCtx()
	defer done()

	resolver, err := casClient.Resolver(ctrdCtx)
	if err != nil {
		errStr := fmt.Sprintf("error getting CAS resolver: %v", err)
		log.Error(errStr)
		return errors.New(errStr)
	}

	// Reject an oversized rootfs before pulling and writing gigabytes: compare
	// the rootfs size (what actually lands in the partition) against the
	// partition capacity. This avoids wrongly rejecting an image whose extra
	// disks (e.g. a split-rootfs Extension) push the whole-image size beyond
	// the partition.
	partSize := GetPartitionSizeInBytes(partName)
	if partSize == 0 {
		errStr := fmt.Sprintf("unknown size of partition %s", partName)
		log.Error(errStr)
		return errors.New(errStr)
	}
	size, found, derr := diskRootLayerSize(casClient, image)
	if derr == nil && !found {
		// no layer of its own: the rootfs is a file inside a tar layer
		var config *ocispec.Image
		if _, config, derr = puller.Config(false, io.Discard, resolver); derr == nil {
			size, found, derr = rootFileSize(ctrdCtx, casClient, image,
				config.Config.Labels[registry.AnnotationRootPath])
		}
	}
	if errors.Is(derr, cas.ErrNoPlatformManifest) {
		errStr := fmt.Sprintf("image %s: %v", image, derr)
		log.Error(errStr)
		return errors.New(errStr)
	} else if derr != nil {
		log.Warnf("WriteToPartition(%s): cannot determine rootfs size (%v); relying on partition write bound", partName, derr)
	} else if found {
		if uint64(size) > partSize {
			errStr := fmt.Sprintf("rootfs does not fit: rootfs %d bytes exceeds partition %s size %d bytes",
				size, partName, partSize)
			log.Error(errStr)
			return errors.New(errStr)
		}
		log.Functionf("WriteToPartition(%s): rootfs %d bytes fits partition size %d", partName, size, partSize)
	} else {
		log.Warnf("WriteToPartition(%s): rootfs not found in the image manifest; relying on partition write bound", partName)
	}

	// Make sure we have nothing mounted on the target
	for {
		if err := syscall.Unmount(devName, 0); err != nil {
			break
		}
		log.Warnf("Successfully umounted %s", devName)
	}
	// create a writer for the file where we want
	// Avoid holding the lock since this can take a long time.
	f, err := os.OpenFile(devName,
		os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		errStr := fmt.Sprintf("error writing to partition device at %s: %v", devName, err)
		log.Error(errStr)
		return errors.New(errStr)
	}
	defer f.Close()

	// Backstop for an image whose rootfs size could not be determined above.
	root := &boundedWriter{w: f, remaining: partSize}
	if _, _, err := puller.Pull(&registry.FilesTarget{Root: root, AcceptHash: true}, 0, false, os.Stderr, resolver); err != nil {
		errStr := fmt.Sprintf("error pulling %s from containerd: %v", image, err)
		log.Error(errStr)
		return errors.New(errStr)
	}
	return nil
}

// MarkCurrentPartitionStateActive transition current from inprogress to active, and other from active/inprogress
// to unused
func MarkCurrentPartitionStateActive(log *base.LogObject) error {

	curPart := GetCurrentPartition()
	otherPart := GetOtherPartition()

	log.Functionf("Check current partition %s, for inProgress state\n", curPart)
	if ret := IsCurrentPartitionStateInProgress(); ret == false {
		errStr := fmt.Sprintf("Current partition %s, is not inProgress",
			curPart)
		return errors.New(errStr)
	}

	log.Functionf("Mark the current partition %s, active\n", curPart)
	setCurrentPartitionStateActive(log)

	log.Functionf("Check other partition %s for active state or inprogress\n",
		otherPart)
	state := GetPartitionState(otherPart)
	switch state {
	case "active":
		// Normal case
	case "inprogress":
		// Activated what was already on the other partition
	default:
		errStr := fmt.Sprintf("Other partition %s, is %s not active/inprogress",
			otherPart, state)
		return errors.New(errStr)
	}

	log.Functionf("Mark other partition %s, unused\n", otherPart)
	SetOtherPartitionStateUnused(log)
	return nil
}

// XXX known pathnames for the version file and the zededa-tools container
const (
	otherPartVersionFile = "/etc/eve-release"
)

// GetShortVersion get short form of version for partName
func GetShortVersion(log *base.LogObject, partName string) (string, error) {
	ver, err := getVersion(log, partName, types.EveVersionFile)
	return ver, err
}

// GetLongVersion get long version of partition part
// XXX add longversion once we have a filename above
func GetLongVersion(part string) string {
	return ""
}

// XXX explore a loopback mount to be able to read version
// from a downloaded image file
func getVersion(log *base.LogObject, part string, verFilename string) (string, error) {
	validatePartitionLabel(part)

	if part == GetCurrentPartition() {
		filename := verFilename
		version, err := os.ReadFile(filename)
		if err != nil {
			log.Errorln(err)
			return "", err
		}
		versionStr := string(version)
		versionStr = strings.TrimSpace(versionStr)
		log.Functionf("%s, readCurVersion %s\n", part, versionStr)
		return versionStr, nil
	} else {
		verFilename = otherPartVersionFile
		devname := GetPartitionDevname(part)
		target, err := os.MkdirTemp("/run/baseosmgr", "tmpmnt")
		if err != nil {
			log.Errorln(err)
			return "", err
		}
		defer func() {
			log.Noticef("Remove(%s)", target)
			if err := os.Remove(target); err != nil {
				log.Errorf("Remove(%s) failed %s", target, err)
			}
		}()
		// Mount failure is ok; might not have a filesystem in the
		// other partition.
		//
		// The filesystem type is detected from the superblock rather
		// than assumed: EVE's rootfs is squashfs by default but ext4
		// with ROOTFS_FORMAT=ext4 and erofs with the erofs fragment,
		// and mounting with the wrong type fails with EINVAL. That
		// failure used to surface as an empty version string, which
		// baseosmgr reports as "image name not match ... image ver "
		// before rolling the partition back to unused - an update
		// that looks rejected on content when it was never readable.
		mountFlags := MountFlagRDONLY
		fstypes, detectErr := fsTypesForDevice(devname)
		if detectErr != nil {
			log.Warnf("Could not probe %s for a filesystem (%s); will try %v",
				devname, detectErr, fstypes)
		}
		var mounted string
		for _, fstype := range fstypes {
			err = zbootMount(devname, target, fstype, mountFlags, "")
			if err == nil {
				mounted = fstype
				break
			}
			log.Functionf("Mount of %s as %s failed: %s", devname, fstype, err)
		}
		if mounted == "" {
			errStr := fmt.Sprintf("Mount of %s failed for every filesystem type %v: %s",
				devname, fstypes, err)
			log.Errorln(errStr)
			return "", errors.New(errStr)
		}
		log.Noticef("Mounted %s on %s as %s", devname, target, mounted)
		defer func() {
			log.Noticef("Unmount(%s)", target)
			for i := range 10 {
				err := zbootUnmount(target, i > 0)
				if err != nil {
					errStr := fmt.Sprintf("Unmount of %s %d failed: %s",
						target, i, err)
					logrus.Error(errStr)
					time.Sleep(time.Second)
				} else {
					log.Noticef("Unmounted %s", target)
					break
				}
			}
		}()
		filename := fmt.Sprintf("%s/%s",
			target, verFilename)
		version, err := os.ReadFile(filename)
		if err != nil {
			log.Warn(err)
			return "", err
		}
		versionStr := string(version)
		versionStr = strings.TrimSpace(versionStr)
		log.Functionf("%s, readOtherVersion %s\n", part, versionStr)
		return versionStr, nil
	}
}
