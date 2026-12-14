// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package storage_test

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	// revive:disable:dot-imports
	. "github.com/onsi/gomega"

	"github.com/lf-edge/eve-api/go/evecommon"
	eveinfo "github.com/lf-edge/eve-api/go/info"
	"github.com/lf-edge/eve/evetest"
	"github.com/lf-edge/eve/evetest/matchers"
	"github.com/lf-edge/eve/evetest/netmodels"
	pillartypes "github.com/lf-edge/eve/pkg/pillar/types"
)

const (
	// headroomTarget is how much space is left unprovisioned once the test
	// has reserved the rest with a blank volume. A real device has this when
	// most of its disk is provisioned to volumes; here it is small enough that
	// freed-but-untrimmed blocks can exceed it with a few GiB of writes, and
	// large enough that what EVE itself keeps on the disk above its reserved
	// floor (k3s and etcd state) still leaves space once the blocks are
	// credited back.
	headroomTarget = 12 * evetest.GiB
	// ghostBeyondHeadroom is how far past the headroom the test leaves
	// freed-but-untrimmed blocks. It exceeds the filesystem metadata that has
	// not been written yet, which the estimate of the blocks counts as used.
	ghostBeyondHeadroom = 2 * evetest.GiB
	// overheadDrift is how much what EVE itself keeps on the disk may change
	// while the test runs; it is far smaller than the volumes the test creates.
	overheadDrift = 3 * evetest.GiB
	// refusedVolumeSize is the size of the volume that must not be admitted
	// while blocks wait for a trim. It fits into the remaining space that
	// volumemgr reports for the maintenance mode decision.
	refusedVolumeSize = 4 * evetest.GiB
	// volumeAlignment is the granularity Longhorn rounds volume sizes to.
	volumeAlignment = 2 * evetest.MiB
	// diskScanIntervalSecs makes volumemgr re-evaluate the remaining space
	// often enough that the test does not wait on its 5 minute default.
	diskScanIntervalSecs = 10
	// noMaintenanceWindow is how long the device must stay out of maintenance
	// mode with the freed blocks in place. The device reports at least every
	// minute and volumemgr re-evaluates every diskScanIntervalSecs.
	noMaintenanceWindow = 3 * time.Minute

	ballastFile = "/persist/vault/volumes/vault-trim-test-ballast"
)

// TestVaultTrimAvoidsLowDiskSpaceMaintenance verifies that an EVE-k node whose
// vault holds more freed-but-untrimmed blocks than it has unprovisioned disk
// space left does not enter maintenance mode, and still does not admit a new
// volume until the vault has been trimmed.
//
// On EVE-k the vault is ext4 on a ZFS zvol that is not told about freed blocks.
// What ZFS holds beyond what ext4 uses used to be charged to EVE as overhead,
// so after a large deletion, for example Longhorn purging a snapshot, the
// remaining space for volumes dropped to zero and nodeagent put the device in
// maintenance mode with reason LOW_DISK_SPACE although most of the disk was
// free, until the scheduled trim gave the blocks back. The blocks are free for
// ext4 to reuse, so volumemgr no longer counts them as overhead when it
// decides about maintenance mode, as long as the ZFS pool has room for them.
// New volumes and content are still admitted against the space without that
// credit, because the pool can fill up when the filesystem writes to blocks
// that were never allocated.
//
// The test needs the node to be close to its provisioning limit, as the nodes
// that hit this are, so it first reserves most of the disk with a blank volume.
// No data is written to that volume, which Longhorn provisions thinly.
//
// Network model: SingleEthWithDHCP, only for management connectivity.
//
// Device config: EVE-k on ZFS with the scheduled vault trim switched off, so
// that the only trim is the one the test runs, and a short disk scan interval.
//
// Phases:
//  1. Bring the device up and wait for the vault.
//  2. Provision a blank volume that leaves headroomTarget of the disk
//     unprovisioned, as reported by volumemgr.
//  3. Write a file of random data into a directory volumemgr counts as app
//     usage, so that while it exists it is not charged to EVE, and require the
//     device to be out of maintenance mode with it in place.
//  4. Delete the file. Its blocks stay allocated in the zvol; check that they
//     exceed the headroom, so that charging them to EVE would exhaust it, and
//     require the device to stay out of maintenance mode.
//  5. Add a volume that fits into the headroom and require it to be refused
//     for lack of space.
//  6. Trim the vault and require that volume to be created.
//  7. Remove the volumes.
func TestVaultTrimAvoidsLowDiskSpaceMaintenance(test *testing.T) {
	evetestT := evetest.Init(test)
	t := NewGomegaWithT(evetestT)
	defer evetest.Close()
	log := evetest.Logger()

	devName := "edge-dev"
	evetest.Setup(
		evetest.RequireEdgeDevice{
			Name: devName,
			// The blocks only pile up where the vault is ext4 on a zvol, which
			// is what EVE-k uses.
			WithHypervisor:    evetest.HypervisorKubevirt,
			WithFilesystem:    evetest.FilesystemZFS,
			DeviceReusePolicy: evetest.ResetDeviceConfig,
		},
		evetest.RequireNetworkModel{
			NetworkModel: netmodels.SingleEthWithDHCP,
		},
	)
	device := evetest.GetEdgeDevice(devName)
	evetest.Checkpoint("setup-done")

	// Held open for the whole test: Adam only streams what is sent after the
	// subscription, and the maintenance flag changes on events.
	infoUpdates, stopInfo := device.WatchDeviceInfo()
	defer stopInfo()

	devConfig := newVaultTrimDeviceConfig(devName)
	device.ApplyConfig(devConfig, true, true)
	device.WaitForClusterNodeIsReady(20 * time.Minute)
	waitForVaultMounted(t, device)
	evetest.Checkpoint("vault-ready")

	// Whatever the device left behind while it came up is not what is tested
	// here, and it would be charged to EVE as overhead.
	runInPillarShell(t, device, "fstrim /persist/vault", 10*time.Minute)
	runInPillarShell(t, device, "sync", time.Minute)

	// What EVE itself keeps on the disk still changes until the cluster storage
	// is up, so the space left is only taken once volumemgr reports it ready.
	var status pillartypes.VolumeMgrStatus
	remainingSpace := func() (uint64, error) {
		err := evetest.ReadPublication(device, "volumemgr", false,
			"volumemgr", &status)
		if !status.Initialized {
			return 0, err
		}
		return status.RemainingSpace, err
	}
	t.Eventually(remainingSpace, 10*time.Minute, 5*time.Second).Should(
		BeNumerically(">", headroomTarget),
		"the disk must have more than %d bytes unprovisioned to start from", headroomTarget)

	// The first disk scans still move data from EVE overhead to the apps, so
	// the baseline is taken once two reads a scan apart agree.
	var previous uint64
	settled := func() (bool, error) {
		current, err := remainingSpace()
		agrees := previous != 0 && current+256*evetest.MiB > previous &&
			previous+256*evetest.MiB > current
		previous = current
		return agrees, err
	}
	t.Eventually(settled, 10*time.Minute, 3*diskScanIntervalSecs*time.Second).Should(
		BeTrue(), "the remaining space did not settle")
	remainingBefore := status.RemainingSpace

	// Phase 2.
	volumeSize := (remainingBefore - headroomTarget) /
		volumeAlignment * volumeAlignment
	log.Infof("remaining space is %d bytes, reserving %d of it with a blank volume",
		remainingBefore, volumeSize)
	volUUID := devConfig.AddBlankVolume("vault-trim-reserve", volumeSize, false)
	volUpdates, stopVol := device.WatchVolumeInfo(volUUID)
	defer stopVol()
	device.ApplyConfig(devConfig, false, false)
	t.Eventually(volUpdates, 15*time.Minute).Should(Receive(matchers.SatisfyPredicate(
		"the reserving volume is created",
		func(info *eveinfo.ZInfoVolume) bool {
			return info.State == eveinfo.ZSwState_CREATED_VOLUME
		}).StopIf(volumeHasError)),
		"the %d byte volume that leaves %d bytes unprovisioned was not created",
		volumeSize, headroomTarget)
	evetest.Checkpoint("headroom-reserved")

	t.Eventually(remainingSpace, 3*time.Minute, 5*time.Second).Should(
		BeNumerically("<=", remainingBefore-volumeSize+overheadDrift),
		"volumemgr must count the %d byte volume as provisioned (remaining space "+
			"was %d before)", volumeSize, remainingBefore)
	headroom := status.RemainingSpace
	ghostSize := headroom + ghostBeyondHeadroom
	log.Infof("remaining space is now %d bytes, the test will free %d bytes", headroom, ghostSize)

	// Phase 3. Start from a vault without blocks left over from the steps
	// above, so that what is freed below is all there is.
	runInPillarShell(t, device, "fstrim /persist/vault", 10*time.Minute)
	runInPillarShell(t, device, "sync", time.Minute)
	defer removeBallast(device)
	writeBallast(t, device, ghostSize)
	evetest.Checkpoint("ballast-written")
	expectNoMaintenanceMode(t, infoUpdates, 2*time.Minute,
		fmt.Sprintf("data under %s must not be charged to EVE as overhead", ballastFile))

	// Phase 4.
	runInPillarShell(t, device, "rm "+ballastFile, time.Minute)
	runInPillarShell(t, device, "sync", time.Minute)
	evetest.Checkpoint("blocks-freed")
	t.Eventually(func() (uint64, error) {
		return vaultTrimmable(device)
	}, 2*time.Minute, 10*time.Second).Should(BeNumerically(">", headroom),
		"the freed blocks must exceed the %d bytes of headroom, or charging them "+
			"to EVE would not exhaust it", headroom)
	expectNoMaintenanceMode(t, infoUpdates, noMaintenanceWindow,
		"blocks that ext4 freed must not put the device in maintenance mode")
	t.Expect(evetest.ReadPublication(device, "volumemgr", false,
		"volumemgr", &status)).To(Succeed())
	t.Expect(status.RemainingSpace).To(BeNumerically(">", 0),
		"volumemgr must report space left for the maintenance mode decision")
	evetest.Checkpoint("stayed-out-of-maintenance-mode")

	// Phase 5. New volumes are admitted against the space that counts the
	// freed blocks as used.
	refusedUUID := devConfig.AddBlankVolume("vault-trim-refused", refusedVolumeSize, false)
	refusedUpdates, stopRefused := device.WatchVolumeInfo(refusedUUID)
	defer stopRefused()
	device.ApplyConfig(devConfig, false, false)
	t.Eventually(refusedUpdates, 5*time.Minute).Should(Receive(matchers.SatisfyPredicate(
		"the volume is refused for lack of disk space",
		func(info *eveinfo.ZInfoVolume) bool {
			return strings.Contains(info.GetVolumeErr().GetDescription(),
				"Remaining disk space")
		})),
		"a %d byte volume must not be admitted while freed blocks are untrimmed",
		refusedVolumeSize)
	evetest.Checkpoint("volume-refused")

	// Phase 6.
	runInPillarShell(t, device, "fstrim /persist/vault", 30*time.Minute)
	t.Eventually(refusedUpdates, 15*time.Minute).Should(Receive(matchers.SatisfyPredicate(
		"the volume is created",
		func(info *eveinfo.ZInfoVolume) bool {
			return info.State == eveinfo.ZSwState_CREATED_VOLUME
		})),
		"the volume must be admitted once the vault is trimmed")
	evetest.Checkpoint("volume-created-after-trim")

	// Phase 7.
	devConfig.DeleteVolume(refusedUUID)
	devConfig.DeleteVolume(volUUID)
	device.ApplyConfig(devConfig, false, false)
}

// newVaultTrimDeviceConfig returns the device configuration of the test.
func newVaultTrimDeviceConfig(devName string) *evetest.EdgeDeviceConfig {
	devConfig := evetest.NewEdgeDeviceConfig(devName)
	dhcpNet := devConfig.AddNetwork(evetest.DHCPNetworkConfig{
		NetworkType: evecommon.NetworkType_V4Only,
	})
	devConfig.AddNetworkAdapter(evetest.NetworkAdapterConfig{
		LogicalLabel:  "ethernet0",
		PhysicalLabel: "eth0",
		InterfaceName: "eth0",
		NetworkUUID:   dhcpNet,
		Usage:         evecommon.PhyIoMemberUsage_PhyIoUsageMgmtAndApps,
	})
	cfgProps := pillartypes.NewConfigItemValueMap()
	cfgProps.SetGlobalValueInt(pillartypes.DiskScanMetricInterval, diskScanIntervalSecs)
	// An empty schedule switches the scheduled trim off.
	cfgProps.SetGlobalValueString(pillartypes.VaultTrimCron, "")
	devConfig.SetConfigProperties(cfgProps)
	return devConfig
}

// expectNoMaintenanceMode requires every device info message that arrives
// during the given time to report the device out of maintenance mode. The
// updates a watch buffered earlier are dropped first, so that only what the
// device reports from now on counts; the device reports at least every
// DevInfoInterval, so a state that holds is seen several times.
func expectNoMaintenanceMode(t *WithT, updates <-chan *eveinfo.ZInfoDevice,
	duration time.Duration, reason string) {
	for drained := false; !drained; {
		select {
		case <-updates:
		default:
			drained = true
		}
	}
	deadline := time.After(duration)
	seen := 0
	for {
		select {
		case info := <-updates:
			seen++
			t.Expect(info.GetMaintenanceMode()).To(BeFalse(),
				"%s (reasons: %v)", reason, info.GetMaintenanceModeReasons())
		case <-deadline:
			t.Expect(seen).To(BeNumerically(">", 0),
				"the device reported nothing in %s", duration)
			return
		}
	}
}

// runInPillarShell runs a shell command in the pillar container, where the
// vault is mounted and fstrim and zfs live, and fails the test if it fails.
func runInPillarShell(t *WithT, device *evetest.EdgeDevice, command string,
	timeout time.Duration) {
	_, _, err := device.RunShellScript("eve exec pillar "+command, timeout, 0)
	t.Expect(err).To(BeNil(), "%q failed", command)
}

// writeBallast fills a file with incompressible data, since ZFS compresses
// zeros to almost nothing. The file is in a directory volumemgr counts as
// application usage, so volumemgr does not charge it to EVE as overhead.
func writeBallast(t *WithT, device *evetest.EdgeDevice, size uint64) {
	mibs := size / evetest.MiB
	runInPillarShell(t, device, "mkdir -p /persist/vault/volumes", time.Minute)
	runInPillarShell(t, device, fmt.Sprintf(
		"dd if=/dev/urandom of=%s bs=1M count=%d conv=fsync", ballastFile, mibs),
		20*time.Minute)
}

// removeBallast removes the file if a failed test left it behind. The device
// may be unreachable by then, so it is best effort.
func removeBallast(device *evetest.EdgeDevice) {
	if _, _, err := device.RunShellScript(
		"eve exec pillar rm -f "+ballastFile, time.Minute, 0); err != nil {
		evetest.Logger().Warnf("could not remove %s: %v", ballastFile, err)
	}
}

// vaultTrimmable returns what the zvol of the vault holds beyond what ext4
// uses of it, its own metadata included: the blocks a trim would give back.
func vaultTrimmable(device *evetest.EdgeDevice) (uint64, error) {
	zfsProperty := func(name string) (uint64, error) {
		out, _, err := device.RunShellScript(
			"eve exec pillar zfs get -Hp -o value "+name+" persist/vault",
			time.Minute, 0)
		if err != nil {
			return 0, err
		}
		value, err := strconv.ParseUint(strings.TrimSpace(out), 10, 64)
		if err != nil {
			return 0, fmt.Errorf("%s %q: %w", name, out, err)
		}
		return value, nil
	}
	logicalUsed, err := zfsProperty("logicalused")
	if err != nil {
		return 0, err
	}
	volsize, err := zfsProperty("volsize")
	if err != nil {
		return 0, err
	}
	out, _, err := device.RunShellScript(
		`eve exec pillar stat -f -c "%S %f" /persist/vault`, time.Minute, 0)
	if err != nil {
		return 0, err
	}
	var blockSize, free uint64
	if _, err := fmt.Sscanf(strings.TrimSpace(out), "%d %d",
		&blockSize, &free); err != nil {
		return 0, fmt.Errorf("stat -f output %q: %w", out, err)
	}
	fsUsed := volsize - free*blockSize
	if logicalUsed <= fsUsed {
		return 0, nil
	}
	return logicalUsed - fsUsed, nil
}
