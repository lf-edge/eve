// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package apps_test

import (
	"encoding/base64"
	"fmt"
	"strings"
	"time"

	// revive:disable:dot-imports
	. "github.com/onsi/gomega"

	eveconfig "github.com/lf-edge/eve-api/go/config"
	"github.com/lf-edge/eve-api/go/evecommon"
	eveinfo "github.com/lf-edge/eve-api/go/info"
	"github.com/lf-edge/eve/evetest"
	"github.com/lf-edge/eve/evetest/matchers"
	"github.com/lf-edge/eve/evetest/netmodels"
	uuid "github.com/satori/go.uuid"
)

// The snapshot tests keep a marker on the boot disk of their VM: what the
// marker reads after a rollback tells whether the volume went back.
const snapshotMarkerPath = "/root/snapshot-marker"

// A snapshot stops the application, so every step waits for a stop and a
// start of the guest on top of the snapshot work itself.
const snapshotStepTimeout = 10 * time.Minute

// snapshotVMCloudConfig lets appAuth log into the Alpine cloud image and
// gives the guest the QEMU guest agent, which EVE asks to freeze the
// filesystems for the snapshot of a running VM.
var snapshotVMCloudConfig = fmt.Sprintf(`#cloud-config
ssh_pwauth: true
chpasswd:
  list: |
    %s:%s
  expire: false
write_files:
  - path: /etc/ssh/sshd_config.d/99-allow-root-password.conf
    content: |
      PermitRootLogin yes
packages:
  - qemu-guest-agent
runcmd:
  - rc-service sshd restart
  - rc-update add qemu-guest-agent
  - rc-service qemu-guest-agent start
`, appAuth.Username, appAuth.Password)

// addSnapshotVM adds a VM whose boot disk is a downloaded qcow2 image, with
// the volumes of mounts as further disks. Snapshots are implemented for such
// volumes only, not for container ones.
func addSnapshotVM(t *WithT, device *evetest.EdgeDevice,
	devConfig *evetest.EdgeDeviceConfig, niUUID uuid.UUID, mounts []evetest.MountConfig) uuid.UUID {
	image, ok := alpineCloudImages[device.GetArch()]
	t.Expect(ok).To(BeTrue(), "no VM image for arch %s", device.GetArch())
	return devConfig.AddApplication(evetest.ApplicationInstanceConfig{
		DisplayName: "snapshot-vm",
		Activate:    true,
		Image: evetest.HTTPStorage{
			ImageFormat:       eveconfig.Format_QCOW2,
			ImageSHA256:       image.sha256,
			MaxDownloadBytes:  image.sizeBytes,
			ImageRelativePath: image.relativePath,
			ServerAddress:     "dl-cdn.alpinelinux.org",
			UseHTTPS:          true,
		},
		VirtualizationMode: eveconfig.VmMode_HVM,
		CPUs:               1,
		MemoryBytes:        512 * evetest.MiB,
		UserData:           base64.StdEncoding.EncodeToString([]byte(snapshotVMCloudConfig)),
		NetworkAdapters:    singleVIFWithSSH(niUUID),
		Mounts:             mounts,
	})
}

// writeSnapshotMarker writes marker to the boot disk of the VM and flushes it.
func writeSnapshotMarker(t *WithT, device *evetest.EdgeDevice, appUUID uuid.UUID,
	marker string) {
	script := fmt.Sprintf("echo %q > %s && sync && echo WROTE-OK", marker, snapshotMarkerPath)
	t.Eventually(func(g Gomega) {
		out, _, err := device.RunShellScriptInsideApp(appUUID, appAuth, script,
			time.Minute, 0)
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(out).To(ContainSubstring("WROTE-OK"))
	}, 3*time.Minute, 5*time.Second).Should(Succeed())
}

// expectSnapshotMarker asserts what the marker on the boot disk of the VM reads.
func expectSnapshotMarker(t *WithT, device *evetest.EdgeDevice, appUUID uuid.UUID,
	marker string) {
	t.Eventually(func(g Gomega) {
		out, _, err := device.RunShellScriptInsideApp(appUUID, appAuth,
			"cat "+snapshotMarkerPath, time.Minute, 0)
		g.Expect(err).ToNot(HaveOccurred())
		if read := strings.TrimSpace(out); read != marker {
			evetest.Logger().Infof("The marker reads %q, not %q", read, marker)
		}
		g.Expect(strings.TrimSpace(out)).To(Equal(marker))
	}, 3*time.Minute, 5*time.Second).Should(Succeed())
}

// How volumemgr labels a snapshot, see types.SnapshotConsistency in pillar.
const (
	snapshotFrozen          = 2
	snapshotCrashConsistent = 3
)

// snapshotConsistency returns the label volumemgr gave the snapshot. It is
// read from pubsub because the device does not report it to the controller.
func snapshotConsistency(device *evetest.EdgeDevice, snapshotID uuid.UUID) (int, error) {
	type VolumesSnapshotStatus struct{ Consistency int }
	var status VolumesSnapshotStatus
	err := evetest.ReadPublication(device, "volumemgr", false, snapshotID.String(), &status)
	return status.Consistency, err
}

// setGuestAgent starts or stops the guest agent of the VM and waits until
// the service is in that state.
func setGuestAgent(t *WithT, device *evetest.EdgeDevice, appUUID uuid.UUID, run bool) {
	script := "rc-service qemu-guest-agent start && echo AGENT-OK"
	if !run {
		script = "rc-service qemu-guest-agent stop; rc-service qemu-guest-agent status || echo AGENT-OK"
	}
	t.Eventually(func(g Gomega) {
		out, _, err := device.RunShellScriptInsideApp(appUUID, appAuth, script, time.Minute, 0)
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(out).To(ContainSubstring("AGENT-OK"))
	}, 5*time.Minute, 10*time.Second).Should(Succeed())
}

// deletedVolumeMounts returns the image files of volumes that are deleted
// and that a process on the device still has mounted. A mount keeps the space
// of a file whose name is gone.
func deletedVolumeMounts(device *evetest.EdgeDevice) ([]string, error) {
	out, _, err := device.RunShellScript(
		`grep -h 'volumes.*//deleted' /proc/[0-9]*/mountinfo 2>/dev/null | cut -d' ' -f4 | sort -u`,
		30*time.Second, 0)
	return strings.Fields(out), err
}

// reportedSnapshot returns what the device reports about the snapshot, or nil
// if it does not report the snapshot.
func reportedSnapshot(info *eveinfo.ZInfoApp, snapshotID uuid.UUID) *eveinfo.ZInfoSnapshot {
	for _, snapshot := range info.GetSnapshots() {
		if snapshot.GetId() == snapshotID.String() {
			return snapshot
		}
	}
	return nil
}

// snapshotFailed stops a wait when the app is in error or the device reports
// an error for the snapshot.
func snapshotFailed(snapshotID uuid.UUID) func(info *eveinfo.ZInfoApp) (string, bool) {
	return func(info *eveinfo.ZInfoApp) (string, bool) {
		if reason, failed := appHasError(info); failed {
			return reason, true
		}
		snapshot := reportedSnapshot(info, snapshotID)
		if description := snapshot.GetSnapErr().GetDescription(); description != "" {
			return "the device reports an error for the snapshot: " + description, true
		}
		return "", false
	}
}

// waitForAppBootAfter waits until the app runs with a boot time later than
// previousBoot and accepted holds, and returns that report. The boot time is
// what tells a report of the restarted app from one sent before the stop.
func waitForAppBootAfter(t *WithT, appUpdates <-chan *eveinfo.ZInfoApp,
	previousBoot time.Time, description string,
	accepted func(info *eveinfo.ZInfoApp) bool,
	stopIf func(info *eveinfo.ZInfoApp) (string, bool)) *eveinfo.ZInfoApp {
	var report *eveinfo.ZInfoApp
	t.Eventually(appUpdates, snapshotStepTimeout).Should(Receive(matchers.SatisfyPredicate(
		description,
		func(info *eveinfo.ZInfoApp) bool {
			report = info
			return info.State == eveinfo.ZSwState_RUNNING &&
				info.GetBootTime() != nil &&
				info.GetBootTime().AsTime().After(previousBoot) &&
				accepted(info)
		}).StopIf(stopIf)))
	return report
}

// setupSnapshotDevice asks for the device of a snapshot test, with the
// filesystem of the FILESYSTEM parameter.
func setupSnapshotDevice(hypervisor evetest.Hypervisor) *evetest.EdgeDevice {
	evetest.Setup(
		evetest.RequireEdgeDevice{
			Name:              devName,
			WithHypervisor:    hypervisor,
			WithFilesystem:    evetest.GetFilesystemParameterValue(),
			DeviceReusePolicy: evetest.ResetDeviceConfig,
		},
		evetest.RequireNetworkModel{
			NetworkModel: netmodels.SingleEthWithDHCP,
		},
		evetest.RequireInternetConnectivity{},
	)
	device := evetest.GetEdgeDevice(devName)
	evetest.Checkpoint("setup-done")
	return device
}

// snapshotVM is the VM of a snapshot test with the watch on its reports.
type snapshotVM struct {
	devConfig *evetest.EdgeDeviceConfig
	appUUID   uuid.UUID
	// blankVolumes are the volumes of the blank disks, see deploySnapshotVM
	blankVolumes []uuid.UUID
	updates      <-chan *eveinfo.ZInfoApp
	stopWatch    func()
	// bootTime is the boot time of the last report a helper waited for. A
	// later one tells that the VM was stopped and started since.
	bootTime time.Time
}

// deploySnapshotVM applies a device config with one port, the local network
// instance and the snapshot VM, and waits until the VM answers SSH. The VM
// gets a blank volume of each of the given sizes as a disk without a
// filesystem; EVE makes it a raw image on ext4.
func deploySnapshotVM(t *WithT, device *evetest.EdgeDevice, blankDiskBytes ...uint64) *snapshotVM {
	devConfig := evetest.NewEdgeDeviceConfig(devName)
	dhcpNet := devConfig.AddNetwork(
		evetest.DHCPNetworkConfig{NetworkType: evecommon.NetworkType_V4Only})
	devConfig.AddNetworkAdapter(evetest.NetworkAdapterConfig{
		LogicalLabel:  "ethernet0",
		PhysicalLabel: "eth0",
		InterfaceName: "eth0",
		NetworkUUID:   dhcpNet,
		Usage:         evecommon.PhyIoMemberUsage_PhyIoUsageMgmtAndApps,
	})
	niUUID := addLocalNI(devConfig)
	vm := &snapshotVM{devConfig: devConfig}
	var mounts []evetest.MountConfig
	for i, size := range blankDiskBytes {
		volume := devConfig.AddBlankVolume(fmt.Sprintf("snapshot-vm-blank-%d", i), size, false)
		vm.blankVolumes = append(vm.blankVolumes, volume)
		mounts = append(mounts, evetest.MountConfig{VolumeUUID: volume})
	}
	vm.appUUID = addSnapshotVM(t, device, devConfig, niUUID, mounts)
	vm.updates, vm.stopWatch = device.WatchAppInfo(vm.appUUID)
	device.ApplyConfig(devConfig, true, true)

	device.WaitUntilAppIsRunning(vm.appUUID, 10*time.Minute)
	waitForAppSSH(t, device, vm.appUUID)
	var report *eveinfo.ZInfoApp
	t.Eventually(vm.updates, snapshotStepTimeout).Should(Receive(matchers.SatisfyPredicate(
		"the VM runs and reports its boot time",
		func(info *eveinfo.ZInfoApp) bool {
			report = info
			return info.State == eveinfo.ZSwState_RUNNING && info.GetBootTime() != nil
		}).StopIf(appHasError)))
	vm.bootTime = report.GetBootTime().AsTime()
	return vm
}

// waitForRestart waits until the VM runs with a later boot time than before
// and reports the snapshot, and until it answers SSH. It returns that report.
func (vm *snapshotVM) waitForRestart(t *WithT, device *evetest.EdgeDevice,
	snapshotID uuid.UUID, description string) *eveinfo.ZInfoApp {
	report := waitForAppBootAfter(t, vm.updates, vm.bootTime, description,
		func(info *eveinfo.ZInfoApp) bool {
			return reportedSnapshot(info, snapshotID) != nil
		}, snapshotFailed(snapshotID))
	vm.bootTime = report.GetBootTime().AsTime()
	waitForAppSSH(t, device, vm.appUUID)
	return report
}

// takeSnapshot asks for a snapshot of the running VM and waits until the VM
// runs with the snapshot reported. Whether the VM is restarted for that
// depends on its volumes. It returns the snapshot and that report.
func (vm *snapshotVM) takeSnapshot(t *WithT,
	device *evetest.EdgeDevice) (uuid.UUID, *eveinfo.ZInfoApp) {
	snapshotID := device.CreateAppSnapshot(vm.appUUID)
	var report *eveinfo.ZInfoApp
	t.Eventually(vm.updates, snapshotStepTimeout).Should(Receive(matchers.SatisfyPredicate(
		"the VM runs and the snapshot is reported",
		func(info *eveinfo.ZInfoApp) bool {
			report = info
			return info.State == eveinfo.ZSwState_RUNNING && reportedSnapshot(info, snapshotID) != nil
		}).StopIf(snapshotFailed(snapshotID))))
	vm.bootTime = report.GetBootTime().AsTime()
	waitForAppSSH(t, device, vm.appUUID)
	return snapshotID, report
}
