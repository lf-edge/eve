// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package apps_test

import (
	"testing"
	"time"

	// revive:disable:dot-imports
	. "github.com/onsi/gomega"

	eveinfo "github.com/lf-edge/eve-api/go/info"
	"github.com/lf-edge/eve/evetest"
	"github.com/lf-edge/eve/evetest/matchers"
	uuid "github.com/satori/go.uuid"
)

// waitForSnapshots waits for a report of the VM in which the device reports
// exactly the given snapshots, and checks that the VM was not restarted
// since the last report a helper waited for.
func (vm *snapshotVM) waitForSnapshots(t *WithT, description string, snapshotIDs ...uuid.UUID) {
	var report *eveinfo.ZInfoApp
	t.Eventually(vm.updates, snapshotStepTimeout).Should(Receive(matchers.SatisfyPredicate(
		description,
		func(info *eveinfo.ZInfoApp) bool {
			report = info
			for _, id := range snapshotIDs {
				if reportedSnapshot(info, id) == nil {
					return false
				}
			}
			return len(info.GetSnapshots()) == len(snapshotIDs)
		}).StopIf(func(info *eveinfo.ZInfoApp) (string, bool) {
		if reason, failed := appHasError(info); failed {
			return reason, true
		}
		for _, snapshot := range info.GetSnapshots() {
			if description := snapshot.GetSnapErr().GetDescription(); description != "" {
				return "the device reports an error for snapshot " + snapshot.GetId() + ": " + description, true
			}
		}
		return "", false
	})))
	t.Expect(report.GetBootTime().AsTime()).To(Equal(vm.bootTime), "the VM was restarted")
}

// TestAppSnapshotLive checks that the snapshots of a VM whose volumes are
// files are taken, replaced and deleted while the VM runs, and that a
// rollback and a reboot of the device find the data that belongs to them.
//
// The device has one Ethernet port (netmodels.SingleEthWithDHCP) and runs a
// VM with a qcow2 boot disk and a blank disk, which EVE keeps as a raw image.
// A marker is written to both disks, and the boot time of the VM tells
// whether it was restarted.
//
//  1. A marker "first" is written.
//  2. Snapshot one is taken with the guest agent running. The VM is not
//     restarted, each volume has a layer, the raw volume has a qcow2 name,
//     and the snapshot is labelled as taken with the guest frozen.
//  3. "second" is written, which also tells that the guest was thawed. The
//     guest agent is stopped and snapshot two is taken: it is labelled
//     crash-consistent. Then one is deleted. The VM is not restarted, and
//     each volume has one layer again.
//  4. "third" is written and the VM is rolled back to two, for which it is
//     restarted. Both disks read "second".
//  5. Snapshot two is deleted, which merges the layer that the guest writes
//     to. The VM is not restarted, no layer is left, and the raw volume has
//     its raw name. "fourth" is written.
//  6. The device is rebooted. Both disks read "fourth".
//
// Parameters:
//   - HYPERVISOR: only kvm takes snapshots of a running VM
func TestAppSnapshotLive(test *testing.T) {
	evetestT := evetest.Init(test)
	t := NewGomegaWithT(evetestT)
	defer evetest.Close()

	evetest.DefineTestParameters(
		evetest.HypervisorParameter(),
		evetest.FilesystemParameter(),
	)
	hypervisor := evetest.GetHypervisorParameterValue()
	if hypervisor != evetest.HypervisorKVM || evetest.GetFilesystemParameterValue() == evetest.FilesystemZFS {
		evetestT.Skip("only the file volumes of EVE-kvm on ext4 have snapshots in layers")
	}

	device := setupSnapshotDevice(hypervisor)
	vm := deploySnapshotVM(t, device, snapshotBlankDiskBytes)
	defer vm.stopWatch()
	blank := volumeFiles(device, vm.blankVolumes[0])
	writeBoth := func(marker string) {
		writeSnapshotMarker(t, device, vm.appUUID, marker)
		writeBlankDiskMarker(t, device, vm.appUUID, marker)
	}
	expectBoth := func(marker string) {
		expectSnapshotMarker(t, device, vm.appUUID, marker)
		expectBlankDiskMarker(t, device, vm.appUUID, marker)
	}

	// Phase 1.
	writeBoth("first")
	evetest.Checkpoint("vm-deployed")

	// Phase 2. The agent is installed at the first boot, after sshd answers.
	setGuestAgent(t, device, vm.appUUID, true)
	one := device.CreateAppSnapshot(vm.appUUID)
	vm.waitForSnapshots(t, "snapshot one is reported", one)
	t.Eventually(func() (int, error) { return snapshotConsistency(device, one) },
		time.Minute, 5*time.Second).Should(Equal(snapshotFrozen))
	t.Expect(device.ListVolumeSnapshots()).To(HaveLen(2))
	t.Expect(blank()).To(HaveSuffix(".qcow2"))
	expectBoth("first")
	evetest.Checkpoint("snapshot-taken")

	// Phase 3.
	writeBoth("second")
	setGuestAgent(t, device, vm.appUUID, false)
	two := device.CreateAppSnapshot(vm.appUUID)
	vm.waitForSnapshots(t, "snapshots one and two are reported", one, two)
	t.Eventually(func() (int, error) { return snapshotConsistency(device, two) },
		time.Minute, 5*time.Second).Should(Equal(snapshotCrashConsistent))
	device.DeleteAppSnapshot(vm.appUUID, one)
	vm.waitForSnapshots(t, "only snapshot two is reported", two)
	t.Eventually(device.ListVolumeSnapshots, time.Minute, 5*time.Second).Should(HaveLen(2))
	expectBoth("second")
	evetest.Checkpoint("snapshot-replaced")

	// Phase 4.
	writeBoth("third")
	device.RollbackAppToSnapshot(vm.appUUID, two)
	vm.waitForRestart(t, device, two, "the VM was restarted for the rollback")
	expectBoth("second")
	evetest.Checkpoint("rolled-back")

	// Phase 5.
	device.DeleteAppSnapshot(vm.appUUID, two)
	vm.waitForSnapshots(t, "no snapshot is reported")
	t.Eventually(device.ListVolumeSnapshots, time.Minute, 5*time.Second).Should(BeEmpty())
	t.Expect(blank()).To(HaveSuffix(".raw"))
	// The VM was started for the rollback, with the layer of the snapshot
	// as the newest file of each volume.
	t.Expect(deletedVolumeMounts(device)).To(BeEmpty(),
		"the layers of the deleted snapshot keep their space while the VM runs")
	expectBoth("second")
	writeBoth("fourth")
	evetest.Checkpoint("snapshot-deleted")

	// Phase 6.
	device.RequestReboot(true, true)
	waitForAppBootAfter(t, vm.updates, vm.bootTime, "the VM runs after the reboot",
		func(*eveinfo.ZInfoApp) bool { return true }, func(info *eveinfo.ZInfoApp) (string, bool) { return appHasError(info) })
	waitForAppSSH(t, device, vm.appUUID)
	expectBoth("fourth")
	evetest.Checkpoint("rebooted")

	deleteAppAndWait(t, device, vm.devConfig, vm.appUUID)
}
