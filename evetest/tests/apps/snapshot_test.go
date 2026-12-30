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
)

// TestAppSnapshot takes a snapshot of a VM's volumes, rolls the VM back to
// it, reboots the device and deletes the snapshot, the way a controller asks
// for these through the app instance config.
//
// What the device reports about the snapshot is one half of every step. The
// other half is the disk: a marker on the boot disk of the VM tells whether a
// rollback brought the content back, and the list of snapshots that the
// volumes hold tells whether a deletion left one behind.
//
// Network model
// -------------
//   - netmodels.SingleEthWithDHCP -- controller reachability, the image
//     download and SSH into the VM through a port forward.
//
// Phases
// ------
//  1. Deploy an Alpine VM from a qcow2 image and write the marker "first".
//  2. Ask for a snapshot. The device stops the VM, takes the snapshot and
//     starts the VM again, and only then reports the snapshot, without an
//     error and with a creation time. The volumes hold one snapshot each.
//  3. Write the marker "second" and ask for a rollback. After the VM has
//     been stopped and started the marker reads "first" again.
//  4. Reboot the device. The snapshot is reported as before, with the same
//     creation time, so it was restored from the device's record and not
//     taken again; the VM runs on the rolled back volume.
//  5. Take the snapshot off the config. It is deleted only when the VM is
//     down: the volumes keep it while the VM runs. Deactivate the VM: the
//     device stops reporting the snapshot and the volumes hold none.
//     Activate the VM again; the marker is still "first".
//
// Test params
// -----------
//   - HYPERVISOR (defaults to KVM). Skipped under Kubevirt, where a volume is
//     a PVC and snapshots are not implemented.
//   - FILESYSTEM (defaults to ext4). On ext4 a snapshot is an internal
//     snapshot of the qcow2 image, on ZFS a snapshot of the zvol.
//
// Suite placement
// ---------------
//   - TestAppsSuite, once per filesystem.
func TestAppSnapshot(test *testing.T) {
	evetestT := evetest.Init(test)
	t := NewGomegaWithT(evetestT)
	defer evetest.Close()

	evetest.DefineTestParameters(
		evetest.HypervisorParameter(),
		evetest.FilesystemParameter(),
	)
	hypervisor := evetest.GetHypervisorParameterValue()
	if hypervisor == evetest.HypervisorKubevirt {
		evetestT.Skip("snapshots are not implemented for the volumes of Kubevirt")
	}

	device := setupSnapshotDevice(hypervisor)
	vm := deploySnapshotVM(t, device)
	defer vm.stopWatch()

	// Phase 1.
	writeSnapshotMarker(t, device, vm.appUUID, "first")
	t.Expect(device.ListVolumeSnapshots()).To(BeEmpty())
	evetest.Checkpoint("vm-deployed")

	// Phase 2.
	snapshotID, appInfo := vm.takeSnapshot(t, device)
	created := reportedSnapshot(appInfo, snapshotID).GetCreateTime().AsTime()
	t.Expect(created.IsZero()).To(BeFalse(), "the snapshot is reported without a creation time")
	t.Expect(device.ListVolumeSnapshots()).To(HaveLen(1))
	evetest.Checkpoint("snapshot-created")

	// Phase 3.
	writeSnapshotMarker(t, device, vm.appUUID, "second")
	device.RollbackAppToSnapshot(vm.appUUID, snapshotID)
	vm.waitForRestart(t, device, snapshotID, "the VM was restarted for the rollback")
	expectSnapshotMarker(t, device, vm.appUUID, "first")
	evetest.Checkpoint("rolled-back")

	// Phase 4.
	device.RequestReboot(true, true)
	appInfo = vm.waitForRestart(t, device, snapshotID,
		"the VM runs after the reboot and the snapshot is still reported")
	t.Expect(reportedSnapshot(appInfo, snapshotID).GetCreateTime().AsTime()).To(Equal(created),
		"the snapshot was taken again after the reboot")
	t.Expect(device.ListVolumeSnapshots()).To(HaveLen(1))
	expectSnapshotMarker(t, device, vm.appUUID, "first")
	evetest.Checkpoint("rebooted")

	// Phase 5.
	device.DeleteAppSnapshot(vm.appUUID, snapshotID)
	if evetest.GetFilesystemParameterValue() == evetest.FilesystemZFS {
		// Only a snapshot in layers on file volumes goes while the VM runs.
		t.Consistently(device.ListVolumeSnapshots, 45*time.Second, 5*time.Second).Should(HaveLen(1),
			"the snapshot was deleted while the VM runs")
	}
	device.DeactivateApplication(vm.appUUID, true, snapshotStepTimeout)
	t.Eventually(vm.updates, snapshotStepTimeout).Should(Receive(matchers.SatisfyPredicate(
		"the snapshot is not reported any more",
		func(info *eveinfo.ZInfoApp) bool {
			return reportedSnapshot(info, snapshotID) == nil
		}).StopIf(snapshotFailed(snapshotID))))
	t.Eventually(device.ListVolumeSnapshots, time.Minute, 5*time.Second).Should(BeEmpty())
	device.ActivateApplication(vm.appUUID, true, snapshotStepTimeout)
	waitForAppSSH(t, device, vm.appUUID)
	expectSnapshotMarker(t, device, vm.appUUID, "first")
	evetest.Checkpoint("snapshot-deleted")

	deleteAppAndWait(t, device, vm.devConfig, vm.appUUID)
}
