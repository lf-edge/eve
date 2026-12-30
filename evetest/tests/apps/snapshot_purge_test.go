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

// TestAppSnapshotGoesWithAPurge checks what becomes of a snapshot when a
// purge replaces the volumes it was taken of. The data of the snapshot goes
// with the old volumes. The device must not go on reporting the snapshot as
// good, and must not take it again of the new volumes because the config
// still lists it.
//
// Network model
// -------------
//   - netmodels.SingleEthWithDHCP -- controller reachability, the image
//     download and SSH into the VM through a port forward.
//
// Phases
// ------
//  1. Deploy an Alpine VM from a qcow2 image with a blank volume as a second
//     disk, and write the marker "first" to the boot disk.
//  2. Ask for a snapshot. The device reports it without an error and each
//     volume holds one.
//  3. Purge the app with a new generation of every volume. The VM runs
//     again on new volumes, without the marker. The device reports the
//     snapshot with an error that tells that it is gone, the volumes hold
//     no snapshot, and none appears while the VM runs on.
//  4. Take the snapshot off the config. The device stops reporting it, and
//     the VM is not restarted for that.
//
// Test params
// -----------
//   - HYPERVISOR (defaults to KVM). Skipped under Kubevirt, where a volume is
//     a PVC.
//
// Suite placement
// ---------------
//   - Not in a suite yet.
func TestAppSnapshotGoesWithAPurge(test *testing.T) {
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
	vm := deploySnapshotVM(t, device, snapshotBlankDiskBytes)
	defer vm.stopWatch()

	// Phase 1.
	writeSnapshotMarker(t, device, vm.appUUID, "first")
	evetest.Checkpoint("vm-deployed")

	// Phase 2.
	snapshotID, _ := vm.takeSnapshot(t, device)
	t.Expect(device.ListVolumeSnapshots()).To(HaveLen(2))
	evetest.Checkpoint("snapshot-created")

	// Phase 3.
	device.PurgeApplication(vm.appUUID, evetest.BumpVolumeGeneration, true, purgeCompleteTimeout)
	var report *eveinfo.ZInfoApp
	t.Eventually(vm.updates, snapshotStepTimeout).Should(Receive(matchers.SatisfyPredicate(
		"the VM runs and the snapshot is reported as gone",
		func(info *eveinfo.ZInfoApp) bool {
			report = info
			return info.State == eveinfo.ZSwState_RUNNING &&
				reportedSnapshot(info, snapshotID).GetSnapErr().GetDescription() != ""
		})))
	t.Expect(reportedSnapshot(report, snapshotID).GetSnapErr().GetDescription()).To(ContainSubstring("is gone"))
	vm.bootTime = report.GetBootTime().AsTime()
	waitForAppSSH(t, device, vm.appUUID)
	out, _, err := device.RunShellScriptInsideApp(vm.appUUID, appAuth, "cat "+snapshotMarkerPath+" || echo NO-MARKER", time.Minute, 0)
	t.Expect(err).ToNot(HaveOccurred())
	t.Expect(out).To(ContainSubstring("NO-MARKER"), "the purge gave the VM a new boot disk")
	t.Expect(device.ListVolumeSnapshots()).To(BeEmpty())
	t.Consistently(device.ListVolumeSnapshots, time.Minute, 10*time.Second).Should(BeEmpty(),
		"the snapshot that the config still lists is not taken again")
	evetest.Checkpoint("purged")

	// Phase 4.
	device.DeleteAppSnapshot(vm.appUUID, snapshotID)
	t.Eventually(vm.updates, snapshotStepTimeout).Should(Receive(matchers.SatisfyPredicate(
		"the snapshot is not reported any more",
		func(info *eveinfo.ZInfoApp) bool {
			report = info
			return reportedSnapshot(info, snapshotID) == nil
		}).StopIf(appHasError)))
	t.Expect(report.State).To(Equal(eveinfo.ZSwState_RUNNING))
	t.Expect(report.GetBootTime().AsTime()).To(Equal(vm.bootTime), "the VM was not restarted")
	evetest.Checkpoint("snapshot-unlisted")

	deleteAppAndWait(t, device, vm.devConfig, vm.appUUID)
}
