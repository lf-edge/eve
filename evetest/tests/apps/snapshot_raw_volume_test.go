// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package apps_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	// revive:disable:dot-imports
	. "github.com/onsi/gomega"

	eveinfo "github.com/lf-edge/eve-api/go/info"
	"github.com/lf-edge/eve/evetest"
	"github.com/lf-edge/eve/evetest/matchers"
	uuid "github.com/satori/go.uuid"
)

const snapshotBlankDiskBytes = 16 * evetest.MiB

// snapshotBlankDisk is the guest's name of the blank disk: the one of its size.
var snapshotBlankDisk = fmt.Sprintf(
	`for d in /sys/block/*; do [ "$(cat $d/size)" = %d ] && echo /dev/${d##*/}; done | head -1`,
	snapshotBlankDiskBytes/512)

// writeBlankDiskMarker writes marker to the start of the blank disk of the VM.
func writeBlankDiskMarker(t *WithT, device *evetest.EdgeDevice, appUUID uuid.UUID, marker string) {
	script := fmt.Sprintf(`d=$(%s); [ -b "$d" ] && printf '%%-16s' %q | dd of=$d bs=16 count=1 conv=fsync && echo WROTE-OK`,
		snapshotBlankDisk, marker)
	t.Eventually(func(g Gomega) {
		out, _, err := device.RunShellScriptInsideApp(appUUID, appAuth, script, time.Minute, 0)
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(out).To(ContainSubstring("WROTE-OK"))
	}, 3*time.Minute, 5*time.Second).Should(Succeed())
}

// expectBlankDiskMarker asserts what the start of the blank disk of the VM reads.
func expectBlankDiskMarker(t *WithT, device *evetest.EdgeDevice, appUUID uuid.UUID, marker string) {
	script := fmt.Sprintf(`d=$(%s); dd if=$d bs=16 count=1 2>/dev/null`, snapshotBlankDisk)
	t.Eventually(func(g Gomega) {
		out, _, err := device.RunShellScriptInsideApp(appUUID, appAuth, script, time.Minute, 0)
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(strings.TrimSpace(out)).To(Equal(marker))
	}, 3*time.Minute, 5*time.Second).Should(Succeed())
}

// volumeFiles returns the names that the volume has in the volumes
// directories of the device.
func volumeFiles(device *evetest.EdgeDevice, volume uuid.UUID) func() (string, error) {
	return func() (string, error) {
		out, _, err := device.RunShellScript(fmt.Sprintf(
			"ls /persist/clear/volumes /persist/vault/volumes 2>/dev/null | grep %s || true", volume),
			30*time.Second, 0)
		return strings.Join(strings.Fields(out), " "), err
	}
}

// TestAppSnapshotRawVolume checks the snapshot of an app that has a raw
// volume next to its qcow2 boot disk. A snapshot is a qcow2 layer on top of
// each image, so the raw volume is what differs: while it has the layer, its
// file in the volumes directory has a qcow2 name, and without it a raw one.
//
// Network model
// -------------
//   - netmodels.SingleEthWithDHCP -- controller reachability, the image
//     download and SSH into the VM through a port forward.
//
// Phases
// ------
//  1. Deploy an Alpine VM from a qcow2 image with a blank volume as a second
//     disk, and write the marker "first" to both disks.
//  2. Ask for a snapshot. Each volume holds one. The blank volume has a
//     qcow2 name, and the VM reads "first" from both disks.
//  3. Write the marker "second" to both disks and ask for a rollback. Both
//     read "first" again.
//  4. Reboot the device. The VM runs and both disks read "first".
//  5. Take the snapshot off the config and deactivate the VM. The volumes
//     hold no snapshot and the blank volume has its raw name again. Activate
//     the VM; both disks still read "first".
//
// Test params
// -----------
//   - HYPERVISOR (defaults to KVM). Skipped under Kubevirt, where a volume is
//     a PVC.
//
// Suite placement
// ---------------
//   - Not in a suite yet.
func TestAppSnapshotRawVolume(test *testing.T) {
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
	t.Expect(blank()).To(HaveSuffix(".raw"))
	evetest.Checkpoint("vm-deployed")

	// Phase 2.
	snapshotID, _ := vm.takeSnapshot(t, device)
	t.Expect(device.ListVolumeSnapshots()).To(HaveLen(2))
	t.Expect(blank()).To(HaveSuffix(".qcow2"))
	expectBoth("first")
	evetest.Checkpoint("snapshot-created")

	// Phase 3.
	writeBoth("second")
	device.RollbackAppToSnapshot(vm.appUUID, snapshotID)
	vm.waitForRestart(t, device, snapshotID, "the VM was restarted for the rollback")
	expectBoth("first")
	evetest.Checkpoint("rolled-back")

	// Phase 4.
	device.RequestReboot(true, true)
	vm.waitForRestart(t, device, snapshotID,
		"the VM runs after the reboot and the snapshot is still reported")
	t.Expect(device.ListVolumeSnapshots()).To(HaveLen(2))
	expectBoth("first")
	evetest.Checkpoint("rebooted")

	// Phase 5.
	device.DeleteAppSnapshot(vm.appUUID, snapshotID)
	device.DeactivateApplication(vm.appUUID, true, snapshotStepTimeout)
	t.Eventually(vm.updates, snapshotStepTimeout).Should(Receive(matchers.SatisfyPredicate(
		"the snapshot is not reported any more",
		func(info *eveinfo.ZInfoApp) bool {
			return reportedSnapshot(info, snapshotID) == nil
		}).StopIf(snapshotFailed(snapshotID))))
	t.Eventually(device.ListVolumeSnapshots, time.Minute, 5*time.Second).Should(BeEmpty())
	t.Expect(blank()).To(HaveSuffix(".raw"))
	device.ActivateApplication(vm.appUUID, true, snapshotStepTimeout)
	waitForAppSSH(t, device, vm.appUUID)
	expectBoth("first")
	evetest.Checkpoint("snapshot-deleted")

	deleteAppAndWait(t, device, vm.devConfig, vm.appUUID)
}
