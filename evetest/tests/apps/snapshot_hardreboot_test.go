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
	uuid "github.com/satori/go.uuid"
)

// snapshotBigDiskBytes is a second blank disk, for data that takes a merge
// long enough to be cut off.
const snapshotBigDiskBytes = 3 * evetest.GiB

// States of a snapshot record, see types.VolumesSnapshotStatus in pillar.
const (
	snapshotRecordCreating    = 1
	snapshotRecordRollingBack = 3
	snapshotRecordDeleting    = 4
)

// TestAppSnapshotHardReboot checks that a device which loses power in the
// middle of a snapshot action comes back with the data of its VM intact, and
// that the snapshot can be used or removed afterwards.
//
// The device has one Ethernet port (netmodels.SingleEthWithDHCP) and runs a
// VM with a qcow2 boot disk and two blank disks, which EVE keeps as raw
// images. A marker is kept on the boot disk and on the small blank disk.
// The device is reset as soon as it has saved the record of the action in the
// state of that action; where exactly that lands is not controlled.
//
//  1. Creation: "c0" is written, a snapshot is asked for and the device is
//     reset. Both disks read "c0". The snapshot is reported, usable or
//     failed. A usable one is rolled back to. Then it is deleted.
//  2. Deletion: a snapshot is taken, 2 GiB are written to the big disk and
//     "m1" to the markers. The deletion is asked for and the device is reset
//     while the layers are merged. The markers read "m1", the 2 GiB have
//     their checksum, and the snapshot is gone.
//  3. Rollback: a snapshot is taken at "r0", "r1" is written, the rollback is
//     asked for and the device is reset. The VM comes up with "r0".
//
// Parameters:
//   - HYPERVISOR: only kvm takes snapshots of a running VM
func TestAppSnapshotHardReboot(test *testing.T) {
	evetestT := evetest.Init(test)
	t := NewGomegaWithT(evetestT)
	defer evetest.Close()
	log := evetest.Logger()

	evetest.DefineTestParameters(
		evetest.HypervisorParameter(),
		evetest.FilesystemParameter(),
	)
	hypervisor := evetest.GetHypervisorParameterValue()
	if hypervisor != evetest.HypervisorKVM || evetest.GetFilesystemParameterValue() == evetest.FilesystemZFS {
		evetestT.Skip("only the file volumes of EVE-kvm on ext4 have snapshots in layers")
	}

	device := setupSnapshotDevice(hypervisor)
	vm := deploySnapshotVM(t, device, snapshotBlankDiskBytes, snapshotBigDiskBytes)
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
	inGuest := func(script string, timeout time.Duration) string {
		var out string
		t.Eventually(func(g Gomega) {
			var err error
			out, _, err = device.RunShellScriptInsideApp(vm.appUUID, appAuth, script, timeout, 0)
			g.Expect(err).ToNot(HaveOccurred())
		}, 3*timeout, 5*time.Second).Should(Succeed())
		return strings.TrimSpace(out)
	}
	layout := func(when string) {
		out, _, _ := device.RunShellScript(
			"ls -la /persist/vault/volumes /persist/clear/volumes /persist/vault/volumes-layers/* "+
				"/persist/clear/volumes-layers/* 2>/dev/null; "+
				"cat /persist/snapshots/*/volumesSnapshotStatus.json 2>/dev/null", time.Minute, 0)
		log.Infof("Volumes %s:\n%s", when, out)
	}
	// resetWhen resets the device as soon as the record of a snapshot is in
	// the given state on its disk, and waits until the VM runs again. The
	// watch is started before ask, which asks for the action: the action
	// can be over before a command reaches the device.
	resetWhen := func(state int, delay time.Duration, ask func()) {
		seen := make(chan error, 1)
		go func() {
			out, _, err := device.RunShellScript(fmt.Sprintf(
				`i=0; until grep -qs '"State":%d' /persist/snapshots/*/volumesSnapshot*.json; do
					i=$((i+1)); [ $i -ge 3000 ] && exit 1; sleep 0.05; done; echo SEEN`, state),
				4*time.Minute, 0)
			if err == nil && !strings.Contains(out, "SEEN") {
				err = fmt.Errorf("output %q", out)
			}
			seen <- err
		}()
		// The watch has to run on the device before the action is asked for.
		time.Sleep(5 * time.Second)
		ask()
		t.Expect(<-seen).ToNot(HaveOccurred(), "no record reached state %d", state)
		time.Sleep(delay)
		device.HardReboot(true)
		layout(fmt.Sprintf("after the reset in state %d", state))
		report := waitForAppBootAfter(t, vm.updates, vm.bootTime, "the VM runs after the reset",
			func(*eveinfo.ZInfoApp) bool { return true },
			func(*eveinfo.ZInfoApp) (string, bool) { return "", false })
		vm.bootTime = report.GetBootTime().AsTime()
		waitForAppSSH(t, device, vm.appUUID)
	}
	// noSnapshotLeft waits until neither the device nor its volumes know a snapshot.
	noSnapshotLeft := func() {
		t.Eventually(vm.updates, snapshotStepTimeout).Should(Receive(Satisfy(
			func(info *eveinfo.ZInfoApp) bool { return len(info.GetSnapshots()) == 0 })))
		t.Eventually(device.ListVolumeSnapshots, 2*time.Minute, 5*time.Second).Should(BeEmpty())
		t.Expect(blank()).To(HaveSuffix(".raw"))
	}
	setGuestAgent(t, device, vm.appUUID, true)

	// Phase 1.
	writeBoth("c0")
	var created uuid.UUID
	resetWhen(snapshotRecordCreating, 0, func() { created = device.CreateAppSnapshot(vm.appUUID) })
	expectBoth("c0")
	var snapshot *eveinfo.ZInfoSnapshot
	t.Eventually(vm.updates, snapshotStepTimeout).Should(Receive(Satisfy(
		func(info *eveinfo.ZInfoApp) bool {
			snapshot = reportedSnapshot(info, created)
			return snapshot != nil
		})))
	if failure := snapshot.GetSnapErr().GetDescription(); failure != "" {
		log.Infof("The creation was cut off: %s", failure)
	} else {
		log.Infof("The creation was complete before the reset")
		writeBoth("c1")
		device.RollbackAppToSnapshot(vm.appUUID, created)
		vm.waitForRestart(t, device, created, "the VM was restarted for the rollback")
		expectBoth("c0")
	}
	device.DeleteAppSnapshot(vm.appUUID, created)
	noSnapshotLeft()
	expectBoth("c0")
	evetest.Checkpoint("creation-cut")

	// Phase 2.
	merged, _ := vm.takeSnapshot(t, device)
	bigDisk := fmt.Sprintf(`for d in /sys/block/*; do [ "$(cat $d/size)" = %d ] && echo /dev/${d##*/}; done | head -1`,
		snapshotBigDiskBytes/512)
	sum := "dd if=$(" + bigDisk + ") bs=1M count=2048 2>/dev/null | sha256sum | cut -c1-16"
	inGuest("dd if=/dev/urandom of=$("+bigDisk+") bs=1M count=2048 conv=fsync 2>/dev/null && echo done", 10*time.Minute)
	written := inGuest(sum, 5*time.Minute)
	writeBoth("m1")
	resetWhen(snapshotRecordDeleting, time.Second, func() { device.DeleteAppSnapshot(vm.appUUID, merged) })
	expectBoth("m1")
	t.Expect(inGuest(sum, 5*time.Minute)).To(Equal(written), "the data written before the deletion")
	noSnapshotLeft()
	evetest.Checkpoint("merge-cut")

	// Phase 3.
	writeBoth("r0")
	rolled, _ := vm.takeSnapshot(t, device)
	writeBoth("r1")
	resetWhen(snapshotRecordRollingBack, 0, func() { device.RollbackAppToSnapshot(vm.appUUID, rolled) })
	expectBoth("r0")
	t.Expect(inGuest(sum, 5*time.Minute)).To(Equal(written), "the big disk after the rollback")
	device.DeleteAppSnapshot(vm.appUUID, rolled)
	noSnapshotLeft()
	expectBoth("r0")
	evetest.Checkpoint("rollback-cut")

	deleteAppAndWait(t, device, vm.devConfig, vm.appUUID)
}
