// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package apps_test

import (
	"testing"
	"time"

	// revive:disable:dot-imports
	. "github.com/onsi/gomega"

	"github.com/lf-edge/eve/evetest"
)

// hangingThawAgent replaces the guest agent of the VM by one that takes the
// freeze and never answers the thaw: its hook for the thaw does not return,
// and the agent does one thing at a time.
const hangingThawAgent = `rc-service qemu-guest-agent stop
cat > /root/freeze-hook <<'HOOK'
#!/bin/sh
[ "$1" = thaw ] && sleep 3600
exit 0
HOOK
chmod +x /root/freeze-hook
qemu-ga -d -m virtio-serial -p /dev/virtio-ports/org.qemu.guest_agent.0 --fsfreeze-hook=/root/freeze-hook && echo AGENT-OK`

// TestAppSnapshotOfAGuestThatDoesNotThaw checks that EVE restarts an app
// whose guest does not confirm the thaw after a snapshot, and that the
// snapshot is good all the same. A guest with frozen filesystems cannot
// work, and EVE cannot tell this guest from one.
//
// The device has one Ethernet port (netmodels.SingleEthWithDHCP) and runs a
// VM with a qcow2 boot disk.
//
//  1. A marker "first" is written, and the guest agent is replaced by one
//     that never answers a thaw.
//  2. A snapshot is taken. EVE tries the thaw for a minute and then restarts
//     the VM, which the boot time of the VM tells. The snapshot is reported
//     without an error, and neither has the app one.
//  3. The disk reads "first" and takes "second": the new guest works.
//
// Parameters:
//   - HYPERVISOR: only kvm takes snapshots of a running VM
func TestAppSnapshotOfAGuestThatDoesNotThaw(test *testing.T) {
	evetestT := evetest.Init(test)
	t := NewGomegaWithT(evetestT)
	defer evetest.Close()

	evetest.DefineTestParameters(
		evetest.HypervisorParameter(),
		evetest.FilesystemParameter(),
	)
	hypervisor := evetest.GetHypervisorParameterValue()
	if hypervisor != evetest.HypervisorKVM || evetest.GetFilesystemParameterValue() == evetest.FilesystemZFS {
		evetestT.Skip("only the file volumes of EVE-kvm on ext4 have snapshots of a running VM")
	}

	device := setupSnapshotDevice(hypervisor)
	vm := deploySnapshotVM(t, device)
	defer vm.stopWatch()

	// Phase 1. The agent is installed at the first boot, after sshd answers.
	writeSnapshotMarker(t, device, vm.appUUID, "first")
	setGuestAgent(t, device, vm.appUUID, true)
	t.Eventually(func(g Gomega) {
		out, _, err := device.RunShellScriptInsideApp(vm.appUUID, appAuth, hangingThawAgent, time.Minute, 0)
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(out).To(ContainSubstring("AGENT-OK"))
	}, 3*time.Minute, 10*time.Second).Should(Succeed())
	evetest.Checkpoint("agent-replaced")

	// Phase 2.
	snapshotID := device.CreateAppSnapshot(vm.appUUID)
	report := vm.waitForRestart(t, device, snapshotID, "EVE restarted the VM and the snapshot is reported")
	t.Expect(reportedSnapshot(report, snapshotID).GetSnapErr().GetDescription()).To(BeEmpty())
	_, failed := appHasError(report)
	t.Expect(failed).To(BeFalse(), "the restart is all the user gets to see")
	evetest.Checkpoint("restarted")

	// Phase 3.
	expectSnapshotMarker(t, device, vm.appUUID, "first")
	writeSnapshotMarker(t, device, vm.appUUID, "second")
	expectSnapshotMarker(t, device, vm.appUUID, "second")

	deleteAppAndWait(t, device, vm.devConfig, vm.appUUID)
}
