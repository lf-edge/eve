// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

// Test that a vault whose persisted key-derivation mode was lost still opens.

package security

import (
	"strings"
	"testing"

	// revive:disable:dot-imports
	. "github.com/onsi/gomega"

	"github.com/lf-edge/eve/evetest"
	"github.com/lf-edge/eve/evetest/netmodels"
	pillartypes "github.com/lf-edge/eve/pkg/pillar/types"
)

const (
	// Persisted pubsub topic holding the single bit that says which key
	// derivation the vault was created with. Overwriting it with the wrong
	// derivation is the injected fault.
	vaultKeyModeDir  = "/persist/status/vaultmgr/VaultConfig"
	vaultKeyModeFile = vaultKeyModeDir + "/global.json"
	// types.VaultConfig with TpmKeyOnly false: the pre-7.10.0 merged
	// derivation, which cannot open a vault created TPM-key-only.
	vaultKeyModeMerged = `{"TpmKeyOnly":false}`

	// Written into the vault before the fault. Reading the same content back
	// afterwards is what separates "the original vault was opened" from "an
	// empty one was created in its place".
	vaultMarkerFile    = pillartypes.SealedDirName + "/evetest-keymode-marker"
	vaultMarkerContent = "keymode-recovery-marker"
)

// TestVaultKeyModeRecovery verifies that a device recovers on its own when the
// file recording which key derivation its vault was created with names the
// wrong one.
//
// /persist/status/vaultmgr/VaultConfig holds one bit: whether the vault key is
// the TPM key alone or that key merged with a build-time constant (the
// pre-7.10.0 form). A device can end up with the wrong bit recorded. An EVE
// that lost the file to an e2fsck repair of a torn /persist guessed the mode
// from whether the vault existed -- which for any existing vault answers
// "merged" -- and wrote that guess out before anything tried to unlock with
// it; and the vault recreate path keys its replacement TPM-key-only whatever
// the old vault used. Either way the recorded mode does not open the vault.
//
// The TPM unseal still succeeds and only the filesystem's own key check
// refuses, so the failure reads as a broken seal: the controller-key fallback
// re-seals and fails identically, and the device parks in maintenance mode with
// the vault locked. Treating the recorded mode as authoritative made that
// permanent.
//
// Fault injection
// ---------------
// The persisted VaultConfig is overwritten with the merged derivation, then a
// controller-requested reboot. Writing the wrong bit rather than removing the
// file is what keeps the fault reachable: a device with no recorded mode at all
// starts from TPM-key-only and opens this vault on the first attempt.
//
// Evidence is read from the device's own /persist/newlog rather than from the
// controller: vaultmgr logs this during early boot, and those records reach the
// controller far too late to assert on within a test.
//
// Phases / assertions
// -------------------
//  1. setup-done: the device runs the filesystem this variant targets, its vault
//     is open and locally sealed (see settleVaultSeal), and its persisted mode is
//     TPM-key-only. That last check is load-bearing: against a vault created
//     with the merged key the fault below would record the mode already in use
//     and the test would prove nothing.
//  2. A marker file goes into the vault, to tell a recovered vault from a
//     recreated one.
//  3. rebooted-with-wrong-key-mode: the fault is confirmed to have landed before
//     the reboot, and again from the device's own logs afterwards. A fault that
//     silently failed to land would let every assertion below pass on an
//     ordinary boot, so the log counts are taken as a baseline first and
//     required to grow.
//  4. The logs must show the recorded mode failing and the other derivation
//     opening the vault; the unlock method must be the local TPM seal, since the
//     controller-key fallback and the wipe-and-recreate path would also end with
//     a device reporting an open vault; the marker must read back; the corrected
//     mode must be persisted; and the device must not be in maintenance mode.
//  5. rebooted-with-corrected-key-mode: a second reboot must open the vault on
//     the recorded mode with no retry, so the correction is what survives.
//
// The ZFS variant exercises a different vault handler with the same fault,
// retrying only the `zfs load-key`.
//
// Network model
// -------------
//   - netmodels.SingleEthWithDHCP -- not needed by the test itself, but the
//     network model is compared before device requirements are, so declaring the
//     same one as the rest of the suite is what keeps the SDN and EVE VMs from
//     being rebuilt.
//
// Test params
// -----------
//   - HYPERVISOR (defaults to KVM).
//   - FILESYSTEM (ext4|zfs, defaults to ext4).
//
// Suite placement: TestSecuritySuite, with one variant per filesystem, last
// because the filesystem is part of the device requirements and neither variant
// can share the device the rest of the suite reuses.
func TestVaultKeyModeRecovery(test *testing.T) {
	evetestT := evetest.Init(test)
	t := NewGomegaWithT(evetestT)
	defer evetest.Close()

	evetest.DefineTestParameters(
		evetest.HypervisorParameter(),
		evetest.FilesystemParameter(),
	)
	hypervisor := evetest.GetHypervisorParameterValue()
	filesystem := evetest.GetFilesystemParameterValue()

	evetest.Setup(
		evetest.RequireEdgeDevice{
			Name:           devName,
			WithHypervisor: hypervisor,
			// The whole scenario is about a TPM-derived key; without a TPM
			// vaultmgr never consults the mode at all.
			WithTPM:           true,
			WithFilesystem:    filesystem,
			DeviceReusePolicy: evetest.ResetDeviceConfig,
		},
		evetest.RequireNetworkModel{
			NetworkModel: netmodels.SingleEthWithDHCP,
		},
	)
	device := evetest.GetEdgeDevice(devName)
	if hypervisor == evetest.HypervisorKubevirt {
		device.WaitForClusterNodeIsReady(clusterNodeReadyTimeout)
	}
	log := evetest.Logger()

	// A device configuration has to be in place before the reboots below:
	// RequestReboot carries the reboot command on the device's current config,
	// and there is none until one is applied.
	device.ApplyConfig(vaultMgmtPortConfig(), true, true)

	// Which of the two vault handlers is under test is decided by what EVE
	// actually installed, so read it off the device rather than trusting the
	// requirement to have been honored.
	persistType, _, err := device.RunShellScript(
		"cat /run/eve.persist_type", shellCmdTimeout, 0)
	t.Expect(err).ToNot(HaveOccurred())
	t.Expect(strings.TrimSpace(persistType)).To(Equal(filesystem.String()),
		"the vault handler under test is selected by the /persist filesystem")

	waitForVaultOpen(t, device, filesystem, "before the fault")
	settleVaultSeal(t, device, filesystem)

	var keyMode pillartypes.VaultConfig
	t.Eventually(func() error {
		return evetest.ReadPublication(device, "vaultmgr", true, "global", &keyMode)
	}, vaultOpenTimeout, pollingInterval).Should(Succeed(),
		"vaultmgr must have persisted the vault key mode")
	t.Expect(keyMode.TpmKeyOnly).To(BeTrue(),
		"this test needs a vault created TPM-key-only; against one created with "+
			"the merged key the fault below would record the derivation already "+
			"in use and nothing would be exercised")
	evetest.Checkpoint("setup-done")

	runInPillar(t, device,
		"sh -c 'printf %s "+vaultMarkerContent+" > "+vaultMarkerFile+"'")
	runInPillar(t, device, "sync")

	// Baselines: these messages recur across boots, so only growth after the
	// fault is evidence.
	const (
		msgWrongFromDisk = "Vault config inited with tpmkeyonly false"
		msgRetry         = "Vault did not open with tpmKeyOnly=false"
		msgOpened        = "Vault opened with tpmKeyOnly=true"
		msgRecorded      = "Publishing Vault Config with tpmKeyOnly true"
		msgFromDisk      = "Vault config inited with tpmkeyonly true"
	)
	base := map[string]int{}
	for _, msg := range []string{msgWrongFromDisk, msgRetry, msgOpened, msgRecorded} {
		base[msg] = newlogCount(t, device, msg)
	}

	log.Infof("Recording the wrong vault key mode in %s...", vaultKeyModeFile)
	_, stderr, err := device.RunShellScript(
		"echo '"+vaultKeyModeMerged+"' > "+vaultKeyModeFile, shellCmdTimeout, 0)
	t.Expect(err).ToNot(HaveOccurred(),
		"failed to write %s (stderr: %s)", vaultKeyModeFile, stderr)
	device.SyncDisks()
	recorded, err := device.ReadFile(vaultKeyModeFile)
	t.Expect(err).ToNot(HaveOccurred())
	t.Expect(strings.TrimSpace(string(recorded))).To(Equal(vaultKeyModeMerged),
		"%s still records the working mode, so the reboot below would be an "+
			"ordinary one and every assertion after it would pass without the "+
			"fault", vaultKeyModeFile)

	log.Infof("Rebooting the device with the wrong vault key mode recorded...")
	device.RequestReboot(false, true)
	evetest.Checkpoint("rebooted-with-wrong-key-mode")

	waitForVaultOpen(t, device, filesystem, "after the wrong key mode was recorded")

	// The fault landed: vaultmgr read the merged derivation off disk on this
	// boot.
	expectNewlogGrew(t, device, msgWrongFromDisk, base[msgWrongFromDisk],
		"vaultmgr must read the merged derivation the fault recorded")
	// The recorded mode did not open the vault, and the other derivation did.
	expectNewlogGrew(t, device, msgRetry, base[msgRetry],
		"the recorded mode must fail and be retried, not be trusted")
	expectNewlogGrew(t, device, msgOpened, base[msgOpened],
		"the vault must open with the derivation the record got wrong")
	expectNewlogGrew(t, device, msgRecorded, base[msgRecorded],
		"the derivation that opened the vault must replace the recorded one")

	// The local seal is what opened it. The controller-key fallback and the
	// wipe-and-recreate path both also end with an open vault, so this is what
	// distinguishes recovery from either of them.
	st := readVaultStatus(t, device)
	t.Expect(st.UnlockMethod).To(Equal(unlockTPMLocalSealed),
		"the vault must be opened by the local TPM seal, not the controller key "+
			"or a recreate (unlockMethod=%d mismatchingPCRs=%v)",
		st.UnlockMethod, st.MismatchingPCRs)

	marker := runInPillar(t, device, "cat "+vaultMarkerFile)
	t.Expect(strings.TrimSpace(marker)).To(Equal(vaultMarkerContent),
		"the vault that was opened must be the one the marker was written to")

	keyMode = pillartypes.VaultConfig{}
	t.Eventually(func() error {
		return evetest.ReadPublication(device, "vaultmgr", true, "global", &keyMode)
	}, vaultOpenTimeout, pollingInterval).Should(Succeed(),
		"the mode that opened the vault must be persisted")
	t.Expect(keyMode.TpmKeyOnly).To(BeTrue(),
		"the persisted mode must be the one that worked, not the recorded one")

	// The reboot wait already required a post-reboot info message, so this reads
	// the recovered boot's own report rather than a stale one.
	devInfo := device.GetDeviceInfo()
	t.Expect(devInfo.GetMaintenanceMode()).To(BeFalse(),
		"the device must not park in maintenance mode: reasons=%v",
		devInfo.GetMaintenanceModeReasons())

	stickyBase := map[string]int{
		msgWrongFromDisk: newlogCount(t, device, msgWrongFromDisk),
		msgRetry:         newlogCount(t, device, msgRetry),
		msgFromDisk:      newlogCount(t, device, msgFromDisk),
	}
	log.Infof("Rebooting the device again, now with the key mode corrected...")
	device.RequestReboot(false, true)
	evetest.Checkpoint("rebooted-with-corrected-key-mode")

	waitForVaultOpen(t, device, filesystem, "after a second reboot")

	// Positive control for the two no-growth assertions below: this boot did log
	// about the vault config, and what it logged is the corrected mode.
	expectNewlogGrew(t, device, msgFromDisk, stickyBase[msgFromDisk],
		"vaultmgr must read the corrected mode from disk")
	t.Expect(newlogCount(t, device, msgWrongFromDisk)).To(
		Equal(stickyBase[msgWrongFromDisk]),
		"the correction must survive the reboot")
	t.Expect(newlogCount(t, device, msgRetry)).To(Equal(stickyBase[msgRetry]),
		"a mode that opens the vault must not cost a second attempt")

	runInPillar(t, device, "rm -f "+vaultMarkerFile)
}
