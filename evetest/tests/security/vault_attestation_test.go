// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

// Test that a measured boot change locks the vault until the controller
// accepts the new measurements.

package security

import (
	"fmt"
	"testing"
	"time"

	// revive:disable:dot-imports
	. "github.com/onsi/gomega"

	eveinfo "github.com/lf-edge/eve-api/go/info"
	"github.com/lf-edge/eve/evetest"
	"github.com/lf-edge/eve/evetest/netmodels"
)

// TestVaultUnlockNeedsAttestation verifies that a change to what the boot
// measures keeps the vault locked until the controller accepts the new
// measurements, and that the device then returns to unlocking on its own.
//
// The vault key is sealed to the TPM PCRs of the boot that sealed it. A boot
// that measures something different cannot unseal it locally, and has to
// attest to the controller to get the escrowed key back; a controller that
// judges quotes against a PCR template withholds the key from a quote it does
// not recognize. Accepting the new measurements must be enough: the device
// then unlocks over the controller key and re-seals the key to the new PCRs,
// so the boot after that unlocks locally again.
//
// The measured change is an extra kernel argument, written into the UEFI
// variable GRUB appends to the kernel command line. It is the route the device
// itself uses to change kernel arguments, and GRUB measures the command line it
// boots, so nothing else on the device changes. The argument is an unknown
// module parameter, which the kernel ignores.
//
// Phases / assertions
// -------------------
//  1. setup-done: the vault is open and locally sealed (see settleVaultSeal) and
//     the controller accepts the device's quote.
//  2. enforced-unchanged-boot: the controller enforces a template made of the
//     PCRs the vault is sealed to, taken from the quote it last accepted. A
//     reboot with nothing changed must still pass attestation and unlock
//     locally: this is the control showing that the template is right and that
//     those PCRs are stable across boots, so that the refusal below can only
//     come from the change.
//  3. refused-after-cmdline-change: the extra argument is written and the
//     device rebooted. The kernel must have booted with it; the controller must
//     refuse the quote; the sealing PCRs it saw change must be exactly the ones
//     vaultmgr names as mismatching its seal; and the vault must stay locked,
//     not opened and not recreated, across several attestation retries.
//  4. unlocked-by-controller-key: the controller's template is replaced with
//     the new PCRs. On its next retry the device must pass attestation and open
//     the vault with the controller key, and report so to the controller.
//  5. resealed-to-new-pcrs: a reboot with the argument still in place must
//     unlock locally, so the controller-key unlock re-sealed to the new PCRs.
//  6. reverted-cmdline: the argument is removed and the template switched back
//     to the original PCRs. The boot without it must unlock over the controller
//     key, and the one after that locally, leaving the device as it was found.
//
// The controller template is global state and the UEFI variable outlives the
// test, so both are also reverted on failure; a device left with the variable
// set or the seal unsettled is re-settled by the next vault test.
//
// Network model
// -------------
//   - netmodels.SingleEthWithDHCP -- not needed by the test itself; declared to
//     match the rest of the suite so the SDN and EVE VMs are reused.
//
// Test params
// -----------
//   - HYPERVISOR (defaults to KVM).
//
// Requires a TPM and UEFI; skipped on a device without UEFI variables.
func TestVaultUnlockNeedsAttestation(test *testing.T) {
	evetestT := evetest.Init(test)
	t := NewGomegaWithT(evetestT)
	defer evetest.Close()

	evetest.DefineTestParameters(
		evetest.HypervisorParameter(),
	)
	hypervisor := evetest.GetHypervisorParameterValue()

	evetest.Setup(
		evetest.RequireEdgeDevice{
			Name:              devName,
			WithHypervisor:    hypervisor,
			WithTPM:           true,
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

	if !hasUEFIVariables(t, device) {
		test.Skip("the device has no UEFI variables to change the kernel command line with")
	}

	// RequestReboot carries the reboot command on the device's current config.
	device.ApplyConfig(vaultMgmtPortConfig(), true, true)
	filesystem := deviceFilesystem(t, device)

	// A variable left over from an interrupted run would be in the baseline.
	t.Expect(deleteKernelCmdlineVar(device)).To(Succeed())
	settleVaultSeal(t, device, filesystem)
	baseline := waitForAttestationComplete(t, device)
	evetest.Checkpoint("setup-done")

	cmdlineChanged := false
	defer func() {
		evetest.DisableControllerAttestationEnforcement()
		if cmdlineChanged {
			if err := deleteKernelCmdlineVar(device); err != nil {
				log.Warnf("Leaving the extra kernel argument in place: %v", err)
			}
		}
	}()

	log.Infof("Enforcing a PCR template of the unchanged boot (EVE %s)...",
		baseline.EveVersion)
	evetest.EnforceControllerAttestation(baseline)
	device.RequestReboot(false, true)
	evetest.Checkpoint("enforced-unchanged-boot")
	waitForAttestationComplete(t, device)
	waitForVaultOpen(t, device, filesystem, "on an unchanged boot")
	t.Expect(readVaultStatus(t, device).UnlockMethod).To(Equal(unlockTPMLocalSealed),
		"nothing changed, so the vault must unseal locally")

	probeArg := fmt.Sprintf("evetest.attest_probe=%d", time.Now().Unix())
	log.Infof("Adding %q to the kernel command line and rebooting...", probeArg)
	cmdlineChanged = true
	setKernelCmdlineVar(t, device, probeArg)
	device.RequestReboot(false, true)
	evetest.Checkpoint("refused-after-cmdline-change")

	t.Expect(kernelCmdlineHas(t, device, probeArg)).To(BeTrue(),
		"GRUB must append the UEFI variable to the kernel command line")
	refused := waitForQuoteRefused(t, device, "after the kernel command line changed")
	changed := changedSealingPCRs(baseline, refused)
	log.Infof("Sealing PCRs changed by the kernel argument: %v", changed)
	t.Expect(changed).ToNot(BeEmpty(),
		"the controller refused a quote whose sealing PCRs did not change")

	t.Eventually(func(g Gomega) {
		st := readVaultStatus(g, device)
		g.Expect(st.MismatchingPCRs).ToNot(BeEmpty())
	}, vaultOpenTimeout, pollingInterval).Should(Succeed(),
		"vaultmgr must report the local unseal failing on a PCR mismatch")
	st := readVaultStatus(t, device)
	t.Expect(st.MismatchingPCRs).To(ConsistOf(changed),
		"the PCRs failing the seal must be the ones the controller saw change")

	// Long enough for several attestation retries, 15s apart.
	t.Consistently(func(g Gomega) {
		st := readVaultStatus(g, device)
		g.Expect(st.Status).ToNot(
			Equal(int(eveinfo.DataSecAtRestStatus_DATASEC_AT_REST_ENABLED)))
		g.Expect(st.UnlockMethod).To(BeZero())
	}, time.Minute, pollingInterval).Should(Succeed(),
		"the vault must stay locked while the controller refuses the quote")

	log.Infof("Accepting the new PCRs on the controller...")
	evetest.EnforceControllerAttestation(sealingPCRTemplate(t, refused))
	evetest.Checkpoint("unlocked-by-controller-key")
	waitForAttestationComplete(t, device)
	waitForVaultOpen(t, device, filesystem, "with the controller key")
	t.Expect(readVaultStatus(t, device).UnlockMethod).To(Equal(unlockControllerKey),
		"the local seal still names the old PCRs, so the controller key must "+
			"be what opened the vault")
	expectVaultReported(t, device,
		eveinfo.DataSecAtRestStatus_DATASEC_AT_REST_ENABLED,
		eveinfo.VaultUnlockMethod_VAULT_UNLOCK_METHOD_CONTROLLER_KEY,
		"after the controller accepted the new PCRs")

	log.Infof("Rebooting with the kernel argument still in place...")
	device.RequestReboot(false, true)
	evetest.Checkpoint("resealed-to-new-pcrs")
	t.Expect(kernelCmdlineHas(t, device, probeArg)).To(BeTrue())
	waitForAttestationComplete(t, device)
	waitForVaultOpen(t, device, filesystem, "after the re-seal")
	t.Expect(readVaultStatus(t, device).UnlockMethod).To(Equal(unlockTPMLocalSealed),
		"the controller-key unlock must re-seal the key to the new PCRs")

	log.Infof("Removing the kernel argument and restoring the original template...")
	evetest.EnforceControllerAttestation(baseline)
	t.Expect(deleteKernelCmdlineVar(device)).To(Succeed())
	cmdlineChanged = false
	device.RequestReboot(false, true)
	evetest.Checkpoint("reverted-cmdline")
	t.Expect(kernelCmdlineHas(t, device, probeArg)).To(BeFalse(),
		"the kernel argument must be gone once the UEFI variable is")
	t.Expect(waitForAttestationComplete(t, device)).To(
		WithTransform(func(received *evetest.PCRTemplate) []int {
			return changedSealingPCRs(baseline, received)
		}, BeEmpty()),
		"removing the argument must restore the original measurements")
	waitForVaultOpen(t, device, filesystem, "after the revert")
	t.Expect(readVaultStatus(t, device).UnlockMethod).To(Equal(unlockControllerKey),
		"the seal names the PCRs with the argument, so the controller key must "+
			"open the vault")
	device.RequestReboot(false, true)
	waitForVaultOpen(t, device, filesystem, "after the revert settled")
	t.Expect(readVaultStatus(t, device).UnlockMethod).To(Equal(unlockTPMLocalSealed),
		"the vault must be sealed to the original PCRs again")
}
