// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

// Helpers observing remote attestation: the PCRs the device quotes to the
// controller, the controller's verdict as the device reports it, and the UEFI
// variable that changes what the boot measures.

package security

import (
	"fmt"
	"slices"
	"strings"
	"time"

	// revive:disable:dot-imports
	. "github.com/onsi/gomega"

	"github.com/lf-edge/eve/evetest"
)

const (
	// The UEFI variable GRUB appends, last, to the kernel command line
	// (set_append_extra_efi_cmdline in pkg/grub/rootfs.cfg), as efivarfs names
	// it, seen from the pillar container. The GUID is lower-case in efivarfs.
	efivarsDir           = "/hostfs/sys/firmware/efi/efivars"
	kernelCmdlineVarFile = efivarsDir +
		"/eve-kernel-extra-cmdline-7ad58f29-2b49-4f5a-9f0b-4e7bf7c2c311"

	// zedagent's error for an attestation quote the controller refused.
	quoteRefusedError = "Quote Mismatch"

	attestationTimeout = 5 * time.Minute
)

// vaultSealingPCRs are the PCRs the vault key is sealed to by default
// (evetpm.DefaultDiskKeySealingPCRs), which applies because Adam sends the
// device no PCR policy with its key. The device quotes 0-15, but two are left
// out of the seal: PCR5 holds the GPT, whose A/B partition attributes EVE
// rewrites on upgrades, and PCR15 is reserved for the OS and unused by EVE.
var vaultSealingPCRs = []uint32{0, 1, 2, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14}

// sealingPCRTemplate narrows a template the controller received from the device
// to the PCRs the vault key is sealed to, ready to be enforced.
func sealingPCRTemplate(t *WithT, received *evetest.PCRTemplate) *evetest.PCRTemplate {
	values := pcrValues(received)
	template := &evetest.PCRTemplate{
		EveVersion:      received.EveVersion,
		FirmwareVersion: received.FirmwareVersion,
	}
	for _, index := range vaultSealingPCRs {
		value, found := values[index]
		t.Expect(found).To(BeTrue(),
			"the device did not quote PCR%d, which the vault key is sealed to", index)
		template.PCRValues = append(template.PCRValues,
			&evetest.PCRValue{Index: index, Value: value})
	}
	return template
}

// changedSealingPCRs returns the sealing PCRs whose value differs between two
// templates, in ascending order.
func changedSealingPCRs(before, after *evetest.PCRTemplate) []int {
	beforeValues, afterValues := pcrValues(before), pcrValues(after)
	var changed []int
	for _, index := range vaultSealingPCRs {
		if beforeValues[index] != afterValues[index] {
			changed = append(changed, int(index))
		}
	}
	return changed
}

func pcrValues(template *evetest.PCRTemplate) map[uint32]string {
	values := make(map[uint32]string, len(template.PCRValues))
	for _, pcr := range template.PCRValues {
		values[pcr.Index] = pcr.Value
	}
	return values
}

// waitForAttestationComplete waits until the controller accepts the attestation
// quote of the current boot (see waitForEscrowThisBoot), and returns the
// sealing PCRs the controller received in that quote.
func waitForAttestationComplete(t *WithT, device *evetest.EdgeDevice) *evetest.PCRTemplate {
	waitForEscrowThisBoot(t, device)
	return sealingPCRTemplate(t, attestedPCRs(t, device))
}

// waitForQuoteRefused waits until the device reports that the controller
// refused its attestation quote, and returns the PCRs of the refused quote as
// the controller received them.
func waitForQuoteRefused(t *WithT, device *evetest.EdgeDevice,
	when string) *evetest.PCRTemplate {
	t.Eventually(func() string {
		return device.GetDeviceInfo().GetAttestationInfo().GetError().GetDescription()
	}, attestationTimeout, pollingInterval).Should(ContainSubstring(quoteRefusedError),
		"the controller must refuse the attestation quote "+when)
	return attestedPCRs(t, device)
}

func attestedPCRs(t *WithT, device *evetest.EdgeDevice) *evetest.PCRTemplate {
	received, err := device.GetAttestedPCRs()
	t.Expect(err).ToNot(HaveOccurred())
	t.Expect(received).ToNot(BeNil(),
		"the controller has no attestation quote from the device")
	t.Expect(received.EveVersion).ToNot(BeEmpty(),
		"the controller matches templates by EVE version, which the quote lacks")
	return received
}

// hasUEFIVariables reports whether the device exposes UEFI variables, which
// writing the kernel command line variable needs.
func hasUEFIVariables(t *WithT, device *evetest.EdgeDevice) bool {
	out := runInPillar(t, device,
		"sh -c '[ -d "+efivarsDir+" ] && echo yes || echo no'")
	return strings.TrimSpace(out) == "yes"
}

// setKernelCmdlineVar makes GRUB append args to the kernel command line from
// the next boot on, the way pkg/pillar/utils/efi.SetKernelCmdline does: a
// non-volatile, boot- and runtime-accessible variable holding the NUL
// terminated string. efivarfs takes the 4-byte attribute word followed by the
// data, and needs both in one write(), hence dd with a block larger than the
// payload; it does not support truncation, hence conv=notrunc. An existing
// variable is removed first, clearing the immutable flag efivarfs may set on
// it, as SetKernelCmdline does when a rewrite is refused.
func setKernelCmdlineVar(t *WithT, device *evetest.EdgeDevice, args string) {
	t.Expect(strings.ContainsAny(args, "'\"\\%\n$`")).To(BeFalse(),
		"the arguments are passed through two levels of shell quoting and printf")
	const tmpFile = "/tmp/evetest-kernel-cmdline-var"
	runInPillar(t, device, fmt.Sprintf("sh -c '"+
		"chattr -i %[1]s 2>/dev/null; rm -f %[1]s; "+
		"printf \"\\007\\000\\000\\000%[2]s\\000\" > %[3]s && "+
		"dd if=%[3]s of=%[1]s bs=4096 conv=notrunc 2>/dev/null; "+
		"rc=$?; rm -f %[3]s; exit $rc'",
		kernelCmdlineVarFile, args, tmpFile))
	t.Expect(strings.TrimSpace(readKernelCmdlineVar(t, device))).To(Equal(args),
		"the UEFI variable must read back with the arguments written")
}

// readKernelCmdlineVar returns the arguments held by the kernel command line
// variable, or "" if it is not set.
func readKernelCmdlineVar(t *WithT, device *evetest.EdgeDevice) string {
	return runInPillar(t, device, "sh -c '"+
		"[ -e "+kernelCmdlineVarFile+" ] && "+
		"tail -c +5 "+kernelCmdlineVarFile+" | tr -d \"\\000\"; true'")
}

// deleteKernelCmdlineVar removes the kernel command line variable, so the next
// boot runs the command line the image ships with. It returns an error rather
// than failing the test so that it can run as deferred cleanup.
func deleteKernelCmdlineVar(device *evetest.EdgeDevice) error {
	_, stderr, err := device.RunShellScript("eve exec pillar sh -c '"+
		"chattr -i "+kernelCmdlineVarFile+" 2>/dev/null; "+
		"rm -f "+kernelCmdlineVarFile+"; "+
		"[ ! -e "+kernelCmdlineVarFile+" ]'", shellCmdTimeout, 0)
	if err != nil {
		return fmt.Errorf("failed to remove %s: %w (stderr: %s)",
			kernelCmdlineVarFile, err, stderr)
	}
	return nil
}

// kernelCmdlineHas reports whether the running kernel was booted with arg.
func kernelCmdlineHas(t *WithT, device *evetest.EdgeDevice, arg string) bool {
	cmdline, _, err := device.RunShellScript("cat /proc/cmdline", shellCmdTimeout, 0)
	t.Expect(err).ToNot(HaveOccurred())
	return slices.Contains(strings.Fields(cmdline), arg)
}

// deviceFilesystem returns the filesystem EVE installed /persist on, which
// selects the vault handler.
func deviceFilesystem(t *WithT, device *evetest.EdgeDevice) evetest.Filesystem {
	persistType, _, err := device.RunShellScript(
		"cat /run/eve.persist_type", shellCmdTimeout, 0)
	t.Expect(err).ToNot(HaveOccurred())
	var filesystem evetest.Filesystem
	t.Expect(filesystem.FromString(strings.TrimSpace(persistType))).To(Succeed())
	return filesystem
}
