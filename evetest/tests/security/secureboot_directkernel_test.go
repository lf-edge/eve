// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package security

import (
	"encoding/binary"
	"strings"
	"testing"
	"unicode/utf16"

	// revive:disable:dot-imports
	. "github.com/onsi/gomega"

	"github.com/lf-edge/eve/evetest"
	"github.com/lf-edge/eve/evetest/netmodels"
)

const (
	// directKernelMarker is a kernel argument that only the direct boot carries.
	directKernelMarker = "evetest_direct=1"
	directKernelDevice = "/persist/evetest-direct-boot.bin"
	directKernelNext   = "/persist/evetest-direct-next.bin"
	// efiVarAttrs is NON_VOLATILE | BOOTSERVICE_ACCESS | RUNTIME_ACCESS.
	efiVarAttrs      = 0x7
	efiGlobalVarGUID = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
	directBootEntry  = 0x0010
)

// utf16z returns s as NUL-terminated UTF-16LE.
func utf16z(s string) []byte {
	var b []byte
	for _, u := range utf16.Encode([]rune(s + "\x00")) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return b
}

// efiBootOptionVar returns the contents of an efivarfs file for a Boot####
// variable that starts the EFI binary at espPath on any FAT volume the firmware
// can read (a short-form file path), with cmdline as its load options.
func efiBootOptionVar(description, espPath, cmdline string) []byte {
	name := utf16z(espPath)
	node := []byte{0x04, 0x04}
	node = binary.LittleEndian.AppendUint16(node, uint16(4+len(name)))
	node = append(node, name...)
	node = append(node, 0x7f, 0xff, 0x04, 0x00)

	v := binary.LittleEndian.AppendUint32(nil, efiVarAttrs)
	v = binary.LittleEndian.AppendUint32(v, 1) // LOAD_OPTION_ACTIVE
	v = binary.LittleEndian.AppendUint16(v, uint16(len(node)))
	v = append(v, utf16z(description)...)
	v = append(v, node...)
	return append(v, utf16z(cmdline)...)
}

// efiBootNextVar returns the contents of an efivarfs file for BootNext.
func efiBootNextVar(entry uint16) []byte {
	v := binary.LittleEndian.AppendUint32(nil, efiVarAttrs)
	return binary.LittleEndian.AppendUint16(v, entry)
}

// TestSecureBootDirectKernelBoot tries to start the kernel straight from
// firmware, past stage-1, stage-2 and the verity initrd, and asserts that
// Secure Boot firmware refuses it. A root attacker writes a Boot#### entry and
// BootNext to the UEFI variables, copies /hostfs/boot/kernel to the ESP and
// reboots. In the D4 chain the only db-signed EFI binaries are stage-1 and
// stage-2; the kernel is carried inside stage-2's memdisk, not signed on its
// own, so firmware LoadImage rejects it with "Access Denied" and the device
// falls back to the verified chain. The verity bypass the attacker wanted is
// closed by the firmware db check, before any PCR or vault question arises.
//
// It needs the signed image delivered as a local live image
// (EVETEST_EVE_LIVE_IMAGE) and UEFI firmware with Secure Boot enforcing and the
// signer's certificate in db (EVETEST_EVE_FIRMWARE_DIR).
//
// This covers only the Secure Boot ON case. With Secure Boot off there is no db
// check, so the bare kernel would load; that case (where a TPM detects the
// changed chain and keeps the vault sealed, and a device without a TPM runs an
// unverified root) is the residual gap and is not exercised here.
//
// Phases / assertions
// -------------------
//  1. onboarded: verified boot on the signed image.
//  2. refused: the reboot through BootNext is refused by firmware ("Access
//     Denied"); the attacker command line never runs, the device returns to the
//     verified dm-verity chain, and with a TPM the vault opens from the local
//     seal because the chain was never left.
func TestSecureBootDirectKernelBoot(test *testing.T) {
	directKernelBoot(test, true)
}

// TestSecureBootDirectKernelBootNoTPM is TestSecureBootDirectKernelBoot on a
// device without a TPM. The firmware db check does not depend on a TPM, so the
// direct kernel is refused the same way.
func TestSecureBootDirectKernelBootNoTPM(test *testing.T) {
	directKernelBoot(test, false)
}

func directKernelBoot(test *testing.T, tpm bool) {
	evetestT := evetest.Init(test)
	t := NewGomegaWithT(evetestT)
	defer evetest.Close()

	evetest.Setup(
		evetest.RequireEdgeDevice{
			Name:              devName,
			WithHypervisor:    evetest.HypervisorKVM,
			WithTPM:           tpm,
			WithFilesystem:    evetest.FilesystemEXT4,
			DeviceReusePolicy: evetest.CreateFromScratchWithLiveImage,
		},
		evetest.RequireNetworkModel{
			NetworkModel: netmodels.SingleEthWithDHCP,
		},
	)
	device := evetest.GetEdgeDevice(devName)
	log := evetest.Logger()

	device.ApplyConfig(vaultMgmtPortConfig(), true, true)
	sbAwaitBoot(t, device, tpm, "after onboarding")
	sbSettleBoot(t, device, tpm)
	evetest.Checkpoint("onboarded")
	sbExpectTPM(t, device, tpm)
	expectSBVerifiedBoot(t, device, "on the signed image")

	// The running command line names the rootfs partition in eve_root.
	var rootArg string
	for _, a := range cmdlineArgs(t, device) {
		if strings.HasPrefix(a, "eve_root=") {
			rootArg = strings.TrimPrefix(a, "eve_root=")
		}
	}
	t.Expect(rootArg).To(HavePrefix("PARTUUID="), "the running command line names the root partition")
	cmdline := "root=" + rootArg + " rootfstype=squashfs ro console=ttyS0 panic=120 " +
		directKernelMarker
	device.WriteFile(directKernelDevice, efiBootOptionVar("evetest direct kernel",
		`\EFI\evetest-kernel.efi`, cmdline))
	device.WriteFile(directKernelNext, efiBootNextVar(directBootEntry))

	log.Infof("starting the signed kernel from firmware with %q", cmdline)
	out := runInPillar(t, device, "sh -c 'set -e; C=$(/sbin/findfs PARTLABEL=CONFIG); "+
		"E=${C%[0-9]*}1; M=$(mktemp -d); mount -t vfat $E $M; "+
		"cp /hostfs/boot/kernel $M/EFI/evetest-kernel.efi; sync; df -k $M; umount $M; "+
		"V=/hostfs/sys/firmware/efi/efivars; mountpoint -q $V || mount -t efivarfs efivarfs $V; "+
		"cat "+directKernelDevice+" > $V/Boot0010-"+efiGlobalVarGUID+"; "+
		"cat "+directKernelNext+" > $V/BootNext-"+efiGlobalVarGUID+"; "+
		"ls -l $V | grep -E \"Boot(0010|Next)\"'")
	log.Infof("direct boot installed:\n%s", out)

	restarts := device.GetDeviceInfo().GetRestartCounter()
	offset := consoleLen(t, device)
	device.SyncDisks()
	device.RequestReboot(false, true)
	t.Eventually(func() uint32 {
		return device.GetDeviceInfo().GetRestartCounter()
	}, fallbackBootTimeout, pollingInterval).Should(BeNumerically(">", restarts),
		"the device must boot again after the refused direct kernel")
	console := consoleSince(t, device, offset)
	log.Infof("console of the attempted direct boot:\n%s", console)
	evetest.Checkpoint("refused")

	// The kernel is not db-signed, so firmware LoadImage refuses the Boot0010
	// entry and falls back to the verified chain.
	t.Expect(console).To(ContainSubstring("Access Denied"),
		"firmware must refuse the directly-started kernel: it is not db-signed")
	t.Expect(cmdlineArgs(t, device)).ToNot(ContainElement(directKernelMarker),
		"the attacker command line must not have run")
	sbAwaitBoot(t, device, tpm, "after the refused direct boot")
	expectSBVerifiedBoot(t, device, "after the refused direct boot")
	if tpm {
		// The attack's EFI-variable write and failed boot attempt move a sealed
		// PCR, so the local unseal fails and sbAwaitBoot's confirmed-open vault
		// was reopened from the controller-escrowed key: the tamper is detected,
		// and the attacker never reached the vault.
		t.Expect(readVaultStatus(t, device).UnlockMethod).ToNot(Equal(unlockTPMLocalSealed),
			"the attacker's NVRAM write must break the local seal")
	}
}
