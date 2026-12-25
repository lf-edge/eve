// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package security

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	// revive:disable:dot-imports
	. "github.com/onsi/gomega"

	"github.com/lf-edge/eve/evetest"
	"github.com/lf-edge/eve/evetest/netmodels"
)

// TestSecureBootRootfsDataCorrupted flips one byte of the squashfs on the
// running partition, in the first 4 KiB data block, and reboots. dm-verity must
// stop the boot with a kernel panic naming the corrupted block, whatever the
// firmware's Secure Boot setting, because the measured descriptor does not
// cover the data.
//
// Phases / assertions
// -------------------
//  1. onboarded: the device boots from IMGA through dm-verity.
//  2. corrupted: after the byte is flipped and the device rebooted, the console
//     shows the kernel panic for data block 0.
//
// The device does not boot again, so the test ends there.
func TestSecureBootRootfsDataCorrupted(test *testing.T) {
	corruptRootfsTest(test, func(t *WithT, device *evetest.EdgeDevice, dev string, _ uint64) []string {
		// Offset 100 is past the 96-byte superblock, inside block 0.
		flipByte(t, device, dev, 100)
		return []string{"data block 0 is corrupted"}
	})
}

// TestSecureBootRootfsRootHashCorrupted changes one hex digit of root_hash in
// the verity descriptor on the running partition and reboots. With Secure Boot
// off the kernel does not check a root hash signature, so dm-verity must find
// that the hash tree does not match the root hash and panic with a corrupted
// metadata block. With Secure Boot on the kernel refuses the unsigned root hash
// first, and the initrd stops the boot.
func TestSecureBootRootfsRootHashCorrupted(test *testing.T) {
	corruptRootfsTest(test, func(t *WithT, device *evetest.EdgeDevice, dev string, descOffset uint64) []string {
		block := readPartition(t, device, dev,
			fmt.Sprintf("bs=%d skip=%d count=1", verityDescriptorSize, descOffset/verityDescriptorSize))
		const key = "root_hash="
		i := strings.Index(string(block), key)
		t.Expect(i).To(BeNumerically(">=", 0), "no root_hash in the descriptor")
		at := descOffset + uint64(i+len(key))
		digit := byte('0')
		if block[i+len(key)] == '0' {
			digit = '1'
		}
		writeByte(t, device, dev, at, digit)
		if sbShell(t, device, "dmesg | grep -c 'Secure boot enabled' || true") != "0" {
			return []string{"eve-verity: FATAL: veritysetup open failed on"}
		}
		return []string{"metadata block", "is corrupted"}
	})
}

// corruptRootfsTest onboards a device, lets corrupt damage the running
// partition and return the console texts that must appear after the reboot, and
// checks that the device panics or stops there. corrupt gets the device node
// expression of the partition and the byte offset of its verity descriptor.
func corruptRootfsTest(test *testing.T,
	corrupt func(t *WithT, device *evetest.EdgeDevice, dev string, descOffset uint64) []string) {
	evetestT := evetest.Init(test)
	t := NewGomegaWithT(evetestT)
	defer evetest.Close()

	evetest.Setup(
		evetest.RequireEdgeDevice{
			Name:              devName,
			WithHypervisor:    evetest.HypervisorKVM,
			WithTPM:           true,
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
	waitForVaultOpen(t, device, evetest.FilesystemEXT4, "after onboarding")
	settleVaultSeal(t, device, evetest.FilesystemEXT4)
	t.Expect(sbShell(t, device, "awk '$2 == \"/\" {print $1}' /proc/1/mounts | tail -1")).To(
		Equal("/dev/mapper/eve-root"), "the root must be on dm-verity")
	evetest.Checkpoint("onboarded")

	dev, descOffset := verityDescriptorLocation(t, device)
	offset := consoleLen(t, device)
	texts := corrupt(t, device, dev, descOffset)
	device.SyncDisks()
	// A device that panics never reports the reboot RequestReboot waits for.
	device.DisableRebootAccounting("the corrupted rootfs never boots again")
	_, _, _ = device.RunShellScript("(sleep 2; reboot) >/dev/null 2>&1 &", shellCmdTimeout, 0)
	for _, text := range texts {
		awaitConsole(t, device, offset, text, fallbackBootTimeout,
			"the console must show dm-verity refusing the corrupted partition")
	}
	evetest.Checkpoint("corrupted")
	log.Infof("console after the reboot:\n%s", consoleSince(t, device, offset))
}

// flipByte inverts the byte at offset on the device node expression dev.
func flipByte(t *WithT, device *evetest.EdgeDevice, dev string, offset uint64) {
	b := readPartition(t, device, dev, fmt.Sprintf("bs=1 skip=%d count=1", offset))
	t.Expect(b).To(HaveLen(1))
	writeByte(t, device, dev, offset, ^b[0])
}

// writeByte writes one byte at offset on the device node expression dev and
// flushes it.
func writeByte(t *WithT, device *evetest.EdgeDevice, dev string, offset uint64, v byte) {
	_ = runInPillar(t, device, fmt.Sprintf(
		"sh -c 'echo %s | base64 -d | dd of=%s bs=1 seek=%d conv=notrunc,fsync 2>/dev/null'",
		base64.StdEncoding.EncodeToString([]byte{v}), dev, offset))
}

// TestSecureBootRootfsDescriptorBlanked zeroes the magic of the verity
// descriptor on the running partition and reboots. A root without a descriptor
// is not a rootfs the verity initrd can open, so the boot must stop with the
// initrd's "no verity descriptor" message, with Secure Boot on or off.
func TestSecureBootRootfsDescriptorBlanked(test *testing.T) {
	corruptRootfsTest(test, func(t *WithT, device *evetest.EdgeDevice, dev string, descOffset uint64) []string {
		for i := uint64(0); i < uint64(len("EVE-VERITY-1")); i++ {
			writeByte(t, device, dev, descOffset+i, 0)
		}
		return []string{"no verity descriptor on"}
	})
}
