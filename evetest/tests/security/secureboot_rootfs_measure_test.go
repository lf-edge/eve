// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package security

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"

	// revive:disable:dot-imports
	. "github.com/onsi/gomega"

	"github.com/lf-edge/eve/evetest"
	"github.com/lf-edge/eve/evetest/netmodels"
)

const (
	// verityDescriptorAlign is the alignment of the verity descriptor that
	// follows the squashfs (pkg/mkrootfs-squash/verity-append).
	verityDescriptorAlign = 1 << 20
	// verityDescriptorSize is the part of the descriptor area measurefs
	// extends into PCR 13.
	verityDescriptorSize = 4096
	// squashBytesUsedOffset is the offset of bytes_used in the squashfs
	// superblock.
	squashBytesUsedOffset = 40
	tpmEventLog           = "/hostfs/sys/kernel/security/tpm0/binary_bios_measurements"
)

var (
	verityRootHashRe = regexp.MustCompile(`(?m)^root_hash=([0-9a-f]{64})$`)
	veritySigLenRe   = regexp.MustCompile(`(?m)^sig_len=([0-9]+)$`)
	verityEventRe    = regexp.MustCompile(`verity ([0-9a-f]{64}) sig_len=([0-9]+)`)
	pcr13Re          = regexp.MustCompile(`13\s*:\s*0x([0-9A-Fa-f]{64})`)
)

// TestSecureBootRootfsMeasured checks that GRUB's measurefs extends PCR 13 with
// the verity descriptor of the running rootfs and not with a digest of the whole
// squashfs. It runs on whatever image EVETEST_EVE_VERSION names: a signed image
// (tools/secureboot/sign.sh, with firmware that enforces Secure Boot) or the
// upstream build of the same tree, which also carries a descriptor.
//
// Phases / assertions
// -------------------
//  1. onboarded: the 4 KiB descriptor is read from the running IMGx partition,
//     past the squashfs. PCR 13 equals the extend of its SHA-256 into a zeroed
//     register, the event log holds one event "verity <root_hash> sig_len=<n>"
//     with the descriptor's values, and no whole-image "squash4" event. With
//     Secure Boot on, the boot is also verified as in TestSecureBootOnboarded.
//  2. rebooted: the same image gives the same PCR 13 and the same event.
func TestSecureBootRootfsMeasured(test *testing.T) {
	evetestT := evetest.Init(test)
	t := NewGomegaWithT(evetestT)
	defer evetest.Close()

	evetest.Setup(
		evetest.RequireEdgeDevice{
			Name:              devName,
			WithHypervisor:    evetest.HypervisorKVM,
			WithTPM:           true,
			WithFilesystem:    evetest.FilesystemEXT4,
			DeviceReusePolicy: evetest.ResetDeviceConfig,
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
	evetest.Checkpoint("onboarded")

	if sbShell(t, device, "dmesg | grep -c 'Secure boot enabled' || true") != "0" {
		expectSBVerifiedBoot(t, device, "on the measured image")
	}
	first := expectRootfsMeasured(t, device, "first boot")
	log.Infof("PCR 13 %s, root_hash %s sig_len=%d", first.pcr, first.rootHash, first.sigLen)

	device.RequestReboot(false, true)
	waitForVaultOpen(t, device, evetest.FilesystemEXT4, "after a reboot")
	evetest.Checkpoint("rebooted")
	t.Expect(expectRootfsMeasured(t, device, "after a reboot")).To(Equal(first),
		"the same image must measure the same")
}

// rootfsMeasurement is what the running boot measured into PCR 13.
type rootfsMeasurement struct {
	pcr      string
	rootHash string
	sigLen   int
}

// expectRootfsMeasured checks PCR 13 and the event log of the running boot
// against the verity descriptor read from the rootfs partition, and returns the
// measurement.
func expectRootfsMeasured(t *WithT, device *evetest.EdgeDevice, when string) rootfsMeasurement {
	block := readVerityDescriptor(t, device)
	desc := string(block)
	t.Expect(desc).To(HavePrefix("EVE-VERITY-1\n"), "%s: descriptor magic", when)
	rootHash := verityRootHashRe.FindStringSubmatch(desc)
	sigLen := veritySigLenRe.FindStringSubmatch(desc)
	t.Expect(rootHash).ToNot(BeNil(), "%s: no root_hash in the descriptor", when)
	t.Expect(sigLen).ToNot(BeNil(), "%s: no sig_len in the descriptor", when)
	n, err := strconv.Atoi(sigLen[1])
	t.Expect(err).ToNot(HaveOccurred())

	digest := sha256.Sum256(block)
	extended := sha256.Sum256(append(make([]byte, sha256.Size), digest[:]...))
	want := fmt.Sprintf("%x", extended)
	out := sbShell(t, device, "eve exec vtpm /usr/bin/tpm2 pcrread sha256:13")
	pcr := pcr13Re.FindStringSubmatch(out)
	t.Expect(pcr).ToNot(BeNil(), "%s: cannot read PCR 13 from %q", when, out)
	t.Expect(strings.ToLower(pcr[1])).To(Equal(want),
		"%s: PCR 13 must be the extend of the descriptor block's SHA-256", when)

	events := runInPillar(t, device, "sh -c 'grep -aoE \"verity [0-9a-f]{64} sig_len=[0-9]+\" "+
		tpmEventLog+" | sort -u'")
	found := verityEventRe.FindAllStringSubmatch(strings.ReplaceAll(events, "\n", " "), -1)
	t.Expect(found).To(HaveLen(1), "%s: one verity event in the TPM event log, got %q", when, events)
	t.Expect(found[0][1]).To(Equal(rootHash[1]), "%s: root hash in the event", when)
	t.Expect(found[0][2]).To(Equal(sigLen[1]), "%s: signature length in the event", when)
	t.Expect(strings.TrimSpace(runInPillar(t, device,
		"sh -c 'grep -aEc \"squash4 [0-9a-f]{64}\" "+tpmEventLog+" || true'"))).To(Equal("0"),
		"%s: no whole-image measurement", when)
	return rootfsMeasurement{pcr: want, rootHash: rootHash[1], sigLen: n}
}

// verityDescriptorLocation returns the device node of the partition the device
// booted from and the byte offset of its verity descriptor. The squashfs ends
// at bytes_used, which the descriptor area follows after rounding up to
// verityDescriptorAlign.
func verityDescriptorLocation(t *WithT, device *evetest.EdgeDevice) (string, uint64) {
	part := sbCurpart(t, device)
	dev := "$(/sbin/findfs PARTLABEL=" + part + ")"
	sb := readPartition(t, device, dev, fmt.Sprintf("bs=1 skip=%d count=8", squashBytesUsedOffset))
	t.Expect(sb).To(HaveLen(8), "bytes_used of the squashfs on %s", part)
	used := binary.LittleEndian.Uint64(sb)
	return dev, (used + verityDescriptorAlign - 1) / verityDescriptorAlign * verityDescriptorAlign
}

// readPartition runs dd with args against the device node expression dev in
// pillar and returns what it read.
func readPartition(t *WithT, device *evetest.EdgeDevice, dev, args string) []byte {
	out := runInPillar(t, device, "sh -c 'dd if="+dev+" "+args+" 2>/dev/null | base64'")
	b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(out), ""))
	t.Expect(err).ToNot(HaveOccurred(), "decoding the read of %s", dev)
	return b
}

// readVerityDescriptor reads the 4 KiB descriptor that follows the squashfs on
// the partition the device booted from.
func readVerityDescriptor(t *WithT, device *evetest.EdgeDevice) []byte {
	dev, offset := verityDescriptorLocation(t, device)
	block := readPartition(t, device, dev,
		fmt.Sprintf("bs=%d skip=%d count=1", verityDescriptorSize, offset/verityDescriptorSize))
	t.Expect(block).To(HaveLen(verityDescriptorSize), "descriptor block at %d on %s", offset, dev)
	return block
}

// TestSecureBootRootfsMeasuredNoTPM checks that an image with a verity
// descriptor boots through dm-verity on a device without a TPM: GRUB's measurefs
// has nothing to extend and prints nothing, and the boot and a reboot work.
func TestSecureBootRootfsMeasuredNoTPM(test *testing.T) {
	evetestT := evetest.Init(test)
	t := NewGomegaWithT(evetestT)
	defer evetest.Close()

	evetest.Setup(
		evetest.RequireEdgeDevice{
			Name:              devName,
			WithHypervisor:    evetest.HypervisorKVM,
			WithTPM:           false,
			WithFilesystem:    evetest.FilesystemEXT4,
			DeviceReusePolicy: evetest.CreateFromScratchWithLiveImage,
		},
		evetest.RequireNetworkModel{
			NetworkModel: netmodels.SingleEthWithDHCP,
		},
	)
	device := evetest.GetEdgeDevice(devName)

	device.ApplyConfig(vaultMgmtPortConfig(), true, true)
	sbAwaitBoot(t, device, false, "after onboarding")
	evetest.Checkpoint("onboarded")
	sbExpectTPM(t, device, false)
	check := func(when string) {
		t.Expect(sbShell(t, device, "awk '$2 == \"/\" {print $1}' /proc/1/mounts | tail -1")).To(
			Equal("/dev/mapper/eve-root"), "root device "+when)
		t.Expect(string(readVerityDescriptor(t, device))).To(HavePrefix("EVE-VERITY-1\n"),
			"the descriptor must be on the partition "+when)
		t.Expect(consoleSince(t, device, 0)).ToNot(ContainSubstring("measurefs"),
			"measurefs must print nothing without a TPM "+when)
	}
	check("on the first boot")

	device.RequestReboot(false, true)
	sbAwaitBoot(t, device, false, "after a reboot")
	evetest.Checkpoint("rebooted")
	check("after a reboot")
}
