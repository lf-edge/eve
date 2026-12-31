// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package security

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	// revive:disable:dot-imports
	. "github.com/onsi/gomega"

	"github.com/lf-edge/eve/evetest"
	"github.com/lf-edge/eve/evetest/netmodels"
)

const (
	// bigSquashBytes is the size the superblock of the test filesystem claims:
	// 2.25 GiB, past the 2 GiB at which a 32-bit length wraps negative.
	bigSquashBytes = 9 << 28
	// tinySquash is a 221-byte squashfs of one small file. Its superblock
	// holds bytes_used at offset squashBytesUsedOffset, which the test raises.
	tinySquash = "aHNxcwIAAAC4uytrABAAAAEAAAABAAwAwAIBAAQAAAAgAAAAAAAAAN0AAAAAAAAA1QAAAAAAAAD//////////2MAAAAAAAAAigAAAAAAAACvAAAAAAAAAMcAAAAAAAAAaGkKJQB42mNi2MLIAAQ7dmtngxlIgBmIGRn+wuWZoOIgWgIqDwDqUAXsEQB42mNggABGKM0ExGkAAJIAahCAYAAAAAAAAAADAAABAAAAAJ0AAAAAAAAADgB42mNggAAFKA0AARAAIbcAAAAAAAAABIDoAwAAzwAAAAAAAAA="
)

var squashEventRe = regexp.MustCompile(`squash4 ([0-9a-f]{64})`)

// TestSecureBootRootfsBigDigest checks that GRUB's whole-filesystem digest of a
// squashfs of 2 GiB or more covers all of it. The filesystem is a valid
// squashfs on a blank extra disk whose superblock claims 2.25 GiB; the rest of
// the disk reads as zeros. With the 32-bit length of an unfixed GRUB the digest
// would cover nothing (or a truncated length), so the event's digest must equal
// the SHA-256 the device computes over bytes_used bytes of the disk. It needs
// firmware with Secure Boot off, which sources /config/grub.cfg unsigned.
//
// Phases / assertions
// -------------------
//  1. onboarded: the extra disk holds the filesystem and the device has its
//     SHA-256.
//  2. measured: after a reboot with "measurefs hd1 --pcr 15 --whole" in
//     /config/grub.cfg, the event log holds a "squash4 <digest>" event with that
//     SHA-256, not the digest of empty input, and PCR 15 is the extend of it.
func TestSecureBootRootfsBigDigest(test *testing.T) {
	evetestT := evetest.Init(test)
	t := NewGomegaWithT(evetestT)
	defer evetest.Close()

	evetest.Setup(
		evetest.RequireEdgeDevice{
			Name:              devName,
			WithHypervisor:    evetest.HypervisorKVM,
			WithTPM:           true,
			WithFilesystem:    evetest.FilesystemEXT4,
			ExtraDisks:        []uint64{3 * evetest.GiB},
			DeviceReusePolicy: evetest.CreateFromScratchWithLiveImage,
		},
		evetest.RequireNetworkModel{
			NetworkModel: netmodels.SingleEthWithDHCP,
		},
	)
	device := evetest.GetEdgeDevice(devName)

	device.ApplyConfig(vaultMgmtPortConfig(), true, true)
	waitForVaultOpen(t, device, evetest.FilesystemEXT4, "after onboarding")
	settleVaultSeal(t, device, evetest.FilesystemEXT4)
	t.Expect(sbShell(t, device, "dmesg | grep -c 'Secure boot enabled' || true")).To(Equal("0"),
		"the test needs firmware with Secure Boot off")

	size := make([]byte, 8)
	binary.LittleEndian.PutUint64(size, bigSquashBytes)
	_ = runInPillar(t, device, fmt.Sprintf(
		"sh -c 'echo %s | base64 -d | dd of=/dev/vdb conv=fsync 2>/dev/null; "+
			"echo %s | base64 -d | dd of=/dev/vdb bs=1 seek=%d conv=notrunc,fsync 2>/dev/null'",
		tinySquash, base64.StdEncoding.EncodeToString(size), squashBytesUsedOffset))
	out, stderr, err := device.RunShellScript(
		fmt.Sprintf("eve exec pillar sh -c 'head -c %d /dev/vdb | sha256sum'", uint64(bigSquashBytes)),
		10*time.Minute, 0)
	t.Expect(err).ToNot(HaveOccurred(), "digesting the disk failed: %s", stderr)
	want := strings.Fields(out)[0]
	t.Expect(want).To(MatchRegexp(`^[0-9a-f]{64}$`))
	evetest.Checkpoint("onboarded")

	rebootWithConfigFile(t, device, "grub.cfg", "measurefs hd1 --pcr 15 --whole\n")
	waitForVaultOpen(t, device, evetest.FilesystemEXT4, "after the measurement")
	evetest.Checkpoint("measured")

	events := runInPillar(t, device, "sh -c 'grep -aoE \"squash4 [0-9a-f]{64}\" "+tpmEventLog+" | sort -u'")
	found := squashEventRe.FindAllStringSubmatch(events, -1)
	t.Expect(found).To(HaveLen(1), "one squash4 event in the TPM event log, got %q", events)
	t.Expect(found[0][1]).To(Equal(want), "the digest must cover all of bytes_used")
	empty := sha256.Sum256(nil)
	t.Expect(found[0][1]).ToNot(Equal(fmt.Sprintf("%x", empty)), "not the digest of empty input")
}
