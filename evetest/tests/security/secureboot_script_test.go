// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package security

import (
	"testing"

	// revive:disable:dot-imports
	. "github.com/onsi/gomega"

	"github.com/lf-edge/eve/evetest"
	"github.com/lf-edge/eve/evetest/netmodels"
)

// TestSecureBootOffGrubCfgSourced checks that an image signed for Secure Boot
// (tools/secureboot/sign.sh) booted with firmware Secure Boot off treats
// /config/grub.cfg as the unsigned image does: GRUB sources the whole file, so a
// line outside the allow-list that eve_overrides rejects under Secure Boot
// takes effect. With Secure Boot off nothing stops the file, and the TPM
// measurement of /config (PCR 14) and of GRUB's commands (PCR 8, 9) is what
// exposes it.
//
// It needs the signed image delivered as a local live image
// (EVETEST_EVE_LIVE_IMAGE) and UEFI firmware with Secure Boot off
// (EVETEST_EVE_FIRMWARE_DIR). TestSecureBootOnboarded is the Secure Boot on half.
//
// Phases / assertions
// -------------------
//  1. onboarded: the kernel reports Secure Boot off, and the root is on
//     dm-verity without signatures required.
//  2. grub-cfg-sourced: an unsigned /config/grub.cfg with an allow-listed
//     kernel argument and one that is not, then a reboot. Both must reach the
//     kernel, and the TPM event log must hold no eve_overrides rejection.
func TestSecureBootOffGrubCfgSourced(test *testing.T) {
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

	device.ApplyConfig(vaultMgmtPortConfig(), true, true)
	waitForVaultOpen(t, device, evetest.FilesystemEXT4, "after onboarding")
	settleVaultSeal(t, device, evetest.FilesystemEXT4)
	evetest.Checkpoint("onboarded")
	t.Expect(sbShell(t, device, "dmesg | grep -c 'Secure boot enabled' || true")).To(
		Equal("0"), "the firmware must have Secure Boot off")
	t.Expect(sbShell(t, device, "awk '$2 == \"/\" {print $1}' /proc/1/mounts | tail -1")).To(
		Equal("/dev/mapper/eve-root"))
	t.Expect(sbShell(t, device, "cat /sys/module/dm_verity/parameters/require_signatures")).To(
		Equal("N"))
	t.Expect(cmdlineArgs(t, device)).ToNot(ContainElement(sbInjectMarker))

	grubCfg := "set_global dom0_extra_args \"$dom0_extra_args " + sbAllowedArg + "\"\n" +
		"set_global dom0_extra_args \"$dom0_extra_args " + sbInjectMarker + "\"\n"
	rebootWithConfigFile(t, device, "grub.cfg", grubCfg)
	waitForVaultOpen(t, device, evetest.FilesystemEXT4, "after the grub.cfg injection")
	evetest.Checkpoint("grub-cfg-sourced")
	args := cmdlineArgs(t, device)
	t.Expect(args).To(ContainElement(sbAllowedArg), "the allow-listed line must apply")
	t.Expect(args).To(ContainElement(sbInjectMarker),
		"GRUB must source the whole file with Secure Boot off")
	t.Expect(rejectedLines(t, device)).To(BeEmpty(),
		"eve_overrides must not run with Secure Boot off")
}
