// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package security

import (
	"strings"
	"testing"

	// revive:disable:dot-imports
	. "github.com/onsi/gomega"

	"github.com/lf-edge/eve/evetest"
	"github.com/lf-edge/eve/evetest/netmodels"
)

// TestSecureBootHostKernel checks that a device booted from a signed image
// (tools/secureboot/sign.sh) under Secure Boot still carries the kernel that
// container applications start as their guest kernel (/boot/kernel in the
// rootfs, which domainmgr hands to the hypervisor), and that such an application
// runs.
//
// It needs the signed image delivered as a local live image
// (EVETEST_EVE_LIVE_IMAGE) and UEFI firmware with Secure Boot enforcing and the
// signer's certificate in db (EVETEST_EVE_FIRMWARE_DIR). Run against a live disk
// built from an image signed by a signer that left /boot/kernel out, the test
// must fail on the kernel file.
//
// Phases / assertions
// -------------------
//  1. onboarded: verified boot on (Secure Boot, lockdown, dm-verity root with
//     signatures required), and /boot/kernel is a non-empty PE image.
//  2. app-running: a container application with encrypted user data reaches
//     RUNNING and reads its user data back over SSH, so its guest kernel booted.
func TestSecureBootHostKernel(test *testing.T) {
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

	devConfig, niUUID := singleMgmtPortWithLocalNI(device, evetest.HypervisorKVM)
	waitForVaultOpen(t, device, evetest.FilesystemEXT4, "after onboarding")
	settleVaultSeal(t, device, evetest.FilesystemEXT4)
	evetest.Checkpoint("onboarded")
	expectSBVerifiedBoot(t, device, "on the signed image")
	// /hostfs is the host's rootfs as the pillar container sees it.
	t.Expect(strings.TrimSpace(runInPillar(t, device,
		"sh -c 'test -s /hostfs/boot/kernel && head -c 2 /hostfs/boot/kernel'"))).To(
		Equal("MZ"), "/boot/kernel must be a non-empty PE kernel image in the signed rootfs")

	deployEncryptedUserDataApp(t, device, devConfig, niUUID, "host-kernel-app", 2222,
		"signed-host-kernel")
	evetest.Checkpoint("app-running")
}
