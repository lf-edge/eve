// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package security

import (
	"strings"
	"testing"
	"time"

	// revive:disable:dot-imports
	. "github.com/onsi/gomega"

	eveinfo "github.com/lf-edge/eve-api/go/info"
	"github.com/lf-edge/eve/evetest"
	"github.com/lf-edge/eve/evetest/netmodels"
)

// refusedUpgrade describes an upgrade target that a Secure Boot device must not
// run, and what the console shows when it refuses it.
type refusedUpgrade struct {
	// console lists the texts that must all appear on the console between the
	// upgrade request and the fall back to the initial image.
	console []string
}

// TestSecureBootUnsignedStage2Refused upgrades a device running a signed image
// to an image whose stage-2 (EFI/BOOT/BOOTX64.EFI inside the rootfs) is not
// signed, with firmware Secure Boot on. Stage-1 on the ESP must fail to chainload
// it, because firmware checks the image against db, and fall back to the initial
// image.
//
// The initial image is EVETEST_EVE_VERSION and the target SIGNED_UPGRADE_VERSION,
// both local builds as in TestSecureBootSignedUpgrade, except that the target's
// installer/rootfs.img is the unsigned build's.
//
// Phases / assertions
// -------------------
//  1. onboarded: the initial image on IMGA, verified boot on.
//  2. refused: the console shows firmware refusing to load the stage-2 image.
//  3. fallen-back: the device booted again, from IMGA, verified, on the initial
//     image with stage-1 unchanged. IMGB is inprogress with no tries left, and
//     the controller does not see the target as updated.
//  4. rebooted: the initial image is still running from IMGA, so stage-1 does not
//     try IMGB again.
func TestSecureBootUnsignedStage2Refused(test *testing.T) {
	refusedUpgradeTest(test, refusedUpgrade{
		console: []string{stage1Console("cannot load image")},
	})
}

// stage1Console returns text as it appears on the serial console when stage-1
// writes it: every character arrives twice. Stage-2 and the kernel write each
// character once.
func stage1Console(text string) string {
	var b strings.Builder
	for _, r := range text {
		b.WriteRune(r)
		b.WriteRune(r)
	}
	return b.String()
}

// TestSecureBootVerityBadSignature is TestSecureBootUnsignedStage2Refused for a
// target whose stage-2 is signed and boots, but whose verity root hash is signed
// with a key that is not in db (the Ubuntu OVMF snakeoil key). The kernel must
// refuse the root hash and the initrd must stop the boot.
func TestSecureBootVerityBadSignature(test *testing.T) {
	refusedUpgradeTest(test, refusedUpgrade{
		console: []string{"eve-verity: FATAL: veritysetup open failed on"},
	})
}

// TestSecureBootVerityUnsigned is TestSecureBootVerityBadSignature for a target
// whose descriptor carries no root hash signature (sig_len=0), which is what an
// attacker gets by stripping it. With signatures required, the kernel must
// refuse to open the root.
func TestSecureBootVerityUnsigned(test *testing.T) {
	refusedUpgradeTest(test, refusedUpgrade{
		console: []string{"eve-verity: FATAL: veritysetup open failed on"},
	})
}

// TestSecureBootInitrdRejected is TestSecureBootUnsignedStage2Refused for a
// target whose stage-2 is signed but names an initrd that is not in its
// memdisk, as it would if GRUB rejected the initrd file. The boot entry must
// not start the kernel without the verity initrd, and must reboot instead.
func TestSecureBootInitrdRejected(test *testing.T) {
	refusedUpgradeTest(test, refusedUpgrade{
		console: []string{"initrd rejected"},
	})
}

// TestSecureBootKernelWithoutInitrd is TestSecureBootUnsignedStage2Refused for a
// target whose boot entry starts the kernel without the verity initrd. The
// command line still names /dev/mapper/eve-root as root, which only the initrd
// creates, so the kernel must panic.
func TestSecureBootKernelWithoutInitrd(test *testing.T) {
	refusedUpgradeTest(test, refusedUpgrade{
		console: []string{"Kernel panic - not syncing"},
	})
}

func refusedUpgradeTest(test *testing.T, c refusedUpgrade) {
	evetestT := evetest.Init(test)
	t := NewGomegaWithT(evetestT)
	defer evetest.Close()

	evetest.DefineTestParameters(
		evetest.EVEVersionParameter(),
		signedUpgradeVersionParameter(),
	)
	targetVersion := evetest.GetTestParameter[string](signedUpgradeVersionParamKey)
	if targetVersion == "" {
		evetestT.Fatalf("%s must name the image to upgrade to", signedUpgradeVersionParamKey)
	}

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
	evetest.Checkpoint("onboarded")
	initial := sbShell(t, device, "cat /run/eve-release")
	log.Infof("running %s", initial)
	t.Expect(initial).ToNot(HavePrefix(targetVersion),
		"the device must start on a different image than the upgrade target")
	t.Expect(sbCurpart(t, device)).To(Equal("IMGA"))
	expectSBVerifiedBoot(t, device, "on the initial image")
	stage1 := sbStage1Sum(t, device)
	bootID := sbShell(t, device, "cat /proc/sys/kernel/random/boot_id")
	restarts := device.GetDeviceInfo().GetRestartCounter()
	offset := consoleLen(t, device)

	device.UpgradeEVE(targetVersion, evetest.HypervisorKVM, evetest.BaseOSDatastoreHTTP,
		false, false)
	for _, text := range c.console {
		awaitConsole(t, device, offset, text, fallbackBootTimeout,
			"the console must show the target being refused")
	}
	evetest.Checkpoint("refused")
	log.Infof("console after the upgrade request:\n%s", consoleSince(t, device, offset))

	// The refusal text is only written after the device left the initial boot,
	// so a boot ID that differs is the fall back, not the boot before it.
	t.Eventually(func(g Gomega) {
		out, _, err := device.RunShellScript("cat /proc/sys/kernel/random/boot_id",
			shellCmdTimeout, 0)
		g.Expect(err).ToNot(HaveOccurred())
		g.Expect(strings.TrimSpace(out)).ToNot(Equal(bootID))
	}, fallbackBootTimeout, pollingInterval).Should(Succeed(),
		"the device must boot again after refusing the target")
	waitForVaultOpen(t, device, evetest.FilesystemEXT4, "after the fallback")
	t.Eventually(func() uint32 {
		return device.GetDeviceInfo().GetRestartCounter()
	}, fallbackBootTimeout, pollingInterval).Should(BeNumerically(">", restarts),
		"the initial image must report its boot to the controller")
	evetest.Checkpoint("fallen-back")
	t.Expect(sbShell(t, device, "cat /run/eve-release")).To(Equal(initial))
	t.Expect(sbCurpart(t, device)).To(Equal("IMGA"))
	expectSBVerifiedBoot(t, device, "after the fallback")
	t.Expect(sbStage1Sum(t, device)).To(Equal(stage1))
	t.Expect(sbPartState(t, device, "IMGB")).To(Equal("inprogress"),
		"stage-1 must have spent the target's one try")
	t.Eventually(func(g Gomega) {
		var found bool
		for _, sw := range device.GetDeviceInfo().GetSwList() {
			if !strings.HasPrefix(sw.GetShortVersion(), targetVersion) {
				continue
			}
			found = true
			log.Infof("controller view of the target: status=%s sub=%s err=%q",
				sw.GetUserStatus(), sw.GetSubStatusStr(), sw.GetSwErr().GetDescription())
			g.Expect(sw.GetUserStatus()).ToNot(Equal(eveinfo.BaseOsStatus_UPDATED))
		}
		g.Expect(found).To(BeTrue(), "no SwList entry for %s", targetVersion)
	}, 5*time.Minute, pollingInterval).Should(Succeed(),
		"the controller must not see the target as updated")

	device.RequestReboot(false, true)
	waitForVaultOpen(t, device, evetest.FilesystemEXT4, "after a reboot on the initial image")
	evetest.Checkpoint("rebooted")
	t.Expect(sbShell(t, device, "cat /run/eve-release")).To(Equal(initial))
	t.Expect(sbCurpart(t, device)).To(Equal("IMGA"))
	expectSBVerifiedBoot(t, device, "after a reboot on the initial image")
}
