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

// TestSecureBootSignedInstall installs a signed installer image
// (tools/secureboot/sign.sh) onto a blank disk with firmware Secure Boot
// enforcing, and checks the installed device boots verified and onboards.
//
// It needs a local build (EVETEST_EVE_LIVE_IMAGE) whose version directory holds
// the signed installer as installer.qcow2, and UEFI firmware whose db holds the
// signer's certificate (EVETEST_EVE_FIRMWARE_DIR, or installer/firmware of that
// build). To mirror a fielded device the firmware can carry a custom PK, no KEK,
// and a db without the Microsoft Windows CA.
//
// Phases / assertions
// -------------------
//  1. onboarded: the installer ran under Secure Boot, the installed image booted
//     and onboarded, and its vault opened on the local TPM seal.
//  2. On that boot: firmware Secure Boot on, the signer's certificate loaded by
//     the kernel, lockdown integrity, root on dm-verity with signatures
//     required, and no maintenance mode.
func TestSecureBootSignedInstall(test *testing.T) {
	signedInstall(test, true)
}

// TestSecureBootSignedInstallNoTPM is TestSecureBootSignedInstall onto a device
// without a TPM. There is no vault to open, so the installed device has booted
// when it answers over SSH.
func TestSecureBootSignedInstallNoTPM(test *testing.T) {
	signedInstall(test, false)
}

func signedInstall(test *testing.T, tpm bool) {
	evetestT := evetest.Init(test)
	t := NewGomegaWithT(evetestT)
	defer evetest.Close()

	evetest.Setup(
		evetest.RequireEdgeDevice{
			Name:              devName,
			WithHypervisor:    evetest.HypervisorKVM,
			WithTPM:           tpm,
			WithFilesystem:    evetest.FilesystemEXT4,
			DeviceReusePolicy: evetest.CreateFromScratchWithInstaller,
		},
		evetest.RequireNetworkModel{
			NetworkModel: netmodels.SingleEthWithDHCP,
		},
	)
	device := evetest.GetEdgeDevice(devName)

	checkVerifiedFirstBoot(t, device, tpm)
}

// checkVerifiedFirstBoot applies a management port config to a freshly
// installed device and checks it booted verified: it onboarded, its vault
// opened on the local TPM seal (with a TPM), and on that boot firmware Secure Boot is on,
// the signer's certificate is loaded by the kernel, lockdown is integrity, root
// is on dm-verity with signatures required, and the device is not in
// maintenance mode.
func checkVerifiedFirstBoot(t *WithT, device *evetest.EdgeDevice, tpm bool) {
	device.ApplyConfig(vaultMgmtPortConfig(), true, true)
	sbAwaitBoot(t, device, tpm, "after onboarding")
	sbSettleBoot(t, device, tpm)
	sbExpectTPM(t, device, tpm)
	evetest.Checkpoint("onboarded")

	sh := func(cmd string) string {
		out, stderr, err := device.RunShellScript(cmd, shellCmdTimeout, 0)
		t.Expect(err).ToNot(HaveOccurred(), "%q failed (stderr: %s)", cmd, stderr)
		return strings.TrimSpace(out)
	}
	evetest.Logger().Infof("running %s", sh("cat /run/eve-release"))
	t.Expect(sh("dmesg | grep -c 'Secure boot enabled' || true")).ToNot(Equal("0"),
		"firmware must report Secure Boot enabled")
	evetest.Logger().Infof("certificates: %s", sh("dmesg | grep 'Loaded X.509 cert' || true"))
	t.Expect(sh("cat /sys/kernel/security/lockdown")).To(ContainSubstring("[integrity]"))
	t.Expect(sh("awk '$2 == \"/\" {print $1}' /proc/1/mounts | tail -1")).To(
		Equal("/dev/mapper/eve-root"))
	t.Expect(sh("cat /sys/module/dm_verity/parameters/require_signatures")).To(Equal("Y"))
	t.Expect(device.GetDeviceInfo().GetMaintenanceMode()).To(BeFalse())
}

// TestSecureBootUntrustedInstaller checks that firmware Secure Boot refuses an
// installer signed with a key its db does not hold.
//
// It needs the setup of TestSecureBootSignedInstall, except that the installer
// is signed with another key, e.g. the Ubuntu OVMF snakeoil key
// (/usr/share/ovmf/PkKek-1-snakeoil.key) against a db without the snakeoil
// certificate. Run with the same firmware as TestSecureBootSignedInstall, so
// that test is the positive control for this one.
//
// Assertions: the installation never completes, and the firmware's console
// shows it refused to load the installer disk ("Access Denied").
func TestSecureBootUntrustedInstaller(test *testing.T) {
	evetestT := evetest.Init(test)
	t := NewGomegaWithT(evetestT)
	defer evetest.Close()

	err := evetest.SetupExpectingFailure(
		evetest.RequireEdgeDevice{
			Name:              devName,
			WithHypervisor:    evetest.HypervisorKVM,
			WithTPM:           true,
			WithFilesystem:    evetest.FilesystemEXT4,
			DeviceReusePolicy: evetest.CreateFromScratchWithInstaller,
		},
		evetest.RequireNetworkModel{
			NetworkModel: netmodels.SingleEthWithDHCP,
		},
	)
	evetest.Logger().Infof("setup failed as expected: %v", err)
	t.Expect(err.Error()).To(ContainSubstring("EVE installation timed out or failed"))
	t.Expect(err.Error()).To(MatchRegexp(`BdsDxe: failed to load Boot\w+ .*: Access Denied`))
}
