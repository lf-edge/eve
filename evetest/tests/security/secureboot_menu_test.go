// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package security

import (
	"strings"
	"testing"
	"time"

	// revive:disable:dot-imports
	. "github.com/onsi/gomega"

	"github.com/lf-edge/eve/evetest"
	"github.com/lf-edge/eve/evetest/netmodels"
)

const (
	// GRUB's texts on the serial console.
	menuCountdownText = "The highlighted entry will be executed automatically"
	authPromptText    = "Enter username:"
	editorHelpText    = "Minimum Emacs-like screen editing is supported"
	cmdlinePromptText = "grub>"

	// menuAppearTimeout bounds a boot up to GRUB's menu: firmware, stage-1 and
	// stage-2.
	menuAppearTimeout = 5 * time.Minute
	// consoleReactionTimeout bounds GRUB's reaction to a keystroke.
	consoleReactionTimeout = 30 * time.Second

	keyEscape = "\x1b"
	keyEnter  = "\r"
	// escapeSettle lets GRUB tell a lone Escape from the start of a key
	// sequence and redraw the menu.
	escapeSettle = 2 * time.Second

	firmwareSecureBootParamKey = "FIRMWARE_SECURE_BOOT"
)

func firmwareSecureBootParameter() evetest.TestParameterDefinition {
	return evetest.TestParameterDefinition{
		Key:          firmwareSecureBootParamKey,
		DefaultValue: "",
		Description: evetest.TestParameterDescription{
			Summary: "Secure Boot state of the UEFI firmware, \"on\" or \"off\"; the test fails if the device reports the other",
		},
	}
}

// consoleLen returns how many bytes of console output the device has written.
func consoleLen(t *WithT, device *evetest.EdgeDevice) int {
	out, err := device.ConsoleOutput()
	t.Expect(err).ToNot(HaveOccurred(), "reading the console output")
	t.Expect(out).ToNot(HavePrefix("[trimmed"),
		"the console log outgrew what the broker returns")
	return len(out)
}

// consoleSince returns the console output written after the first offset bytes.
func consoleSince(t *WithT, device *evetest.EdgeDevice, offset int) string {
	out, err := device.ConsoleOutput()
	t.Expect(err).ToNot(HaveOccurred(), "reading the console output")
	t.Expect(len(out)).To(BeNumerically(">=", offset))
	return out[offset:]
}

// awaitConsole waits until the console shows text after the first offset
// bytes, and returns the output written since.
func awaitConsole(t *WithT, device *evetest.EdgeDevice, offset int, text string,
	timeout time.Duration, why string) string {
	var out string
	t.Eventually(func() string {
		out = consoleSince(t, device, offset)
		return out
	}, timeout, time.Second).Should(ContainSubstring(text), why)
	return out
}

// pressOnConsole types key and returns the console output written after the
// first offset bytes, once it contains either of the two texts.
func pressOnConsole(t *WithT, device *evetest.EdgeDevice, offset int, key string,
	texts ...string) string {
	t.Expect(device.SendConsoleInput(key)).To(Succeed())
	var out string
	t.Eventually(func() bool {
		out = consoleSince(t, device, offset)
		for _, text := range texts {
			if strings.Contains(out, text) {
				return true
			}
		}
		return false
	}, consoleReactionTimeout, 500*time.Millisecond).Should(BeTrue(),
		"GRUB showed none of %q after %q", texts, key)
	return out
}

// TestSecureBootMenuLock checks that GRUB's menu editor and command line are
// locked when firmware Secure Boot is on and open when it is off, on a device
// running a Secure Boot image (tools/secureboot/sign.sh). The lock is the
// `superusers` that stage-2's memdisk grub.cfg sets only under GRUB lockdown,
// which is the firmware Secure Boot state.
//
// It needs the signed image delivered as a local live image
// (EVETEST_EVE_LIVE_IMAGE). The firmware decides which half runs: UEFI
// firmware with Secure Boot enforcing and the signer's certificate in db
// (EVETEST_EVE_FIRMWARE_DIR) runs the locked half, any other firmware the
// open half. FIRMWARE_SECURE_BOOT names the half the run is meant to cover,
// "on" or "off", and the test fails if the kernel of the first boot reports
// the other state. The broker caches a live image by the hash of its disk
// file, with the firmware that came with it, so two runs with different
// firmware need two different disk files.
//
// Phases / assertions
// -------------------
//  1. onboarded: config applied, vault open on the local TPM seal, and the
//     kernel reports the Secure Boot state that FIRMWARE_SECURE_BOOT names.
//  2. editor: after a power cycle, `e` at GRUB's menu. With Secure Boot on
//     GRUB asks for a user name; with it off the editor opens.
//  3. cmdline: back at the menu, `c`. With Secure Boot on GRUB asks for a user
//     name; with it off the command line opens.
//  4. boots: Escape and Enter. The default entry boots, and the vault opens
//     again, so the keystrokes did not stop the boot.
func TestSecureBootMenuLock(test *testing.T) {
	evetestT := evetest.Init(test)
	t := NewGomegaWithT(evetestT)
	defer evetest.Close()

	evetest.DefineTestParameters(
		evetest.EVEVersionParameter(),
		firmwareSecureBootParameter(),
	)
	wantSecureBoot := evetest.GetTestParameter[string](firmwareSecureBootParamKey)
	if wantSecureBoot != "on" && wantSecureBoot != "off" {
		evetestT.Fatalf("%s must be \"on\" or \"off\", got %q",
			firmwareSecureBootParamKey, wantSecureBoot)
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

	secureBoot := sbShell(t, device,
		"dmesg | grep -c 'Secure boot enabled' || true") != "0"
	log.Infof("firmware Secure Boot on: %v", secureBoot)
	t.Expect(secureBoot).To(Equal(wantSecureBoot == "on"),
		"the device reports firmware Secure Boot on: %v, but %s is %q",
		secureBoot, firmwareSecureBootParamKey, wantSecureBoot)

	offset := consoleLen(t, device)
	device.SyncDisks()
	device.PowerOff()
	device.PowerOn(false)
	awaitConsole(t, device, offset, menuCountdownText, menuAppearTimeout,
		"GRUB must show its menu")

	for _, k := range []struct{ name, key, opens string }{
		{"editor", "e", editorHelpText},
		{"cmdline", "c", cmdlinePromptText},
	} {
		wanted, refused := k.opens, authPromptText
		if secureBoot {
			wanted, refused = authPromptText, k.opens
		}
		offset = consoleLen(t, device)
		out := pressOnConsole(t, device, offset, k.key, wanted, refused)
		t.Expect(out).To(ContainSubstring(wanted),
			"Secure Boot %v: %q at the menu", secureBoot, k.key)
		t.Expect(out).ToNot(ContainSubstring(refused),
			"Secure Boot %v: %q at the menu", secureBoot, k.key)
		evetest.Checkpoint(k.name)
		t.Expect(device.SendConsoleInput(keyEscape)).To(Succeed())
		time.Sleep(escapeSettle)
	}

	t.Expect(device.SendConsoleInput(keyEnter)).To(Succeed())
	waitForVaultOpen(t, device, evetest.FilesystemEXT4, "after leaving the GRUB menu")
	device.ApplyConfig(device.GetConfig(), true, true)
	t.Expect(sbShell(t, device,
		"[ $(cut -d. -f1 /proc/uptime) -lt 900 ] && echo fresh")).To(Equal("fresh"),
		"the device must have booted from the menu")
	evetest.Checkpoint("boots")
}
