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

// TestCmdlineGettyRevokedByController verifies that a getty started by init
// because getty is on the kernel command line (set_getty in /config/grub.cfg)
// is subject to the controller's debug.enable.console setting
// (GHSA-88c8-jj7f-grqq, "a getty on the kernel command line cannot be revoked
// by the controller": domainmgr neither counted it as started nor was willing
// to stop it, so the root autologin survived whatever the controller sent).
//
// Network model
// -------------
//   - netmodels.SingleEthWithDHCP: a single management port is all the test
//     needs; the same model as the rest of the suite.
//
// Device configuration
// --------------------
//   - The device boots with "set_getty" in /config/grub.cfg, so init starts a
//     root autologin on the console before pillar runs. Because of the grub
//     option the framework recreates the device for this test.
//   - A single DHCP management port, no application. debug.enable.console is
//     deliberately left out (the framework normally sets it to true), as are
//     debug.enable.usb and debug.enable.vga, so the controller's defaults apply.
//     SSH access (debug.enable.ssh) stays on; it is how the device is inspected.
//
// Test phases
// -----------
//  1. Init started a getty on the serial console at boot. Apply the
//     configuration: the controller's default must stop that getty.
//  2. Reboot with the configuration unchanged. Init starts the getty again (the
//     serial console shows it) and pillar must stop it as soon as it applies
//     the configuration.
//  3. debug.enable.console=true starts a getty again, from pillar this time.
//  4. debug.enable.console=false stops it.
//
// Test params
// -----------
//   - HYPERVISOR (defaults to KVM).
func TestCmdlineGettyRevokedByController(test *testing.T) {
	evetestT := evetest.Init(test)
	t := NewGomegaWithT(evetestT)
	defer evetest.Close()

	evetest.DefineTestParameters(
		evetest.HypervisorParameter(),
	)
	hypervisor := evetest.GetHypervisorParameterValue()

	evetest.Setup(
		evetest.RequireEdgeDevice{
			Name:              devName,
			WithHypervisor:    hypervisor,
			WithTPM:           true,
			WithGrubOptions:   []string{"set_getty"},
			DeviceReusePolicy: evetest.ResetDeviceConfig,
		},
		evetest.RequireNetworkModel{
			NetworkModel: netmodels.SingleEthWithDHCP,
		},
	)
	device := evetest.GetEdgeDevice(devName)
	evetest.Checkpoint("setup-done")

	// Phase 1: init opened the console at boot; the controller's default must
	// close it.
	expectGettyOnConsole(t, device, 0, true)
	devConfig := consoleDefaultConfig()
	device.ApplyConfig(devConfig, true, true)
	evetest.Checkpoint("config-applied")
	expectConsoleClosed(t, device,
		"getty started by init still running after the controller's default applied")
	evetest.Checkpoint("console-closed")

	// Phase 2: reboot with the configuration unchanged.
	consoleBefore := consoleOutputLength(device)
	rebootDevice(t, device)
	evetest.Checkpoint("device-rebooted")
	expectGettyOnConsole(t, device, consoleBefore, true)
	expectConsoleClosed(t, device,
		"getty started by init still running after the reboot")
	evetest.Checkpoint("console-closed-after-reboot")

	// Phase 3: the controller opens the console; pillar must start a getty
	// although the one from init is gone.
	device.ApplyConfig(withConsoleAccess(devConfig, true), true, true)
	expectConsoleOpen(t, device, "debug.enable.console=true did not open the console")
	evetest.Checkpoint("console-opened")

	// Phase 4: the controller closes it explicitly.
	device.ApplyConfig(withConsoleAccess(devConfig, false), true, true)
	expectConsoleClosed(t, device, "debug.enable.console=false did not close the console")
}
