// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package security

import (
	"strings"
	"testing"

	// revive:disable:dot-imports
	. "github.com/onsi/gomega"

	"github.com/lf-edge/eve/evetest"
	api "github.com/lf-edge/eve/evetest/grpcapi/go"
	"github.com/lf-edge/eve/evetest/netmodels"
	"google.golang.org/protobuf/proto"
)

// netbootDeviceRequirements is the device of the Secure Boot netboot tests: a
// blank disk that the installer fetched over PXE writes EVE onto.
func netbootDeviceRequirements() evetest.RequireEdgeDevice {
	return evetest.RequireEdgeDevice{
		Name:              devName,
		WithHypervisor:    evetest.HypervisorKVM,
		WithTPM:           true,
		WithFilesystem:    evetest.FilesystemEXT4,
		DeviceReusePolicy: evetest.CreateFromScratchWithNetworkBoot,
	}
}

// netbootNetworkModel is SingleEthWithDHCP with the image server as the PXE
// server.
func netbootNetworkModel() evetest.RequireNetworkModel {
	netModel := proto.Clone(netmodels.SingleEthWithDHCP).(*api.NetworkModel)
	netModel.Networks[0].Ipv4.Dhcp.NetbootServerIp = evetest.GetImageServerIPv4().String()
	return evetest.RequireNetworkModel{NetworkModel: netModel}
}

// TestSecureBootNetbootInstall PXE boots the installer (installer_net) onto a
// blank disk with firmware Secure Boot enforcing, and checks the installed
// device boots verified and onboards.
//
// It needs a signer for the bundle (EVETEST_NETBOOT_SIGNER, the image
// tools/secureboot/sign.sh builds, and EVETEST_NETBOOT_SIGNING_KEYS) and UEFI
// firmware whose db holds the signer's certificate (EVETEST_EVE_FIRMWARE_DIR,
// readable by the broker). To mirror a fielded device the firmware can carry
// a custom PK, no KEK, and a db without the Microsoft Windows CA.
//
// Phases / assertions
// -------------------
//  1. PXE boot: firmware loaded the signed iPXE and the signed boot loader it
//     chains to, and that loader booted the installer, which wrote EVE to the
//     disk. The device console shows the loader's banner, then the installer
//     kernel reporting Secure Boot enabled, then the installer's completion.
//  2. As TestSecureBootSignedInstall: the installed device onboarded, its vault
//     opened on the local TPM seal, and it booted verified.
//
// Requires CAPABILITY_NETBOOT.
func TestSecureBootNetbootInstall(test *testing.T) {
	evetestT := evetest.Init(test)
	t := NewGomegaWithT(evetestT)
	defer evetest.Close()

	evetest.Setup(
		netbootDeviceRequirements(),
		netbootNetworkModel(),
		evetest.RequireCapabilities{
			Capabilities: []api.Capability{api.Capability_CAPABILITY_NETBOOT},
		},
	)
	device := evetest.GetEdgeDevice(devName)

	// The console spans every boot: the installer's is what lies between the
	// signed boot loader's banner and the installer's completion message.
	console, err := device.ConsoleOutput()
	t.Expect(err).ToNot(HaveOccurred())
	start := strings.Index(console, "netboot stage:")
	end := strings.Index(console, "EVE-OS installation completed")
	t.Expect(start).To(BeNumerically(">=", 0),
		"the signed network boot loader must have booted the installer")
	t.Expect(end).To(BeNumerically(">", start), "the installer must have completed")
	t.Expect(console[start:end]).To(ContainSubstring("Secure boot enabled"),
		"the installer kernel must have booted under firmware Secure Boot")

	checkVerifiedFirstBoot(t, device, true)
}

// TestSecureBootUntrustedNetboot checks that firmware Secure Boot refuses a
// netboot bundle it cannot verify: one served as built, or signed with a key
// its db does not hold.
//
// It needs the setup of TestSecureBootNetbootInstall, except that the bundle is
// not signed (EVETEST_NETBOOT_SIGNER unset) or is signed with another key. Run
// with the same firmware as TestSecureBootNetbootInstall, so that test is the
// positive control for this one.
//
// Assertions: the installation never completes, and the firmware's console
// shows it refused to load the PXE boot program ("Access Denied").
func TestSecureBootUntrustedNetboot(test *testing.T) {
	evetestT := evetest.Init(test)
	t := NewGomegaWithT(evetestT)
	defer evetest.Close()

	err := evetest.SetupExpectingFailure(
		netbootDeviceRequirements(),
		netbootNetworkModel(),
		evetest.RequireCapabilities{
			Capabilities: []api.Capability{api.Capability_CAPABILITY_NETBOOT},
		},
	)
	evetest.Logger().Infof("setup failed as expected: %v", err)
	t.Expect(err.Error()).To(MatchRegexp(`Access Denied`))
}
