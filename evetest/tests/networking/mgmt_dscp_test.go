// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package networking_test

import (
	"fmt"
	"strconv"
	"testing"
	"time"

	// revive:disable:dot-imports
	. "github.com/onsi/gomega"

	eveconfig "github.com/lf-edge/eve-api/go/config"
	"github.com/lf-edge/eve-api/go/evecommon"
	eveinfo "github.com/lf-edge/eve-api/go/info"
	"github.com/lf-edge/eve/evetest"
	"github.com/lf-edge/eve/evetest/matchers"
	"github.com/lf-edge/eve/evetest/netmodels"
	pillartypes "github.com/lf-edge/eve/pkg/pillar/types"
)

// mgmtDSCPKey is the config property under test. It is spelled out instead of
// using a pillar constant, because evetest pins an older pillar version.
const mgmtDSCPKey = pillartypes.GlobalSettingKey("network.mgmt.dscp")

// TestMgmtDSCP verifies that the network.mgmt.dscp config property sets the
// DSCP of the connections EVE opens to the controller, that a change takes
// effect without a reboot, that an out-of-range value is rejected while the
// previous value is kept, and that 0 disables the marking.
//
// The DSCP is set on the socket when a connection is opened, so the test
// captures the TCP SYNs that the device sends to the controller on eth0 and
// checks their TOS byte (DSCP << 2): 46 (EF) -> 0xb8, 10 (AF11) -> 0x28.
// EVE opens a new connection for each controller request, so SYNs show up
// at least as often as config fetches, info and metrics are sent.
//
// Network model
// -------------
//   - netmodels.SingleEthWithDHCP -- a single management port with DHCP and
//     direct (IPv4) access to the controller.
//
// Device configuration
// --------------------
//   - ethernet0 (eth0, mgmt): DHCP, IPv4 only.
//   - network.mgmt.dscp: changed in each phase.
//
// Phases
// ------
//  1. DSCP 46: the device reports the property as accepted, and the SYNs
//     sent to the controller carry TOS 0xb8.
//  2. DSCP 10: the change is applied without a reboot; SYNs carry TOS 0x28.
//  3. DSCP 64 (out of range): the device reports a parse error for the
//     property and keeps the previous value; SYNs still carry TOS 0x28.
//  4. DSCP 0: the marking is disabled; SYNs carry TOS 0x0.
//
// Test params
// -----------
//   - HYPERVISOR (defaults to KVM).
func TestMgmtDSCP(test *testing.T) {
	evetestT := evetest.Init(test)
	t := NewGomegaWithT(evetestT)
	defer evetest.Close()

	evetest.DefineTestParameters(
		evetest.HypervisorParameter(),
	)
	hypervisor := evetest.GetHypervisorParameterValue()

	devName := "edge-dev"
	evetest.Setup(
		evetest.RequireEdgeDevice{
			Name:              devName,
			WithHypervisor:    hypervisor,
			DeviceReusePolicy: evetest.ResetDeviceConfig,
		},
		evetest.RequireNetworkModel{
			NetworkModel: netmodels.SingleEthWithDHCP,
		},
	)
	device := evetest.GetEdgeDevice(devName)
	evetest.Checkpoint("setup-done")

	devConfig := evetest.NewEdgeDeviceConfig(devName)
	net0 := devConfig.AddNetwork(evetest.DHCPNetworkConfig{
		NetworkType: evecommon.NetworkType_V4Only,
	})
	devConfig.AddNetworkAdapter(evetest.NetworkAdapterConfig{
		LogicalLabel:  "ethernet0",
		PhysicalLabel: "eth0",
		InterfaceName: "eth0",
		NetworkUUID:   net0,
		Usage:         evecommon.PhyIoMemberUsage_PhyIoUsageMgmtOnly,
	})

	devUpdates, stopDevWatch := device.WatchDeviceInfo()
	defer stopDevWatch()
	log := evetest.Logger()

	const (
		configTimeout  = 5 * time.Minute
		captureTimeout = 5 * time.Minute
		// Long enough to see a few controller requests (config is fetched
		// every minute by default).
		captureWindow = 2 * time.Minute
		synCount      = 3
	)

	// applyDSCP pushes the given DSCP value and waits until the device reports
	// it in ConfigItemStatus: accepted as is, or, if expectParseErr is set,
	// rejected with the previous value (prevValue) kept.
	applyDSCP := func(dscp uint32, expectParseErr bool, prevValue uint32) {
		// Replace the item rather than use SetConfigProperties, which appends.
		items := devConfig.ConfigItems[:0]
		for _, item := range devConfig.ConfigItems {
			if item.GetKey() != string(mgmtDSCPKey) {
				items = append(items, item)
			}
		}
		devConfig.ConfigItems = append(items, &eveconfig.ConfigItem{
			Key:   string(mgmtDSCPKey),
			Value: strconv.FormatUint(uint64(dscp), 10),
		})
		device.ApplyConfig(devConfig, true, true)

		description := fmt.Sprintf("%s=%d accepted", mgmtDSCPKey, dscp)
		wantValue := strconv.FormatUint(uint64(dscp), 10)
		if expectParseErr {
			description = fmt.Sprintf("%s=%d rejected, %d kept", mgmtDSCPKey, dscp, prevValue)
			wantValue = strconv.FormatUint(uint64(prevValue), 10)
		}
		t.Eventually(devUpdates, configTimeout).Should(Receive(matchers.SatisfyPredicate(
			description,
			func(dinfo *eveinfo.ZInfoDevice) bool {
				value, parseErr, found := configItemStatus(dinfo, mgmtDSCPKey)
				if !found || value != wantValue {
					return false
				}
				return (parseErr != "") == expectParseErr
			})))
	}

	// expectSYNTOS waits until a capture of the SYNs sent to the controller
	// shows only the expected TOS. A capture may still include connections
	// opened before the agents applied the new value, hence Eventually.
	expectSYNTOS := func(wantTOS string) {
		t.Eventually(func() ([]string, error) {
			tos, err := captureSYNTOS(device, "eth0", evetest.GetControllerIPv4(),
				evetest.GetControllerPort(), synCount, captureWindow)
			log.Infof("TOS of the SYNs sent to the controller: %v (err: %v)", tos, err)
			return tos, err
		}, captureTimeout, time.Second).Should(And(
			Not(BeEmpty()), HaveEach(Equal(wantTOS))),
			"SYNs to the controller should carry TOS %s", wantTOS)
	}

	// Phase 1: DSCP 46 (EF).
	log.Infof("Phase 1: setting %s=46...", mgmtDSCPKey)
	applyDSCP(46, false, 0)
	evetest.Checkpoint("dscp-46-applied")
	expectSYNTOS("0xb8")
	evetest.Checkpoint("phase1-complete")

	// Phase 2: DSCP 10 (AF11), applied without a reboot.
	log.Infof("Phase 2: changing %s to 10...", mgmtDSCPKey)
	applyDSCP(10, false, 0)
	evetest.Checkpoint("dscp-10-applied")
	expectSYNTOS("0x28")
	evetest.Checkpoint("phase2-complete")

	// Phase 3: out-of-range value, the previous value is kept.
	log.Infof("Phase 3: setting out-of-range %s=64...", mgmtDSCPKey)
	applyDSCP(64, true, 10)
	evetest.Checkpoint("dscp-64-rejected")
	expectSYNTOS("0x28")
	evetest.Checkpoint("phase3-complete")

	// Phase 4: DSCP 0 disables the marking.
	log.Infof("Phase 4: setting %s=0...", mgmtDSCPKey)
	applyDSCP(0, false, 0)
	evetest.Checkpoint("dscp-0-applied")
	expectSYNTOS("0x0")
	evetest.Checkpoint("phase4-complete")
}
