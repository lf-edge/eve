// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package upgrade_test

import (
	"strings"
	"testing"
	"time"

	// revive:disable:dot-imports
	. "github.com/onsi/gomega"

	"google.golang.org/protobuf/proto"

	eveinfo "github.com/lf-edge/eve-api/go/info"
	"github.com/lf-edge/eve/evetest"
	"github.com/lf-edge/eve/evetest/matchers"
	"github.com/lf-edge/eve/evetest/netmodels"
)

// Helpers observing a base OS update from the controller's side, and cutting
// the device off from the controller so that an update falls back.

// updateNetworkModel is the network model TestSnapshotterUpgrade runs on, and
// the one cutOffController changes a copy of.
var updateNetworkModel = netmodels.SingleEthWithDHCP

// updateEntry returns the SwList entry of the base OS the device holds
// besides the one it runs, other than initialVersion, or nil while there is
// none. The other partition of a device installed from scratch has no
// version, or the initial one.
func updateEntry(info *eveinfo.ZInfoDevice, initialVersion string) *eveinfo.ZInfoDevSW {
	for _, sw := range info.GetSwList() {
		v := sw.GetShortVersion()
		if !sw.GetActivated() && v != "" && !strings.Contains(v, initialVersion) {
			return sw
		}
	}
	return nil
}

// revertedTo reports whether the device runs initialVersion again and
// reports the update it fell back from as FAILED.
func revertedTo(info *eveinfo.ZInfoDevice, initialVersion string) bool {
	running := false
	for _, sw := range info.GetSwList() {
		if sw.GetActivated() {
			running = strings.Contains(sw.GetShortVersion(), initialVersion)
		}
	}
	return running &&
		updateEntry(info, initialVersion).GetUserStatus() == eveinfo.BaseOsStatus_FAILED
}

// waitForDeviceInfo waits until the device's info satisfies pred: the last
// report received, or one arriving within timeout.
func waitForDeviceInfo(t *WithT, device *evetest.EdgeDevice, timeout time.Duration,
	description string, pred func(*eveinfo.ZInfoDevice) bool) {
	// Subscribed before the stored report is read, so that none falls
	// between the two.
	updates, stop := device.WatchDeviceInfo()
	defer stop()
	if pred(device.GetDeviceInfo()) {
		return
	}
	t.Eventually(updates, timeout).Should(Receive(
		matchers.SatisfyPredicate(description, pred)))
}

// cutOffController drops every packet from the device to the controller, by
// a firewall rule in the SDN, as tests/konvert's restore tests do: only the
// device is affected, and the harness still reaches it over SSH.
func cutOffController() {
	evetest.Logger().Infof("cutting the device off from the controller at %s",
		evetest.GetControllerIPv4())
	evetest.UpdateNetworkModel(netmodels.WithoutController(updateNetworkModel))
}

// restoreController puts the network model back and waits until the device
// reports again. The harness counts reboots from the device's reports and
// audits the count when it tears down, so it must hear from the device
// first.
func restoreController(t *WithT, device *evetest.EdgeDevice) {
	evetest.Logger().Infof("restoring the device's path to the controller")
	updates, stop := device.WatchDeviceInfo()
	defer stop()
	evetest.UpdateNetworkModel(proto.CloneOf(updateNetworkModel))
	t.Eventually(updates, 10*time.Minute).Should(Receive(),
		"the device did not report to the controller after its path was restored")
}

func TestUpdateEntries(t *testing.T) {
	const initial, target = "0.0.0-master-66475696", "0.0.0-test-k"
	sw := func(version string, activated bool, status eveinfo.BaseOsStatus) *eveinfo.ZInfoDevSW {
		return &eveinfo.ZInfoDevSW{ShortVersion: version, Activated: activated, UserStatus: status}
	}
	for _, tt := range []struct {
		name     string
		swList   []*eveinfo.ZInfoDevSW
		update   string
		reverted bool
	}{
		{"fresh install", []*eveinfo.ZInfoDevSW{
			sw(initial, true, eveinfo.BaseOsStatus_UPDATED), sw("", false, eveinfo.BaseOsStatus_NONE)}, "", false},
		{"update held", []*eveinfo.ZInfoDevSW{
			sw(initial, true, eveinfo.BaseOsStatus_UPDATED), sw(target, false, eveinfo.BaseOsStatus_DOWNLOADING)}, target, false},
		{"update booted", []*eveinfo.ZInfoDevSW{
			sw(initial, false, eveinfo.BaseOsStatus_UPDATED), sw(target, true, eveinfo.BaseOsStatus_UPDATING)}, "", false},
		{"fell back", []*eveinfo.ZInfoDevSW{
			sw(initial, true, eveinfo.BaseOsStatus_UPDATED), sw(target, false, eveinfo.BaseOsStatus_FAILED)}, target, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			info := &eveinfo.ZInfoDevice{SwList: tt.swList}
			if got := updateEntry(info, initial).GetShortVersion(); got != tt.update {
				t.Errorf("updateEntry = %q, want %q", got, tt.update)
			}
			if got := revertedTo(info, initial); got != tt.reverted {
				t.Errorf("revertedTo = %v, want %v", got, tt.reverted)
			}
		})
	}
	if updateEntry(nil, initial) != nil || revertedTo(nil, initial) {
		t.Error("a missing report holds an update or reverted")
	}
}
