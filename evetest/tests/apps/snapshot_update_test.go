// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package apps_test

import (
	"testing"
	"time"

	// revive:disable:dot-imports
	. "github.com/onsi/gomega"

	eveinfo "github.com/lf-edge/eve-api/go/info"
	"github.com/lf-edge/eve/evetest"
	"github.com/lf-edge/eve/evetest/netmodels"
	pillartypes "github.com/lf-edge/eve/pkg/pillar/types"
)

const snapshotUpdateFromParamKey = "INITIAL_EVE_VERSION"

// snapshotUpdateTrial is how long the update is on trial in this test: long
// enough to see that the snapshot waits.
const snapshotUpdateTrial = 5 * time.Minute

// TestAppSnapshotWaitsForUpdateTest checks that no snapshot is taken while an
// update of EVE is on trial. A device that falls back during the trial boots
// an EVE which may know nothing of a snapshot in layers, so that EVE has to
// find the volumes as it left them. The snapshot is taken once the update is
// confirmed.
//
// The device has one Ethernet port (netmodels.SingleEthWithDHCP) and runs a
// VM with a qcow2 boot disk and a blank disk.
//
//  1. Old EVE (INITIAL_EVE_VERSION): the VM is deployed and the marker
//     "first" is written to both disks.
//  2. The device is upgraded to the EVE under test. While that is on trial, a
//     snapshot is asked for. For a minute no volume gets a layer, and the
//     update is still on trial at the end of it.
//  3. The update is confirmed. The snapshot is reported, each volume has a
//     layer, and the VM was not restarted for it.
//
// Parameters:
//   - EVE_VERSION, TPM, DISK_SIZE_MB as in TestEVEUpgrade
//   - INITIAL_EVE_VERSION (default 17.0.0-lts): the EVE to upgrade from
func TestAppSnapshotWaitsForUpdateTest(test *testing.T) {
	evetestT := evetest.Init(test)
	t := NewGomegaWithT(evetestT)
	defer evetest.Close()

	evetest.DefineTestParameters(
		evetest.EVEVersionParameter(),
		evetest.HypervisorParameter(),
		evetest.TPMParameter(),
		evetest.DiskSizeMiBParameter(),
		evetest.TestParameterDefinition{
			Key:          snapshotUpdateFromParamKey,
			DefaultValue: "17.0.0-lts",
			Description: evetest.TestParameterDescription{
				Summary: "EVE version to upgrade from",
				Default: "17.0.0-lts",
			},
		},
	)
	evetest.Setup(
		evetest.RequireEdgeDevice{
			Name:              devName,
			WithEVEVersion:    evetest.GetTestParameter[string](snapshotUpdateFromParamKey),
			WithHypervisor:    evetest.HypervisorKVM,
			WithTPM:           evetest.GetTPMParameterValue(),
			MinDiskSizeInMiB:  evetest.GetDiskSizeMiBParameterValue(),
			DeviceReusePolicy: evetest.CreateFromScratchWithInstaller,
		},
		evetest.RequireNetworkModel{NetworkModel: netmodels.SingleEthWithDHCP},
		evetest.RequireInternetConnectivity{},
	)
	device := evetest.GetEdgeDevice(devName)
	onTrial := func() bool {
		for _, sw := range device.GetDeviceInfo().GetSwList() {
			if sw.GetActivated() && sw.GetPartitionState() == "inprogress" {
				return true
			}
		}
		return false
	}

	// Phase 1.
	vm := deploySnapshotVM(t, device, snapshotBlankDiskBytes)
	defer vm.stopWatch()
	blank := volumeFiles(device, vm.blankVolumes[0])
	writeSnapshotMarker(t, device, vm.appUUID, "first")
	writeBlankDiskMarker(t, device, vm.appUUID, "first")
	evetest.Checkpoint("vm-deployed")

	// Phase 2. The framework would shorten the trial to a minute.
	cfgProps := pillartypes.NewConfigItemValueMap()
	cfgProps.SetGlobalValueInt(pillartypes.MintimeUpdateSuccess, uint32(snapshotUpdateTrial/time.Second))
	vm.devConfig.SetConfigProperties(cfgProps)
	device.ApplyConfig(vm.devConfig, true, true)
	device.UpgradeEVE(evetest.GetEVEVersionParameterValue(), evetest.GetHypervisorParameterValue(),
		evetest.BaseOSDatastoreHTTP, false, false)
	report := waitForAppBootAfter(t, vm.updates, vm.bootTime, "the VM runs on the EVE under test",
		func(*eveinfo.ZInfoApp) bool { return true }, appHasError)
	vm.bootTime = report.GetBootTime().AsTime()
	waitForAppSSH(t, device, vm.appUUID)
	snapshotID := device.CreateAppSnapshot(vm.appUUID)
	t.Consistently(device.ListVolumeSnapshots, time.Minute, 10*time.Second).Should(BeEmpty())
	t.Expect(blank()).To(HaveSuffix(".raw"))
	t.Expect(onTrial()).To(BeTrue(), "the update was confirmed before the wait was seen")
	evetest.Checkpoint("snapshot-waits")

	// Phase 3.
	t.Eventually(onTrial, 2*snapshotUpdateTrial, 5*time.Second).Should(BeFalse())
	vm.waitForSnapshots(t, "the snapshot is reported once the update is confirmed", snapshotID)
	t.Expect(device.ListVolumeSnapshots()).To(HaveLen(2))
	t.Expect(blank()).To(HaveSuffix(".qcow2"))
	expectSnapshotMarker(t, device, vm.appUUID, "first")
	expectBlankDiskMarker(t, device, vm.appUUID, "first")
	evetest.Checkpoint("snapshot-taken")

	deleteAppAndWait(t, device, vm.devConfig, vm.appUUID)
}
