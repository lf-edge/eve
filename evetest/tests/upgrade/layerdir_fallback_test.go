// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package upgrade_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	// revive:disable:dot-imports
	. "github.com/onsi/gomega"

	eveconfig "github.com/lf-edge/eve-api/go/config"
	"github.com/lf-edge/eve-api/go/evecommon"
	eveinfo "github.com/lf-edge/eve-api/go/info"
	"github.com/lf-edge/eve/evetest"
	"github.com/lf-edge/eve/evetest/netmodels"
	"github.com/lf-edge/eve/pkg/pillar/types"
)

// qemuDiskScript prints the disk lines of the config of the running QEMU
// that name a volume. It fails while no QEMU runs.
const qemuDiskScript = `p=$(pgrep -f qemu-system | head -1); [ -n "$p" ] || exit 1
c=$(tr '\0' '\n' < /proc/$p/cmdline | grep -A1 readconfig | tail -1)
grep 'file = ".*/volumes' "$c"`

// TestLayerDirFallback checks that the layer directory, which the EVE under
// test gives a volume, does not get in the way of an EVE that does not know
// it: the device falls back from the upgrade and the old EVE runs and deletes
// the volume as before.
//
// The device boots a released EVE (INITIAL_EVE_VERSION) with one Ethernet
// port (netmodels.SingleEthWithDHCP) and runs a VM app from a qcow2 image.
//
//  1. Old EVE: QEMU runs on the volume path.
//  2. Upgrade to the EVE under test. While it is on trial, QEMU runs on the
//     name in the layer directory, a soft link to the volume, and the volume
//     file has one name.
//  3. A hard reboot during the trial makes the device fall back. The old EVE
//     runs the app on the volume path again.
//  4. The app is deleted on the old EVE: the volume file is gone and the
//     layer directory holds no file, so no space is left behind.
//
// Parameters: EVE_VERSION, HYPERVISOR, TPM, DISK_SIZE_MB as in TestEVEUpgrade,
// and INITIAL_EVE_VERSION (default 17.0.0-lts).
func TestLayerDirFallback(test *testing.T) {
	evetestT := evetest.Init(test)
	t := NewGomegaWithT(evetestT)
	defer evetest.Close()

	evetest.DefineTestParameters(
		evetest.EVEVersionParameter(),
		evetest.HypervisorParameter(),
		evetest.TPMParameter(),
		evetest.DiskSizeMiBParameter(),
		evetest.TestParameterDefinition{
			Key:          initialEVEVersionParamKey,
			DefaultValue: "17.0.0-lts",
			Description: evetest.TestParameterDescription{
				Summary: "EVE version to upgrade from, one without layer directories",
				Default: "17.0.0-lts",
			},
		},
	)
	initialVersion := evetest.GetTestParameter[string](initialEVEVersionParamKey)

	const devName = "edge-dev"
	evetest.Setup(
		evetest.RequireEdgeDevice{
			Name:              devName,
			WithEVEVersion:    initialVersion,
			WithHypervisor:    evetest.HypervisorKVM,
			WithTPM:           evetest.GetTPMParameterValue(),
			MinDiskSizeInMiB:  evetest.GetDiskSizeMiBParameterValue(),
			DeviceReusePolicy: evetest.CreateFromScratchWithInstaller,
		},
		evetest.RequireNetworkModel{NetworkModel: netmodels.SingleEthWithDHCP},
	)
	device := evetest.GetEdgeDevice(devName)
	if device.GetArch() != "amd64" {
		test.Skipf("no pinned VM image for %s", device.GetArch())
	}

	devConfig := evetest.NewEdgeDeviceConfig(devName)
	networkUUID := devConfig.AddNetwork(evetest.DHCPNetworkConfig{
		NetworkType: evecommon.NetworkType_V4,
	})
	devConfig.AddNetworkAdapter(evetest.NetworkAdapterConfig{
		LogicalLabel:  "eth0",
		PhysicalLabel: "eth0",
		InterfaceName: "eth0",
		NetworkUUID:   networkUUID,
		Usage:         evecommon.PhyIoMemberUsage_PhyIoUsageMgmtAndApps,
	})
	niUUID := devConfig.AddNetworkInstance(evetest.LocalNetworkInstanceConfig{
		DisplayName: "local-ni",
		Port:        "eth0",
		Subnet:      evetest.IPSubnet("10.11.12.0/24"),
		DHCPRange: types.IPRange{
			Start: evetest.IPAddress("10.11.12.2"),
			End:   evetest.IPAddress("10.11.12.254"),
		},
		Gateway: evetest.IPAddress("10.11.12.1"),
		MTU:     1500,
	})
	appUUID := devConfig.AddApplication(evetest.ApplicationInstanceConfig{
		DisplayName: "layerdir-app",
		Activate:    true,
		// Alpine cloud image, see https://alpinelinux.org/cloud/.
		Image: evetest.HTTPStorage{
			ImageFormat:       eveconfig.Format_QCOW2,
			ImageSHA256:       "6e2e6fe0572b6632527f268d3659e8fccebda4e1ee470fafe2c4d7b85b6a4df6",
			MaxDownloadBytes:  183697408,
			ImageRelativePath: "/alpine/v3.24/releases/cloud/generic_alpine-3.24.1-x86_64-bios-cloudinit-r0.qcow2",
			ServerAddress:     "dl-cdn.alpinelinux.org",
			UseHTTPS:          true,
		},
		VirtualizationMode: eveconfig.VmMode_HVM,
		CPUs:               1,
		MemoryBytes:        512 * evetest.MiB,
		NetworkAdapters: []evetest.AppNetworkAdapter{
			evetest.VirtualNetworkAdapter{
				LogicalLabel:        "vif0",
				NetworkInstanceUUID: niUUID,
			},
		},
	})
	device.ApplyConfig(devConfig, true, true)
	device.WaitUntilAppIsRunning(appUUID, 10*time.Minute)

	sshTimeout := 20 * time.Second
	// qemuDisk returns the disk line of the app's QEMU. The app state that
	// the controller has can be from before a reboot, this cannot.
	qemuDisk := func(g Gomega) string {
		out, _, err := device.RunShellScript(qemuDiskScript, sshTimeout, 0)
		g.Expect(err).NotTo(HaveOccurred())
		return strings.TrimSpace(out)
	}
	quoted := func(line string) string {
		parts := strings.Split(line, `"`)
		if len(parts) != 3 {
			return ""
		}
		return parts[1]
	}
	onTrial := func(info *eveinfo.ZInfoDevice) bool {
		for _, sw := range info.GetSwList() {
			// The partition of an upgrade that failed keeps this state.
			if sw.GetActivated() && sw.GetPartitionState() == "inprogress" {
				return true
			}
		}
		return false
	}
	failed := func(info *eveinfo.ZInfoDevice) bool {
		for _, sw := range info.GetSwList() {
			if sw.GetUserStatus() == eveinfo.BaseOsStatus_FAILED {
				return true
			}
		}
		return false
	}

	var onOldEVE string
	t.Eventually(func(g Gomega) {
		onOldEVE = qemuDisk(g)
		g.Expect(onOldEVE).To(HaveSuffix(`.qcow2"`))
		g.Expect(onOldEVE).NotTo(ContainSubstring("volumes-layers"))
	}, 3*time.Minute, 5*time.Second).Should(Succeed())
	volume := quoted(onOldEVE)
	t.Expect(volume).NotTo(BeEmpty(), "disk line %q", onOldEVE)
	evetest.Checkpoint("app-running")

	device.UpgradeEVE(evetest.GetEVEVersionParameterValue(), evetest.GetHypervisorParameterValue(),
		evetest.BaseOSDatastoreHTTP, false, false)
	t.Eventually(func(g Gomega) {
		layerName := quoted(qemuDisk(g))
		g.Expect(layerName).To(ContainSubstring("/volumes-layers/"))
		g.Expect(layerName).To(HaveSuffix("/base.qcow2"))
		out, _, err := device.RunShellScript(
			fmt.Sprintf("stat -c %%h '%s' && readlink '%s'", volume, layerName), sshTimeout, 0)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(strings.Fields(out)).To(Equal([]string{"1", volume}))
	}, 20*time.Minute, 10*time.Second).Should(Succeed())
	// A fallback needs the reboot to come before the new EVE is confirmed.
	t.Expect(onTrial(device.GetDeviceInfo())).To(BeTrue(), "the upgrade is not on trial any more")
	evetest.Checkpoint("upgraded-on-trial")

	device.HardReboot(true)
	t.Eventually(func() bool {
		info := device.GetDeviceInfo()
		return failed(info) && !onTrial(info)
	}, 15*time.Minute, 5*time.Second).Should(BeTrue(), "the device did not fall back")
	t.Eventually(qemuDisk, 10*time.Minute, 10*time.Second).Should(Equal(onOldEVE))
	evetest.Checkpoint("fell-back")

	devConfig.DeleteApplication(appUUID)
	device.ApplyConfig(devConfig, true, false)
	t.Eventually(func(g Gomega) {
		out, _, err := device.RunShellScript(fmt.Sprintf(
			"[ ! -e '%s' ] && find /persist/vault/volumes-layers /persist/clear/volumes-layers -type f 2>/dev/null | wc -l",
			volume), sshTimeout, 0)
		g.Expect(err).NotTo(HaveOccurred(), "the volume %s is still there", volume)
		g.Expect(strings.TrimSpace(out)).To(Equal("0"))
	}, 5*time.Minute, 5*time.Second).Should(Succeed())
	evetest.Checkpoint("volume-deleted")
}
