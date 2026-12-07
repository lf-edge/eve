// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package apps_test

import (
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
	"github.com/lf-edge/eve/pkg/pillar/types"
	uuid "github.com/satori/go.uuid"
)

// urlFixRetryTime replaces the framework's one-minute download retry timer
// for the duration of TestURLFixRestartsFailedDownload. A failed download is
// then not tried again within the test, so an application that recovers can
// only have done so because the corrected URL restarted its download.
const urlFixRetryTime = 30 * time.Minute

// urlFixRecoveryTimeout bounds how long the application may take to reach
// RUNNING after its URL is corrected: the download and verification of a
// small disk image and the start of the VM, well inside urlFixRetryTime.
const urlFixRecoveryTimeout = 10 * time.Minute

// TestURLFixRestartsFailedDownload verifies that a controller correcting the
// URL of an application's image, and changing nothing else, makes the device
// give up the failed download and start the corrected one at once, so that
// the application runs without a purge and without waiting for the next
// download retry.
//
// A controller fixes an unreachable image URL by sending the same content
// tree, with the same UUID and SHA256, under a new URL. Unlike
// TestPurgeNeverActivatedApp, which replaces the content tree and the volume
// and purges the application, here the application, its volume and its
// content tree keep their identities and the purge counter stays unchanged:
// the only signal the device gets is the content tree's new URL. volumemgr
// treats a new URL for content that has not been loaded as new content,
// deleting the failed content tree and creating it again, which downloads
// from the new URL immediately.
//
// The image is a file with a declared SHA256 on evetest's HTTP image server,
// as an image uplinked to a controller is: its download is tracked by that
// SHA256, so nothing but recreating the content tree replaces the failed
// download before its next retry. (A container image referenced by tag has
// no SHA256 and is resolved under a key that includes its URL, so a new URL
// is resolved at once by another path and cannot show this behavior.) The
// image server's request log shows that the corrected URL was downloaded.
//
// Network model: netmodels.SingleEthWithDHCP -- a single management port,
// to reach the controller and evetest's image server.
//
// Device config: one DHCP management port, a 30-minute download retry timer
// (urlFixRetryTime), and one VM application whose disk is a small RAW file of
// random bytes. The application only has to reach RUNNING; it boots nothing.
//
// Phases:
//  1. Deploy the application with an image URL naming a file the image
//     server does not have, and wait until the application reports an error
//     while not RUNNING.
//  2. Correct the URL of the application's content tree to the file that
//     exists, leaving every UUID, the SHA256 and the purge counter as they
//     are.
//  3. Require the application to reach RUNNING within urlFixRecoveryTimeout
//     and the image server to have received a request for the file; log how
//     long it took.
//  4. Delete the application.
//
// Parameters: HYPERVISOR (shared with the rest of the suite).
func TestURLFixRestartsFailedDownload(test *testing.T) {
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
	log := evetest.Logger()

	devConfig := evetest.NewEdgeDeviceConfig(devName)
	props := types.NewConfigItemValueMap()
	props.SetGlobalValueInt(types.DownloadRetryTime, uint32(urlFixRetryTime.Seconds()))
	devConfig.SetConfigProperties(props)
	dhcpNet := devConfig.AddNetwork(
		evetest.DHCPNetworkConfig{NetworkType: evecommon.NetworkType_V4Only})
	devConfig.AddNetworkAdapter(evetest.NetworkAdapterConfig{
		LogicalLabel:  "ethernet0",
		PhysicalLabel: "eth0",
		InterfaceName: "eth0",
		NetworkUUID:   dhcpNet,
		Usage:         evecommon.PhyIoMemberUsage_PhyIoUsageMgmtAndApps,
	})
	device.ApplyConfig(devConfig, true, true)
	if hypervisor == evetest.HypervisorKubevirt {
		device.WaitForClusterNodeIsReady(20 * time.Minute)
	}

	// Phase 1: an application whose image URL names a missing file.
	const (
		goodFile  = "url-fix-disk.raw"
		badFile   = "url-fix-disk-missing.raw"
		imageSize = 4 * evetest.MiB
	)
	_, sha256Hex := evetest.CreateRandomImageFile(goodFile, imageSize)
	appUUID := devConfig.AddApplication(evetest.ApplicationInstanceConfig{
		DisplayName: "bad-url-app",
		Activate:    true,
		Image: evetest.HTTPStorage{
			ImageFormat:       eveconfig.Format_RAW,
			ImageSHA256:       sha256Hex,
			MaxDownloadBytes:  imageSize,
			ImageRelativePath: badFile,
			ServerAddress:     evetest.GetImageServerIPv4().String(),
			ServerPort:        evetest.GetImageServerPort(),
		},
		VirtualizationMode: eveconfig.VmMode_HVM,
		CPUs:               1,
		MemoryBytes:        512 * evetest.MiB,
	})
	appUpdates, stopAppWatch := device.WatchAppInfo(appUUID)
	defer stopAppWatch()
	device.ApplyConfig(devConfig, false, false)

	log.Infof("Waiting for the app to fail to download (missing image file)")
	t.Eventually(appUpdates, 5*time.Minute).Should(Receive(matchers.SatisfyPredicate(
		"app reports an error while not running (missing image file)",
		func(info *eveinfo.ZInfoApp) bool {
			return info.State != eveinfo.ZSwState_RUNNING && len(info.AppErr) > 0
		})))
	t.Expect(evetest.GetImageServerRequests(goodFile)).To(BeEmpty(),
		"the device requested %s before its URL was corrected", goodFile)
	evetest.Checkpoint("download-failed")

	// Phase 2: correct the URL only.
	contentTree := appContentTree(t, devConfig, appUUID)
	log.Infof("Correcting the URL of content tree %s from %q to %q",
		contentTree.GetUuid(), contentTree.GetURL(), goodFile)
	contentTree.URL = goodFile
	device.ApplyConfig(devConfig, false, false)
	fixedAt := time.Now()
	evetest.Checkpoint("url-fixed")

	// Phase 3: the application must recover long before a retry could start.
	log.Infof("Waiting for the app to reach RUNNING after the URL fix")
	t.Eventually(appUpdates, urlFixRecoveryTimeout).Should(Receive(matchers.SatisfyPredicate(
		"app reaches RUNNING after its image URL is corrected",
		func(info *eveinfo.ZInfoApp) bool {
			return info.State == eveinfo.ZSwState_RUNNING
		})),
		"the app did not recover within %s of its image URL being corrected; "+
			"the next download retry is not due for %s", urlFixRecoveryTimeout,
		urlFixRetryTime)
	log.Infof("App reached RUNNING %s after the URL fix (download retry time %s)",
		time.Since(fixedAt).Round(time.Second), urlFixRetryTime)
	t.Expect(evetest.GetImageServerRequests(goodFile)).ToNot(BeEmpty(),
		"the app is running, but the datastore received no request for %s", goodFile)
	evetest.Checkpoint("app-running-after-url-fix")

	// Phase 4: cleanup.
	devConfig.DeleteApplication(appUUID)
	device.ApplyConfig(devConfig, false, false)
	t.Eventually(appUpdates, 5*time.Minute).Should(Receive(matchers.SatisfyPredicate(
		"app is gone", func(info *eveinfo.ZInfoApp) bool {
			return info.State == eveinfo.ZSwState_INVALID
		}).StopIf(appHasError)))
}

// appContentTree returns the content tree from which the single volume of
// application appUUID is downloaded, as held in devConfig, so that a change
// to it is applied by the next ApplyConfig.
func appContentTree(t *WithT, devConfig *evetest.EdgeDeviceConfig,
	appUUID uuid.UUID) *eveconfig.ContentTree {
	var app *eveconfig.AppInstanceConfig
	for _, candidate := range devConfig.Apps {
		if candidate.GetUuidandversion().GetUuid() == appUUID.String() {
			app = candidate
			break
		}
	}
	t.Expect(app).ToNot(BeNil(), "app %s not found in config", appUUID)
	t.Expect(app.VolumeRefList).To(HaveLen(1))

	var ctUUID string
	for _, volume := range devConfig.Volumes {
		if volume.GetUuid() == app.VolumeRefList[0].GetUuid() {
			ctUUID = volume.GetOrigin().GetDownloadContentTreeID()
			break
		}
	}
	t.Expect(ctUUID).ToNot(BeEmpty(),
		"no content tree found for the volume of app %s", appUUID)

	var contentTree *eveconfig.ContentTree
	for _, candidate := range devConfig.ContentInfo {
		if candidate.GetUuid() == ctUUID {
			contentTree = candidate
			break
		}
	}
	t.Expect(contentTree).ToNot(BeNil(), "content tree %s not found in config", ctUUID)
	return contentTree
}
