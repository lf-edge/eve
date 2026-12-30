// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package upgrade_test

import (
	"strings"
	"testing"
	"time"

	// revive:disable:dot-imports
	. "github.com/onsi/gomega"

	eveconfig "github.com/lf-edge/eve-api/go/config"
	"github.com/lf-edge/eve-api/go/evecommon"
	eveinfo "github.com/lf-edge/eve-api/go/info"
	"github.com/lf-edge/eve/evetest"
	"github.com/lf-edge/eve/evetest/constants"
	"github.com/lf-edge/eve/evetest/matchers"
	"github.com/lf-edge/eve/evetest/netmodels"
	pillartypes "github.com/lf-edge/eve/pkg/pillar/types"
	uuid "github.com/satori/go.uuid"
)

const (
	appVirtModeParamKey        = "APP_VIRT_MODE"
	constrainPersistParamKey   = "CONSTRAIN_PERSIST"
	verifyRollbackParamKey     = "VERIFY_ROLLBACK"
	upgradeAgainParamKey       = "UPGRADE_AGAIN"
	revertBeforeCommitParamKey = "REVERT_BEFORE_COMMIT"
	k3sDowngradeParamKey       = "K3S_DOWNGRADE_TO"

	// appVirtModeNoHyper runs the container app as a plain k8s pod, whose
	// image CRI resolves through the configured snapshotter.
	appVirtModeNoHyper = "nohyper"
	// appVirtModeHVM runs it as a VMIRS-backed VM off a PVC, which never
	// reaches the CRI snapshotter.
	appVirtModeHVM = "hvm"

	// commitWindow is EVE's update test window, timer.test.baseimage.update:
	// how long the upgraded partition stays under test, and so revertable,
	// once the device has reached the controller. kube-init holds the first
	// boot after an overlayfs release in WAITING_COMMIT until the commit, so
	// the window is how long the node waits before it migrates the images
	// and starts k3s, with its apps down. Short, for the run's sake, but well
	// above the 30 s minimum, so that kube-init has reached the hold the test
	// asserts before the commit ends it.
	commitWindow = 2 * time.Minute

	// appStartBudget covers image download, the qcow2 conversion and the
	// CDI upload into a PVC, which every eve-k container app pays for --
	// pod-backed ones included.
	appStartBudget = 20 * time.Minute

	// postUpgradeAppStartBudget is appStartBudget plus the time domainmgr
	// holds every app until kube-init finishes upgrading the kubevirt and
	// longhorn components shipped with the new release (about 26 min when
	// upgrading from 17.0.2-rc3).
	postUpgradeAppStartBudget = appStartBudget + 40*time.Minute

	// constrainedUpgradeBudget is how long the base OS update may take with
	// /persist filled to its floor: download, containerd ingest and the write
	// to the inactive partition each run 2 to 3 times slower than on a roomy
	// disk and together exceeded the 20 minute default.
	constrainedUpgradeBudget = 45 * time.Minute
)

// TestSnapshotterUpgrade verifies that upgrading an eve-k device from a
// release that unpacks app images with the *overlayfs* containerd snapshotter
// to one configured for *erofs* leaves the already-deployed apps working.
//
// Why this needs its own test rather than relying on TestEVEUpgrade: on eve-k
// a "container app" becomes one of two very different things, and only one of
// them goes near the snapshotter this change touches.
//
//   - VirtualizationMode=NOHYPER -> domainmgr's kube path creates a plain
//     ReplicaSet pod (hypervisor/kubevirt.go CreateReplicaPodConfig) and CRI
//     resolves the app image through the configured snapshotter. After an
//     overlayfs->erofs switch the image has to be in EROFS before the pod
//     starts: kube-init's migration moves it there before k3s starts. This
//     is the path the switch changes.
//   - VirtualizationMode=HVM -> a VMIRS is created instead and pillar converts
//     the container image to a qcow2 rolled into a PVC. The app image never
//     reaches the CRI snapshotter; pillar's own unpack, which feeds the qcow2,
//     uses the default snapshotter, erofs on eve-k (containerd/containerd.go).
//     Kept as a variant so that path is tested rather than assumed.
//
// The existing TestEVEUpgrade variants all use HVM, so none of them exercise
// the NOHYPER path.
//
// Network model
// -------------
// netmodels.SingleEthWithDHCP: the app only needs one uplink and a local NI;
// nothing here is network-specific.
//
// Device configuration
// --------------------
//   - Created from scratch with the installer at INITIAL_EVE_VERSION, pinned to
//     the Kubevirt hypervisor (the overlayfs-era release).
//   - SystemAdapter on eth0 (DHCP, mgmt+app).
//   - One Local NI "local-ni" and one container app in the mode under test,
//     deployed on the initial (overlayfs, unpinned) release. After the
//     upgrade a second, VM-backed app is added.
//
// Test parameters
// ---------------
//   - INITIAL_EVE_VERSION: the build to upgrade from. Must still use the
//     overlayfs snapshotter; the default is initialEVEVersionForSnapshotter
//     (testsuite_test.go), a release with the shell kube service.
//   - INITIAL_EVE_REPO: the repository INITIAL_EVE_VERSION is pulled from
//     (default lfedge/eve), as for TestEVEUpgrade.
//   - APP_VIRT_MODE: "nohyper" (default) or "hvm" -- see above.
//   - CONSTRAIN_PERSIST: before the upgrade, fill /persist until 15% of it
//     (off the old release's 85% image GC line) plus room for the two staged
//     copies of the rootfs and a margin is free, so the upgrade starts from
//     a constrained disk with the staging reserve. Assert that kubelet
//     evicts nothing and reports no disk pressure after the upgrade boot,
//     and log the migration's headroom. That 85% line keeps the fill from
//     driving the migration itself near full (default false).
//   - VERIFY_ROLLBACK: after the upgrade checks, force a rollback to the
//     initial version and assert the app heartbeats there (default false).
//   - UPGRADE_AGAIN: with VERIFY_ROLLBACK, upgrade to the target a second time
//     and assert the node holds exactly the payload's images (default false).
//   - REVERT_BEFORE_COMMIT: cut the device off from the controller once it
//     holds the update, so that the new release cannot pass its update test
//     and EVE falls back to the initial release before committing it. Assert
//     that kube-init held the new release in WAITING_COMMIT and migrated
//     nothing, and that the initial release finds everything as it left it
//     (default false). Excludes the three flags above, which need a
//     committed upgrade.
//   - EVE_VERSION / HYPERVISOR: the upgrade target, as for TestEVEUpgrade.
//   - TPM, DISK_SIZE_MB: as for TestEVEUpgrade.
//
// Phases
// ------
//  1. k3s-ready: device onboards on the initial release and the cluster forms.
//  2. app-running-pre-upgrade: the app is deployed and emitting heartbeats, and
//     the overlayfs snapshotter store is non-empty -- the precondition the
//     whole test depends on. The app's image records are noted.
//  3. pre-upgrade: snapshotter populations and free space recorded; under
//     CONSTRAIN_PERSIST /persist is squeezed to 15% free plus the staging reserve.
//  4. upgrade-complete / k3s-ready-post-upgrade: UpgradeEVE returns once
//     EVE has committed the update (its partition reported active). kube-init
//     held the upgrade boot in WAITING_COMMIT until then, logging the hold and
//     the commit before its migrate: line, and converted every image before
//     k3s started, so the overlayfs store is empty, for NOHYPER the erofs
//     store holds the images and the migrate: line reports no failed
//     conversion, and no free space was lost.
//  5. post-upgrade-verified: system pods Ready, the app heartbeating, a second
//     (VM-backed) app heartbeating, the image records pinned in containerd and
//     in CRI, kube-init's record naming the running user containerd, and the
//     disk metrics consistent.
//  6. rebooted: after one more reboot the overlayfs store is still empty.
//  7. (VERIFY_ROLLBACK / UPGRADE_AGAIN) rolled-back, then re-upgraded.
//
// With REVERT_BEFORE_COMMIT, phases 4-7 give way to: controller-cut-off once
// the device holds the update, new-release-booted with kube-init holding,
// fell-back to the initial release, and revert-verified: the device runs the
// initial version and reports the update failed, every system pod is Ready,
// the app heartbeats again, the overlayfs store holds the same image layers
// as before the upgrade, the erofs store holds no snapshot more, and the new
// release's kube-init held without seeing a commit or migrating.
func TestSnapshotterUpgrade(test *testing.T) {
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
			DefaultValue: initialEVEVersionForSnapshotter,
			Description: evetest.TestParameterDescription{
				Summary: "EVE version to upgrade from; must be a build that still " +
					"uses the overlayfs snapshotter",
				Default: initialEVEVersionForSnapshotter,
			},
		},
		evetest.TestParameterDefinition{
			// Hardcoded, not constants.DefaultEVERepo: list-tests can't
			// resolve cross-package constants.
			Key:          initialEVERepoParamKey,
			DefaultValue: "lfedge/eve",
			Description: evetest.TestParameterDescription{
				Summary: "Container image repository for the initial EVE version",
				Default: "lfedge/eve",
			},
		},
		evetest.TestParameterDefinition{
			Key:          appVirtModeParamKey,
			DefaultValue: appVirtModeNoHyper,
			Description: evetest.TestParameterDescription{
				Summary: "How the container app runs: \"nohyper\" (plain k8s pod, " +
					"image resolved by the CRI snapshotter) or \"hvm\" (VMIRS off a PVC)",
				Default:       appVirtModeNoHyper,
				AllowedValues: "nohyper|hvm",
			},
		},
		evetest.TestParameterDefinition{
			Key:          verifyRollbackParamKey,
			DefaultValue: false,
			Description: evetest.TestParameterDescription{
				Summary: "After the upgrade checks, force a rollback to the initial " +
					"version and verify the app still recovers there",
				Default: "false",
			},
		},
		evetest.TestParameterDefinition{
			Key:          constrainPersistParamKey,
			DefaultValue: false,
			Description: evetest.TestParameterDescription{
				Summary: "Leave 15% of /persist plus 5 GiB for staging the rootfs " +
					"free before the upgrade and verify that, after the upgrade " +
					"boot, no pod is evicted and kubelet does not fail to free disk",
				Default: "false",
			},
		},
		evetest.TestParameterDefinition{
			Key:          upgradeAgainParamKey,
			DefaultValue: false,
			Description: evetest.TestParameterDescription{
				Summary: "With VERIFY_ROLLBACK: after the rollback, upgrade to the " +
					"target again and verify the node holds exactly the payload's images",
				Default: "false",
			},
		},
		evetest.TestParameterDefinition{
			Key:          revertBeforeCommitParamKey,
			DefaultValue: false,
			Description: evetest.TestParameterDescription{
				Summary: "Cut the device off from the controller during the upgrade, so " +
					"that EVE falls back before committing it, and verify the initial " +
					"release finds everything as it left it",
				Default: "false",
			},
		},
		evetest.TestParameterDefinition{
			Key:          k3sDowngradeParamKey,
			DefaultValue: "",
			Description: evetest.TestParameterDescription{
				Summary: "After the upgrade checks, set the k3s.version override to " +
					"this older k3s (for example v1.34.2+k3s1) and verify the node " +
					"and the app recover on it. Empty: skip",
				Default: "",
			},
		},
	)

	withTPM := evetest.GetTPMParameterValue()
	diskSizeMiB := evetest.GetDiskSizeMiBParameterValue()
	initialVersion := evetest.GetTestParameter[string](initialEVEVersionParamKey)
	initialRepo := evetest.GetTestParameter[string](initialEVERepoParamKey)
	targetVersion := evetest.GetEVEVersionParameterValue()
	targetHypervisor := evetest.GetHypervisorParameterValue()
	virtModeParam := evetest.GetTestParameter[string](appVirtModeParamKey)
	constrainPersist := evetest.GetTestParameter[bool](constrainPersistParamKey)
	verifyRollback := evetest.GetTestParameter[bool](verifyRollbackParamKey)
	upgradeAgain := evetest.GetTestParameter[bool](upgradeAgainParamKey)
	revertBeforeCommit := evetest.GetTestParameter[bool](revertBeforeCommitParamKey)
	k3sDowngradeTo := evetest.GetTestParameter[string](k3sDowngradeParamKey)
	log := evetest.Logger()

	if upgradeAgain && !verifyRollback {
		evetestT.Fatalf("%s%s requires %s%s: the second upgrade follows the rollback",
			constants.EnvPrefix, upgradeAgainParamKey,
			constants.EnvPrefix, verifyRollbackParamKey)
	}
	// The rollback, the second upgrade and the constrained disk's checks all
	// follow a committed upgrade, which this variant never reaches.
	if revertBeforeCommit && (verifyRollback || upgradeAgain || constrainPersist) {
		evetestT.Fatalf("%s%s excludes %s%s, %s%s and %s%s: the upgrade it "+
			"starts is never committed", constants.EnvPrefix, revertBeforeCommitParamKey,
			constants.EnvPrefix, verifyRollbackParamKey,
			constants.EnvPrefix, upgradeAgainParamKey,
			constants.EnvPrefix, constrainPersistParamKey)
	}
	if initialVersion == "" {
		evetestT.Fatalf("%s%s is required for TestSnapshotterUpgrade",
			constants.EnvPrefix, initialEVEVersionParamKey)
	}
	// The snapshotter only exists under eve-k; the test is meaningless on
	// kvm/xen, so fail loudly rather than silently passing.
	if targetHypervisor != evetest.HypervisorKubevirt {
		evetestT.Fatalf("TestSnapshotterUpgrade requires the Kubevirt hypervisor, got %q",
			targetHypervisor)
	}

	var virtMode eveconfig.VmMode
	switch virtModeParam {
	case appVirtModeNoHyper:
		virtMode = eveconfig.VmMode_NOHYPER
	case appVirtModeHVM:
		virtMode = eveconfig.VmMode_HVM
	default:
		evetestT.Fatalf("unsupported %s%s value %q (want %q or %q)",
			constants.EnvPrefix, appVirtModeParamKey, virtModeParam,
			appVirtModeNoHyper, appVirtModeHVM)
	}

	const devName = "edge-dev"
	evetest.Setup(
		evetest.RequireEdgeDevice{
			Name:              devName,
			WithEVEVersion:    initialVersion,
			WithEVERepo:       initialRepo,
			WithHypervisor:    evetest.HypervisorKubevirt,
			WithTPM:           withTPM,
			MinDiskSizeInMiB:  diskSizeMiB,
			DeviceReusePolicy: evetest.CreateFromScratchWithInstaller,
		},
		evetest.RequireNetworkModel{NetworkModel: netmodels.SingleEthWithDHCP},
	)
	device := evetest.GetEdgeDevice(devName)

	// Management adapter only to begin with; the NI and app are added once the
	// cluster is up, as TestEVEUpgrade does for kubevirt.
	devConfig := evetest.NewEdgeDeviceConfig(devName)

	// The update test window, at commitWindow rather than evetest's 60 s
	// default: kube-init waits it out before migrating, so it is kept short,
	// but with room for kube-init to reach the hold first. The framework only
	// applies its default when a test has not set the key itself.
	cfgProps := pillartypes.NewConfigItemValueMap()
	cfgProps.SetGlobalValueInt(pillartypes.MintimeUpdateSuccess,
		uint32(commitWindow/time.Second))
	devConfig.SetConfigProperties(cfgProps)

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

	clusterUpdates, stopClusterWatch := device.WatchClusterInfo()
	device.ApplyConfig(devConfig, true, true)
	t.Eventually(clusterUpdates, 20*time.Minute).Should(Receive(
		matchers.SatisfyPredicate("K3s node is ready", k3sNodeIsReady)))
	stopClusterWatch()
	evetest.Checkpoint("k3s-ready")

	niUUID := devConfig.AddNetworkInstance(snapshotterTestNI())
	appUUID := devConfig.AddApplication(
		snapshotterTestApp("snapshotter-app", niUUID, virtMode))

	device.ApplyConfig(devConfig, false, false)

	// Generous because an eve-k container app does not simply start: the
	// CSI volume handler converts the image to a qcow2 and CDI uploads it
	// into a PVC before the pod is created, and a 10 minute budget has
	// been seen to expire mid-upload on a busy broker.
	device.WaitUntilAppIsRunning(appUUID, appStartBudget)

	// Liveness is "the container is emitting heartbeats *now*", not "the app
	// object says RUNNING". That distinction matters here: a pod stuck in
	// CrashLoopBackOff is still reported RUNNING by EVE, so the app state
	// alone would not catch a container that starts and immediately dies.
	expectAppAlive := func(what string, uuidToCheck uuid.UUID) {
		before := countHeartbeats(device, uuidToCheck, time.Time{})
		log.Infof("Verifying app %s is alive (%s), heartbeats so far=%d",
			uuidToCheck, what, before)
		t.Eventually(func() int {
			return countHeartbeats(device, uuidToCheck, time.Time{})
		}, 5*time.Minute, 10*time.Second).Should(BeNumerically(">", before),
			"app %s must still be emitting heartbeats (%s)", uuidToCheck, what)
	}
	expectAppAlive("before upgrade", appUUID)

	// The app's image records, read on the initial release: nothing else on
	// the node carries pillar's eve-downloaded label, so this names the image
	// without guessing how pillar spells its references.
	appImages, err := appImageRecords(device)
	t.Expect(err).NotTo(HaveOccurred())
	t.Expect(appImages).NotTo(BeEmpty(),
		"pillar must have created an image record for the app")
	log.Infof("app image records before the upgrade: %v", appImages)
	evetest.Checkpoint("app-running-pre-upgrade")

	// The whole test rests on the initial release having populated the
	// overlayfs store. If it did not, the upgrade has nothing to convert and a
	// pass would be meaningless -- so assert it rather than discovering later.
	overlayBefore, overlayCountBefore, err := snapshotterUsage(device, overlayfsSnapshotter)
	t.Expect(err).NotTo(HaveOccurred())
	erofsBefore, _, err := snapshotterUsage(device, erofsSnapshotter)
	t.Expect(err).NotTo(HaveOccurred())
	freeBefore, totalPersist, err := persistSpace(device)
	t.Expect(err).NotTo(HaveOccurred())
	if constrainPersist {
		claimed, fillErr := fillPersist(device,
			totalPersist/100*imageGCFreePercent+stagedRootfsReserve+stagedRootfsMargin)
		t.Expect(fillErr).NotTo(HaveOccurred())
		defer func() {
			if rmErr := removeBallast(device); rmErr != nil {
				log.Errorf("failed to remove ballast: %v", rmErr)
			}
		}()
		log.Infof("claimed %d bytes of /persist, leaving %d%% plus %d bytes for staging",
			claimed, imageGCFreePercent,
			uint64(stagedRootfsReserve+stagedRootfsMargin))
		freeBefore, _, err = persistSpace(device)
		t.Expect(err).NotTo(HaveOccurred())
	}
	dirsBefore := persistDirSizes(device)
	k3sBefore, err := k3sOwnBytes(device)
	t.Expect(err).NotTo(HaveOccurred())
	log.Infof("pre-upgrade: overlayfs=%d bytes in %d snapshots, erofs=%d bytes, "+
		"/persist free=%d of %d, k3s's own files %d bytes", overlayBefore,
		overlayCountBefore, erofsBefore, freeBefore, totalPersist, k3sBefore)
	t.Expect(overlayCountBefore).To(BeNumerically(">", 0),
		"the initial release must have unpacked images with the overlayfs "+
			"snapshotter, otherwise this test proves nothing")

	evetest.Checkpoint("pre-upgrade")

	if revertBeforeCommit {
		revertBeforeCommitAndVerify(t, device, appUUID, initialVersion,
			targetVersion, expectAppAlive)
		return
	}

	// Returns once the target's partition is reported active, i.e. once EVE
	// has committed the update: kube-init held until then and only now moves
	// the images and starts k3s.
	var upgradeBudget []time.Duration
	if constrainPersist {
		upgradeBudget = []time.Duration{constrainedUpgradeBudget}
	}
	device.UpgradeEVE(targetVersion, evetest.HypervisorKubevirt,
		evetest.BaseOSDatastoreHTTP, true, false, upgradeBudget...)
	// A fresh report only: the last one stored can be the initial release's,
	// from before the upgrade, and k3s is not up on the new one yet.
	postUpdates, stopPostWatch := device.WatchClusterInfo()
	evetest.Checkpoint("upgrade-complete")
	// targetVersion is empty for a local build, so the second upgrade
	// waits for the version the device reports running now.
	upgradedVersion := activatedVersion(device)
	// A stale or empty version would make the forced re-entry pass at once.
	t.Expect(upgradedVersion).NotTo(BeEmpty())
	t.Expect(upgradedVersion).NotTo(ContainSubstring(initialVersion),
		"the device must run the upgrade target, not the initial version")
	bootedAt, err := deviceBootTime(device)
	t.Expect(err).NotTo(HaveOccurred())
	freeAtMigration, totalAtMigration, err := persistSpace(device)
	t.Expect(err).NotTo(HaveOccurred())
	log.Infof("after the upgrade: /persist free=%d of %d bytes (%.1f%%)",
		freeAtMigration, totalAtMigration,
		float64(freeAtMigration)*100/float64(totalAtMigration))
	logPersistGrowth(device, "after the upgrade boot", dirsBefore)

	t.Eventually(postUpdates, 20*time.Minute).Should(Receive(
		matchers.SatisfyPredicate("K3s node is ready", k3sNodeIsReady)))
	stopPostWatch()
	evetest.Checkpoint("k3s-ready-post-upgrade")

	// The upgrade boot held in WAITING_COMMIT until the commit and migrated
	// only after it.
	commitWait, err := commitWaitLines(device)
	t.Expect(err).NotTo(HaveOccurred())
	log.Infof("kube-init's commit wait and migration: %q", commitWait)
	t.Expect(checkHeldUntilCommit(commitWait)).To(Succeed())

	// kube-init converts every image before k3s starts, so nothing may be
	// left in the overlayfs store by the time the node is ready.
	_, overlayCountAfter, err := snapshotterUsage(device, overlayfsSnapshotter)
	t.Expect(err).NotTo(HaveOccurred())
	t.Expect(overlayCountAfter).To(BeZero(),
		"the overlayfs store must be empty once k3s is ready")

	erofsAfter, _, err := snapshotterUsage(device, erofsSnapshotter)
	t.Expect(err).NotTo(HaveOccurred())
	log.Infof("post-upgrade: erofs=%d bytes", erofsAfter)
	if virtMode == eveconfig.VmMode_NOHYPER {
		t.Expect(erofsAfter).To(BeNumerically(">", 0),
			"the erofs store must hold the converted images")
		migrated, migErr := migrateLogLine(device)
		t.Expect(migErr).NotTo(HaveOccurred())
		log.Infof("migration: %+v (elapsed %s)", migrated, migrated.Elapsed)
		// Older system image versions are converted, not dropped, so
		// something was converted even before counting the app.
		t.Expect(migrated.Converted).To(BeNumerically(">=", 1))
		t.Expect(migrated.ConvertFailed).To(BeZero())
	}

	// The images never grow the disk: conversion frees the overlayfs copy
	// first. What k3s adds for itself (a new version's data directory, the
	// witness's) is counted out.
	freeAfter, _, err := persistSpace(device)
	t.Expect(err).NotTo(HaveOccurred())
	k3sAfter, err := k3sOwnBytes(device)
	t.Expect(err).NotTo(HaveOccurred())
	var k3sGrowth uint64
	if k3sAfter > k3sBefore {
		k3sGrowth = k3sAfter - k3sBefore
	}
	log.Infof("post-upgrade: /persist free=%d, k3s's own files %d bytes (+%d)",
		freeAfter, k3sAfter, k3sGrowth)
	t.Expect(freeAfter+k3sGrowth+totalPersist/100).To(BeNumerically(">=", freeBefore),
		"/persist free space, k3s's own files counted out, must not shrink by "+
			"more than 1%% of its size: %d before, %d after, k3s added %d",
		freeBefore, freeAfter, k3sGrowth)
	logPersistGrowth(device, "after the migration", dirsBefore)

	t.Eventually(func() bool {
		ready, podErr := allSystemPodsReady(device)
		if podErr != nil {
			log.Warnf("listing system pods: %v", podErr)
		}
		return ready
	}, postUpgradeAppStartBudget, 15*time.Second).Should(BeTrue(),
		"every pod in %v must be Ready", systemNamespaces)

	device.WaitUntilAppIsRunning(appUUID, postUpgradeAppStartBudget)
	expectAppAlive("after upgrade", appUUID)

	if constrainPersist {
		headroom, hrErr := migrationHeadroomLine(device)
		t.Expect(hrErr).NotTo(HaveOccurred())
		if headroom == "" {
			log.Infof("kube-init logged no free-space line: nothing was converted")
		} else {
			log.Infof("migration headroom: %s", headroom)
		}
		events, evErr := diskPressureEvents(device, bootedAt)
		t.Expect(evErr).NotTo(HaveOccurred())
		t.Expect(events).To(BeZero(),
			"kubelet must not evict pods or fail to free disk space after "+
				"the upgrade boot from a constrained /persist")
		pressure, pressureErr := nodeHasDiskPressure(device)
		t.Expect(pressureErr).NotTo(HaveOccurred())
		t.Expect(pressure).To(BeFalse())
	}

	// A VM-backed app must come up too, whatever the first one is.
	vmAppUUID := devConfig.AddApplication(
		snapshotterTestApp("snapshotter-app-vm", niUUID, eveconfig.VmMode_HVM))
	device.ApplyConfig(devConfig, false, false)
	device.WaitUntilAppIsRunning(vmAppUUID, postUpgradeAppStartBudget)
	expectAppAlive("VM-backed app after upgrade", vmAppUUID)

	// Every image the cluster runs after the upgrade is in the payload or
	// converted from the initial release: kubelet pulls nothing.
	pulls, err := device.ImagePullsSince(bootedAt)
	t.Expect(err).NotTo(HaveOccurred())
	t.Expect(pulls).To(BeEmpty(), "kubelet pulled images after the upgrade boot")

	// Pinned records: the payload's and the app's, in containerd (the label)
	// and in CRI (what kubelet's image GC honours). The app was deployed
	// unpinned on the initial release, so the migration is what pins it.
	payload, err := payloadRecords(device)
	t.Expect(err).NotTo(HaveOccurred())
	t.Expect(payload).NotTo(BeEmpty())
	// The external boot image is built on the device rather than registered
	// from the payload, and pinned all the same: pillar starts it with
	// imagePullPolicy Never too.
	release, err := eveRelease(device)
	t.Expect(err).NotTo(HaveOccurred())
	bootImage := []string{externalBootImage + ":" + release, externalBootImage + ":latest"}
	pinnedRecords, err := ctrImageNames(device, k8sNamespace, pinnedFilter)
	t.Expect(err).NotTo(HaveOccurred())
	pinnedSet := map[string]bool{}
	for _, name := range pinnedRecords {
		pinnedSet[name] = true
	}
	wantPinned := append(append(append([]string{}, payload...), appImages...), bootImage...)
	for _, name := range wantPinned {
		t.Expect(pinnedSet).To(HaveKey(name),
			"image record %s must carry io.cri-containerd.pinned=pinned", name)
	}
	_, unpinned, err := pinnedInCRI(device, wantPinned)
	t.Expect(err).NotTo(HaveOccurred())
	t.Expect(unpinned).To(BeEmpty(), "CRI must report these images as pinned")

	// Pillar's directory usage for containerd cannot exceed what /persist
	// itself reports used.
	t.Eventually(func() bool {
		_, persistOK := diskUsedMB(device, "/persist")
		_, ctrdOK := diskUsedMB(device, containerdSnapshotRoot)
		return persistOK && ctrdOK
	}, 10*time.Minute, 15*time.Second).Should(BeTrue(),
		"the device metrics must report /persist and %s", containerdSnapshotRoot)
	persistUsedMB, _ := diskUsedMB(device, "/persist")
	ctrdUsedMB, _ := diskUsedMB(device, containerdSnapshotRoot)
	t.Expect(ctrdUsedMB).To(BeNumerically("<=", persistUsedMB),
		"containerd's directory cannot use more than /persist")
	evetest.Checkpoint("post-upgrade-verified")

	// One more reboot: the converted store must survive it.
	device.SoftReboot(true)
	rebootUpdates, stopRebootWatch := device.WatchClusterInfo()
	defer stopRebootWatch()
	t.Eventually(rebootUpdates, 20*time.Minute).Should(Receive(
		matchers.SatisfyPredicate("K3s node is ready", k3sNodeIsReady)))
	_, overlayCountReboot, err := snapshotterUsage(device, overlayfsSnapshotter)
	t.Expect(err).NotTo(HaveOccurred())
	t.Expect(overlayCountReboot).To(BeZero(),
		"the overlayfs store must still be empty after another reboot")
	evetest.Checkpoint("rebooted")

	if constrainPersist {
		t.Expect(removeBallast(device)).To(Succeed())
	}

	if k3sDowngradeTo != "" {
		k3sDowngradeAndVerify(t, device, devConfig, appUUID,
			k3sDowngradeTo, expectAppAlive)
	}

	if verifyRollback {
		forceRollbackAndVerify(t, device, devConfig, appUUID,
			initialVersion, expectAppAlive)
	}

	if upgradeAgain {
		reupgradeAndVerify(t, device, devConfig, upgradedVersion, appUUID, expectAppAlive)
	}
}

// revertBeforeCommitAndVerify covers the fallback the commit wait exists
// for: the new release fails its update test, and EVE falls back to the
// initial release before committing the update. Nothing of the initial
// release may have changed by then: kube-init holds the upgrade boot in
// WAITING_COMMIT, moving no image and starting no k3s, until the commit that
// never comes.
//
// The failure is a lost controller, the commonest one and what nodeagent
// tests for: a firewall rule in the SDN drops the device's traffic to the
// controller once the device holds the update, so the initial release still
// downloads it (from evetest's image server, not the controller), installs
// it and reboots into it, and the new release never reaches the controller.
// It never starts its update test window then, and after
// timer.update.fallback.no.network (5 minutes by default) nodeagent reboots
// it, which falls back. Cut off at that point, the new release cannot have
// passed a test window before the cut, whatever commitWindow is. Nothing
// has to be broken in the image under test.
//
// While the device is cut off the harness sees it only over SSH.
func revertBeforeCommitAndVerify(t *WithT, device *evetest.EdgeDevice,
	appUUID uuid.UUID, initialVersion, targetVersion string,
	expectAppAlive func(string, uuid.UUID)) {
	log := evetest.Logger()

	// What the initial release must still find after the revert. Committed
	// overlayfs snapshots are the unpacked image layers; the active ones,
	// the containers' writable layers, come and go as pods are recreated, so
	// they are not compared.
	initialRelease, err := eveRelease(device)
	t.Expect(err).NotTo(HaveOccurred())
	layersBefore, err := committedSnapshots(device, overlayfsSnapshotter)
	t.Expect(err).NotTo(HaveOccurred())
	t.Expect(layersBefore).To(BeNumerically(">", 0))
	erofsBytesBefore, erofsCountBefore, err := snapshotterUsage(device, erofsSnapshotter)
	t.Expect(err).NotTo(HaveOccurred())
	log.Infof("before the upgrade: %s, %d committed overlayfs snapshots, "+
		"erofs %d bytes in %d snapshots", initialRelease, layersBefore,
		erofsBytesBefore, erofsCountBefore)

	// Books the two reboots, into the new release and back, and returns at
	// once: the revert is the test's to cause.
	device.UpgradeEVE(targetVersion, evetest.HypervisorKubevirt,
		evetest.BaseOSDatastoreHTTP, false, true)
	waitForDeviceInfo(t, device, 10*time.Minute, "the device holds the update",
		func(info *eveinfo.ZInfoDevice) bool { return updateEntry(info, initialVersion) != nil })
	cutOffController()
	cutOff := true
	defer func() {
		if cutOff {
			restoreController(t, device)
		}
	}()
	evetest.Checkpoint("controller-cut-off")

	var newRelease string
	t.Eventually(func() string {
		newRelease, _ = eveRelease(device)
		return newRelease
	}, 20*time.Minute, 15*time.Second).ShouldNot(Or(BeEmpty(), Equal(initialRelease)),
		"the device must boot the new release")
	log.Infof("the device runs %s, cut off from its controller", newRelease)
	evetest.Checkpoint("new-release-booted")

	t.Eventually(func() error {
		lines, err := commitWaitLines(device)
		if err != nil {
			return err
		}
		return checkHeldWithoutCommit(lines)
	}, 10*time.Minute, 15*time.Second).Should(Succeed(),
		"kube-init must hold the new release in WAITING_COMMIT")

	t.Eventually(func() string {
		release, _ := eveRelease(device)
		return release
	}, 15*time.Minute, 15*time.Second).Should(Equal(initialRelease),
		"EVE must fall back to %s when the new release cannot reach its controller",
		initialRelease)
	fellBackAt, err := deviceBootTime(device)
	t.Expect(err).NotTo(HaveOccurred())
	evetest.Checkpoint("fell-back")

	restoreController(t, device)
	cutOff = false
	waitForDeviceInfo(t, device, 10*time.Minute,
		"the device runs the initial version and reports the update failed",
		func(info *eveinfo.ZInfoDevice) bool { return revertedTo(info, initialVersion) })

	t.Eventually(func() bool {
		ready, podErr := allSystemPodsReady(device)
		if podErr != nil {
			log.Warnf("listing system pods: %v", podErr)
		}
		return ready
	}, 20*time.Minute, 15*time.Second).Should(BeTrue(),
		"every pod in %v must be Ready after the revert", systemNamespaces)
	// Heartbeats the device logged before the revert can reach the
	// controller only now, so count those logged since.
	t.Eventually(func() int {
		return countHeartbeats(device, appUUID, fellBackAt)
	}, appStartBudget, 15*time.Second).Should(BeNumerically(">", 0),
		"the app must heartbeat on %s after the revert", initialRelease)
	expectAppAlive("after the revert", appUUID)

	layersAfter, err := committedSnapshots(device, overlayfsSnapshotter)
	t.Expect(err).NotTo(HaveOccurred())
	t.Expect(layersAfter).To(Equal(layersBefore),
		"the overlayfs store must hold the image layers it held before the upgrade")
	// The new release's containerd creates the erofs store when it starts,
	// so its size may grow by an empty store, never by a snapshot.
	erofsBytesAfter, erofsCountAfter, err := snapshotterUsage(device, erofsSnapshotter)
	t.Expect(err).NotTo(HaveOccurred())
	log.Infof("after the revert: %d committed overlayfs snapshots, erofs %d bytes "+
		"in %d snapshots", layersAfter, erofsBytesAfter, erofsCountAfter)
	t.Expect(erofsCountAfter).To(Equal(erofsCountBefore),
		"the new release must not have created an erofs snapshot")
	t.Expect(erofsBytesAfter).To(BeNumerically("<=", erofsBytesBefore+emptyStoreSlack))
	lines, err := commitWaitLines(device)
	t.Expect(err).NotTo(HaveOccurred())
	log.Infof("kube-init's commit wait and migration: %q", lines)
	t.Expect(checkHeldWithoutCommit(lines)).To(Succeed(),
		"the new release must have held without migrating")
	evetest.Checkpoint("revert-verified")
}

// reupgradeAndVerify takes a device that was rolled back to the initial
// version into the target once more and checks the node holds exactly what the
// payload ships.
//
// The target is still installed in the other partition, so this re-enters it
// with a second forced fallback: evetest's UpgradeEVE cannot reinstall the
// same version after a fallback (it reuses the staged rootfs and returns
// without a reboot).
func reupgradeAndVerify(t *WithT, device *evetest.EdgeDevice,
	devConfig *evetest.EdgeDeviceConfig, targetVersion string,
	appUUID uuid.UUID, expectAppAlive func(string, uuid.UUID)) {
	log := evetest.Logger()

	forceFallbackTo(t, device, devConfig, secondForcedFallback, targetVersion)
	evetest.Checkpoint("reupgrade-complete")

	updates, stop := device.WatchClusterInfo()
	defer stop()
	t.Eventually(updates, 20*time.Minute).Should(Receive(
		matchers.SatisfyPredicate("K3s node is ready", k3sNodeIsReady)))

	catalog, err := catalogNames(device)
	t.Expect(err).NotTo(HaveOccurred())
	got, err := payloadRecords(device)
	t.Expect(err).NotTo(HaveOccurred())
	log.Infof("payload records after the second upgrade: %d, expected %d", len(got), len(catalog))
	t.Expect(got).To(ConsistOf(catalog),
		"the payload records must be exactly the catalog")
	// The external boot image is built on the device, not registered from
	// the payload: only the running release's tag and :latest may remain.
	release, err := eveRelease(device)
	t.Expect(err).NotTo(HaveOccurred())
	bootTags, err := externalBootImageTags(device)
	t.Expect(err).NotTo(HaveOccurred())
	t.Expect(bootTags).To(ConsistOf(externalBootImage+":"+release, externalBootImage+":latest"),
		"the external boot image must carry only the running release's tag and :latest")
	// And :latest, which pillar's VMs boot from, must be this release's build.
	targets, err := imageTargets(device, k8sNamespace)
	t.Expect(err).NotTo(HaveOccurred())
	t.Expect(targets).To(HaveKeyWithValue(externalBootImage+":latest",
		targets[externalBootImage+":"+release]),
		":latest and :%s must name the same image", release)

	_, overlayCount, err := snapshotterUsage(device, overlayfsSnapshotter)
	t.Expect(err).NotTo(HaveOccurred())
	t.Expect(overlayCount).To(BeZero(),
		"the overlayfs store must be empty after the second upgrade")
	expectAppAlive("after the second upgrade", appUUID)
	evetest.Checkpoint("reupgrade-verified")
}

// forceRollbackAndVerify covers the one destructive interaction the
// upgrade leaves open: once kube-init has converted every image to EROFS and
// removed the overlayfs snapshots, can an operator still roll back?
//
// EVE will not fall back on its own here: a committed partition is not
// reverted automatically. Only force.fallback.counter can do it, i.e. a
// deliberate operator action. The risk is therefore not silent breakage but a
// nasty surprise for whoever pulls that lever, so it is worth proving the old
// release re-unpacks what it needs from the content store rather than
// booting into apps that cannot start.
//
// Assumes the caller has already checked the upgrade.
func forceRollbackAndVerify(t *WithT, device *evetest.EdgeDevice,
	devConfig *evetest.EdgeDeviceConfig, appUUID uuid.UUID,
	initialVersion string, expectAppAlive func(string, uuid.UUID)) {
	log := evetest.Logger()

	forceFallbackTo(t, device, devConfig, firstForcedFallback, initialVersion)
	evetest.Checkpoint("rolled-back")

	// The point of the whole exercise: the old release runs the overlayfs
	// snapshotter and its snapshots are gone, so it has to re-unpack from
	// the content store. That costs time, which is why the budget inside
	// expectAppAlive is generous, but it must not cost the app.
	expectAppAlive("after forced rollback", appUUID)
	log.Infof("rollback verified: the device runs %s and its app heartbeats",
		activatedVersion(device))
	evetest.Checkpoint("rollback-verified")
}

// Values of force.fallback.counter the test sets, in order: each must differ
// from the previous one for the device to act.
const (
	firstForcedFallback  = 1
	secondForcedFallback = 2
)

// forceFallbackTo makes the device fall back to its other partition by
// setting force.fallback.counter, and waits until it runs wantVersion.
func forceFallbackTo(t *WithT, device *evetest.EdgeDevice,
	devConfig *evetest.EdgeDeviceConfig, counter int, wantVersion string) {
	// Every version contains "", so the wait below would pass at once.
	t.Expect(wantVersion).NotTo(BeEmpty(), "forced fallback %d needs the version to expect", counter)
	// Forcing the fallback reboots the device, which the framework audits
	// against declared reboots.
	device.ExpectAdditionalReboots(1)
	cfgProps := pillartypes.NewConfigItemValueMap()
	cfgProps.SetGlobalValueInt(pillartypes.ForceFallbackCounter, uint32(counter))
	devConfig.SetConfigProperties(cfgProps)
	device.ApplyConfig(devConfig, false, false)
	evetest.Logger().Infof("forced fallback %d; expecting %s", counter, wantVersion)

	t.Eventually(func() string {
		return activatedVersion(device)
	}, 20*time.Minute, 15*time.Second).Should(ContainSubstring(wantVersion),
		"the device must come back on %s after the forced fallback", wantVersion)
}

// k3sDowngradeAndVerify sets the k3s.version override to an older k3s than
// the one the committed release installed, and verifies kube-init swaps it
// in and that the node, the system pods and the app come back on it. The
// override is accepted only at or above the node's first k3s version.
//
// Assumes the caller has already checked the upgrade.
func k3sDowngradeAndVerify(t *WithT, device *evetest.EdgeDevice,
	devConfig *evetest.EdgeDeviceConfig, appUUID uuid.UUID, version string,
	expectAppAlive func(string, uuid.UUID)) {
	log := evetest.Logger()

	k3sVersion := func() string {
		out, _, err := device.RunShellScript(
			"eve exec kube /var/lib/k3s/bin/k3s --version", shellTimeout, 0)
		if err != nil {
			return ""
		}
		return out
	}
	log.Infof("k3s before the downgrade: %s", strings.TrimSpace(k3sVersion()))

	cfgProps := pillartypes.NewConfigItemValueMap()
	cfgProps.SetGlobalValueInt(pillartypes.MintimeUpdateSuccess,
		uint32(commitWindow/time.Second))
	cfgProps.SetGlobalValueString(pillartypes.K3sVersionOverride, version)
	devConfig.SetConfigProperties(cfgProps)
	clusterUpdates, stopClusterWatch := device.WatchClusterInfo()
	defer stopClusterWatch()
	device.ApplyConfig(devConfig, false, false)
	evetest.Checkpoint("k3s-override-applied")

	t.Eventually(k3sVersion, 20*time.Minute, 15*time.Second).Should(
		ContainSubstring(version), "kube-init must swap in k3s %s", version)
	log.Infof("k3s binary is now %s", strings.TrimSpace(k3sVersion()))

	t.Eventually(clusterUpdates, 20*time.Minute).Should(Receive(
		matchers.SatisfyPredicate("K3s node is ready", k3sNodeIsReady)))
	t.Eventually(func() bool {
		ready, podErr := allSystemPodsReady(device)
		if podErr != nil {
			log.Warnf("listing system pods: %v", podErr)
		}
		return ready
	}, postUpgradeAppStartBudget, 15*time.Second).Should(BeTrue(),
		"every pod in %v must be Ready on k3s %s", systemNamespaces, version)
	device.WaitUntilAppIsRunning(appUUID, postUpgradeAppStartBudget)
	expectAppAlive("after the k3s downgrade", appUUID)
	evetest.Checkpoint("k3s-downgrade-verified")
}
