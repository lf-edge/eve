// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package zedmanager

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/lf-edge/eve/pkg/pillar/activeapp"
	"github.com/lf-edge/eve/pkg/pillar/hypervisor"
	"github.com/lf-edge/eve/pkg/pillar/pubsub"
	"github.com/lf-edge/eve/pkg/pillar/types"
	uuid "github.com/satori/go.uuid"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
)

// holderTestApp is an app of runningTestApp whose config zedagent publishes
// as it is, with its status published: the app holds its resources.
func holderTestApp(t *testing.T) (*zedmanagerContext, types.AppInstanceConfig, *types.AppInstanceStatus) {
	t.Helper()
	ctx, config, status := runningTestApp(t)
	useAppConfig(t, ctx, config)
	publishAppInstanceStatus(ctx, status)
	return ctx, config, status
}

func holderOnDisk(ctx *zedmanagerContext, config types.AppInstanceConfig) bool {
	return isHolderOnDisk(ctx, config.UUIDandVersion.UUID.String())
}

// An app holds its resources once its instance runs, and the record on disk
// says so; before that it holds nothing.
func TestAnAppHoldsItsResourcesOnceItRuns(t *testing.T) {
	ctx, config := newActivatableTestContext(t)
	useAppConfig(t, ctx, config)
	status := lookupAppInstanceStatus(ctx, config.Key())
	publishAppInstanceStatus(ctx, status)
	assert.False(t, status.Holder)
	assert.False(t, holderOnDisk(ctx, config))

	ctx, config, status = holderTestApp(t)
	assert.True(t, status.Holder)
	assert.True(t, holderOnDisk(ctx, config))
}

// A started app holds once domainmgr has booted its domain, also when the
// boot failed (BROKEN, UNKNOWN), which domainmgr retries. The HALTING or
// HALTED status the last stop left does not count.
func TestOnlyABootedDomainMakesAHolder(t *testing.T) {
	for _, tc := range []struct {
		state types.SwState
		up    bool
	}{
		{types.HALTED, false}, {types.HALTING, false},
		{types.BOOTING, true}, {types.RUNNING, true}, {types.PAUSED, true},
		{types.BROKEN, true}, {types.UNKNOWN, true},
	} {
		t.Run(tc.state.String(), func(t *testing.T) {
			ctx, config := newActivatableTestContext(t)
			useAppConfig(t, ctx, config)
			status := lookupAppInstanceStatus(ctx, config.Key())
			status.VolumeRefStatusList[0].ActiveFileLocation = "/persist/vault/volumes/test"
			useVolumeRefStatus(t, ctx, status.VolumeRefStatusList[0])
			doUpdate(ctx, config, status)
			networkFollows(t, ctx, config)
			useDomainStatus(t, ctx, types.DomainStatus{
				UUIDandVersion: config.UUIDandVersion,
				DisplayName:    config.DisplayName,
				State:          tc.state,
			})
			doUpdate(ctx, config, status)
			publishAppInstanceStatus(ctx, status)
			assert.Equal(t, tc.up, status.Activated)
			assert.Equal(t, !tc.up, status.ActivateInprogress)
			assert.Equal(t, tc.up, status.Holder)
			assert.Equal(t, tc.up, holderOnDisk(ctx, config))
		})
	}
}

// An app stopped and started again does not hold while domainmgr still shows
// the HALTED of the stop, so when domainmgr then refuses its CPUs it holds
// nothing to win them with after a reboot, and the refusal is reported.
func TestARefusedStartAfterAStopDoesNotHold(t *testing.T) {
	ctx, config, status := holderTestApp(t)
	config.Activate = false
	useAppConfig(t, ctx, config)
	doUpdate(ctx, config, status)
	domainRuns(t, ctx, config, false)
	doUpdate(ctx, config, status)
	publishAppInstanceStatus(ctx, status)
	assert.False(t, status.Holder)

	config.Activate = true
	useAppConfig(t, ctx, config)
	doUpdate(ctx, config, status)
	publishAppInstanceStatus(ctx, status)
	assert.False(t, status.Activated, "the HALTED of the stop is not a start")
	assert.False(t, status.Holder)

	refused := types.DomainStatus{UUIDandVersion: config.UUIDandVersion,
		DisplayName: config.DisplayName, State: types.HALTED}
	refused.Placement.Verdict = types.CPUPlacementInsufficient
	refused.SetErrorDescription(types.ErrorDescription{Error: "no isolated core"})
	useDomainStatus(t, ctx, refused)
	doUpdate(ctx, config, status)
	publishAppInstanceStatus(ctx, status)
	assert.False(t, status.Holder)
	assert.False(t, holderOnDisk(ctx, config))
	assert.Equal(t, "no isolated core", status.Conditions.Domain.Error)
	assert.Equal(t, types.CPUPlacementInsufficient, status.Placement.Verdict)
}

// A restart keeps holding through the moment its domain is down.
func TestARestartKeepsHolding(t *testing.T) {
	ctx, config, status := holderTestApp(t)
	status.RestartInprogress = types.BringDown
	doUpdate(ctx, config, status)
	domainRuns(t, ctx, config, false)
	doUpdate(ctx, config, status)
	publishAppInstanceStatus(ctx, status)
	assert.Equal(t, types.BringUp, status.RestartInprogress)
	assert.True(t, status.Holder)

	domainRuns(t, ctx, config, true)
	doUpdate(ctx, config, status)
	publishAppInstanceStatus(ctx, status)
	assert.Equal(t, types.NotInprogress, status.RestartInprogress)
	assert.True(t, status.Holder)
}

// A stop by the user ends holding; a stop for a device operation does not,
// so the app gets its resources again after the reboot.
func TestOnlyAStopByTheUserEndsHolding(t *testing.T) {
	for _, tc := range []struct {
		name   string
		device bool
	}{{"by the user", false}, {"for a device operation", true}} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, config, status := holderTestApp(t)
			config.Activate = false
			config.StopForDeviceOperation = tc.device
			useAppConfig(t, ctx, config)
			publishAppInstanceStatus(ctx, status)
			assert.Equal(t, tc.device, status.Holder)
			assert.Equal(t, tc.device, holderOnDisk(ctx, config))
		})
	}
}

// A running app keeps holding whatever goes wrong: it has its resources.
// A holder that does not run, such as one after a reboot, stops holding on an
// Error in what it waits for, since it cannot start until someone acts, and
// its resources go to others. A Warning, which waits or retries, does not
// end holding.
func TestAnErrorEndsHoldingOnlyBeforeTheStart(t *testing.T) {
	ctx, config, status := holderTestApp(t)
	setCondition(&status.Conditions.Domain, types.ErrorDescription{Error: "domain crashed"})
	publishAppInstanceStatus(ctx, status)
	assert.True(t, status.Holder, "a running app keeps holding")

	status.Activated = false
	clearCondition(&status.Conditions.Domain)
	setCondition(&status.Conditions.Domain, types.ErrorDescription{
		Error: "boot failed, will retry", ErrorSeverity: types.ErrorSeverityWarning})
	publishAppInstanceStatus(ctx, status)
	assert.True(t, status.Holder, "a Warning does not end holding")

	setCondition(&status.Conditions.Domain, types.ErrorDescription{Error: "domain crashed"})
	publishAppInstanceStatus(ctx, status)
	assert.False(t, status.Holder)
	assert.False(t, holderOnDisk(ctx, config))
}

// Only an Error in what the app needs to start ends holding: a failed
// snapshot or rollback does not keep the app from running.
func TestASnapshotErrorDoesNotEndHolding(t *testing.T) {
	ctx, _, status := holderTestApp(t)
	status.Activated = false
	setCondition(&status.Conditions.Snapshot, types.ErrorDescription{Error: "snapshot failed"})
	setCondition(&status.Conditions.Rollback, types.ErrorDescription{Error: "rollback failed"})
	publishAppInstanceStatus(ctx, status)
	assert.True(t, status.Holder)
}

// A holder that does not run stops holding when it does not fit in memory
// even ahead of the holders after it; a Notice, such as an overhead that is
// not known yet, does not end holding.
func TestAMemoryWaitEndsHoldingBeforeTheStart(t *testing.T) {
	ctx, _, status := holderTestApp(t)
	status.Activated = false
	setCondition(&status.Conditions.Memory, types.ErrorDescription{
		Error: "overhead not known yet", ErrorSeverity: types.ErrorSeverityNotice})
	publishAppInstanceStatus(ctx, status)
	assert.True(t, status.Holder)

	setCondition(&status.Conditions.Memory, types.ErrorDescription{
		Error: "not enough memory", ErrorSeverity: types.ErrorSeverityWarning})
	publishAppInstanceStatus(ctx, status)
	assert.False(t, status.Holder)
}

// Deleting the app ends holding.
func TestDeletingAnAppEndsHolding(t *testing.T) {
	ctx, config, status := holderTestApp(t)
	unpublishAppInstanceStatus(ctx, status)
	assert.False(t, holderOnDisk(ctx, config))
}

// After a reboot a holder is known again from the record before its
// instance runs, and an app the record lists without a config, deleted
// while the device was off, is forgotten once the whole config arrived.
func TestTheRecordOutlivesAReboot(t *testing.T) {
	ctx, config, _ := holderTestApp(t)
	gone := uuid.NewV5(uuid.NamespaceOID, "deleted while off").String()
	assert.NoError(t, activeapp.CreateLocalAppActiveFile(ctx.holderDir, gone))

	// The reboot: the domain is down and the status is built anew, from a
	// config without errors.
	config.FixedResources.Memory = 1 << 20
	useAppConfig(t, ctx, config)
	useDomainStatus(t, ctx, types.DomainStatus{
		UUIDandVersion: config.UUIDandVersion,
		State:          types.INSTALLED, // not booted yet
	})
	ctx.pubAppInstanceStatus.Unpublish(config.Key())
	handleCreateAppInstanceStatus(ctx, config)
	rebooted := lookupAppInstanceStatus(ctx, config.Key())
	if assert.NotNil(t, rebooted) {
		assert.False(t, rebooted.Activated)
		assert.True(t, rebooted.Holder)
	}
	handleConfigRestart(ctx, 0)
	assert.True(t, holderOnDisk(ctx, config))
	assert.False(t, isHolderOnDisk(ctx, gone))
}

// A holder that has not started yet keeps its memory: an app that holds
// nothing waits for it, and starts once the holder stops holding. Before the
// whole config has arrived it does not start at all, since a holder may still
// be unknown.
func TestAHolderKeepsItsMemory(t *testing.T) {
	ctx, config := newActivatableTestContext(t)
	status := lookupAppInstanceStatus(ctx, config.Key())
	status.VolumeRefStatusList[0].ActiveFileLocation = "/persist/vault/volumes/test"
	useVolumeRefStatus(t, ctx, status.VolumeRefStatusList[0])
	hv := hypervisor.NullHypervisorName
	ctx.hypervisorPtr = &hv
	ctx.globalConfig.SetGlobalValueBool(types.IgnoreMemoryCheckForApps, false)
	ctx.globalConfig.SetGlobalValueInt(types.EveMemoryLimitInBytes, 1<<30)
	useHostMemory(t, ctx, 4096)
	config.FixedResources.Memory = 2 << 20 // KiB

	holder := types.AppInstanceConfig{DisplayName: "holder", Activate: true}
	holder.UUIDandVersion.UUID = uuid.NewV5(uuid.NamespaceOID, "holder")
	holder.FixedResources.Memory = 2 << 20
	useAppConfig(t, ctx, config, holder)
	holderStatus := types.AppInstanceStatus{
		UUIDandVersion: holder.UUIDandVersion,
		DisplayName:    holder.DisplayName,
		Holder:         true,
	}
	publishAppInstanceStatus(ctx, &holderStatus)

	doUpdate(ctx, config, status)
	assert.False(t, status.ActivateInprogress, "waits until the whole config has arrived")
	assert.Equal(t, types.ErrorSeverityNotice, status.Conditions.Memory.ErrorSeverity)

	ctx.subAppInstanceConfig.ProcessChange(pubsub.Change{Operation: pubsub.Restart, Key: "1"})
	doUpdate(ctx, config, status)
	assert.False(t, status.ActivateInprogress, "3 GiB for apps, 2 of them held")
	assert.Equal(t, types.ErrorSeverityWarning, status.Conditions.Memory.ErrorSeverity)
	if assert.Len(t, status.Conditions.Memory.ErrorEntities, 1) {
		assert.Equal(t, holder.UUIDandVersion.UUID.String(),
			status.Conditions.Memory.ErrorEntities[0].EntityID)
	}

	holder.Activate = false
	useAppConfig(t, ctx, config, holder)
	ctx.subAppInstanceConfig.ProcessChange(pubsub.Change{Operation: pubsub.Restart, Key: "1"})
	publishAppInstanceStatus(ctx, &holderStatus)
	assert.False(t, holderStatus.Holder)
	assert.True(t, ctx.checkFreedResources, "apps waiting for memory try again")
	doUpdate(ctx, config, status)
	assert.True(t, status.ActivateInprogress)
	assert.Empty(t, status.Conditions.Memory.Error)
}

// The local profile ends holding the same way a stop by the controller does:
// an app outside the current profile is not meant to run.
func TestTheLocalProfileEndsHolding(t *testing.T) {
	ctx, config, status := holderTestApp(t)
	config.ProfileList = []string{"day"}
	useAppConfig(t, ctx, config)
	ctx.currentProfile = "day"
	publishAppInstanceStatus(ctx, status)
	assert.True(t, status.Holder)

	ctx.currentProfile = "night"
	publishAppInstanceStatus(ctx, status)
	assert.False(t, status.Holder)
}

// On EVE-k holding does not change until zedkube says where the cluster runs
// the app: until then the intent is not known.
func TestEVEkHoldingWaitsForTheCluster(t *testing.T) {
	ctx, config, status := holderTestApp(t)
	ctx.hvTypeKube = true
	ps := pubsub.New(pubsub.NewMemoryDriver(), logrus.StandardLogger(), log)
	sub, err := ps.NewSubscription(pubsub.SubscriptionOptions{
		AgentName:   "zedkube",
		MyAgentName: agentName,
		TopicImpl:   types.ENClusterAppStatus{},
		Persistent:  true,
	})
	assert.NoError(t, err)
	assert.NoError(t, sub.Activate())
	ctx.subENClusterAppStatus = sub
	config.Activate = false
	useAppConfig(t, ctx, config)
	publishAppInstanceStatus(ctx, status)
	assert.True(t, status.Holder, "kept until the cluster's view is known")

	config.IsDesignatedNodeID = true
	useAppConfig(t, ctx, config)
	publishAppInstanceStatus(ctx, status)
	assert.False(t, status.Holder, "the designated node knows the intent")
}

// A record that cannot be written leaves the app as it was, and is written
// with the next update that can.
func TestARecordThatCannotBeWrittenIsTriedAgain(t *testing.T) {
	ctx, config := newActivatableTestContext(t)
	useAppConfig(t, ctx, config)
	status := lookupAppInstanceStatus(ctx, config.Key())
	status.Activated = true
	dir := ctx.holderDir
	notADir := filepath.Join(t.TempDir(), "file")
	assert.NoError(t, os.WriteFile(notADir, nil, 0o600))
	ctx.holderDir = filepath.Join(notADir, "dir")
	publishAppInstanceStatus(ctx, status)
	assert.False(t, status.Holder)

	ctx.holderDir = dir
	publishAppInstanceStatus(ctx, status)
	assert.True(t, status.Holder)
	assert.True(t, holderOnDisk(ctx, config))
}

// Only an Error in what the app needs to start ends holding before the
// start; a Warning or a Notice waits or retries by itself. For memory, only
// a Notice keeps holding: a Warning says the holder does not fit.
func TestWhatEndsHoldingBeforeTheStart(t *testing.T) {
	sources := map[string]func(*types.AppInstanceStatus) *types.ErrorDescription{
		"config":  func(s *types.AppInstanceStatus) *types.ErrorDescription { return &s.Conditions.Config },
		"domain":  func(s *types.AppInstanceStatus) *types.ErrorDescription { return &s.Conditions.Domain },
		"network": func(s *types.AppInstanceStatus) *types.ErrorDescription { return &s.Conditions.Network },
		"volumes": func(s *types.AppInstanceStatus) *types.ErrorDescription { return &s.Conditions.Volumes },
		"memory":  func(s *types.AppInstanceStatus) *types.ErrorDescription { return &s.Conditions.Memory },
	}
	for name, cond := range sources {
		for _, tc := range []struct {
			severity types.ErrorSeverity
			fails    bool
		}{
			{types.ErrorSeverityUnspecified, true},
			{types.ErrorSeverityError, true},
			{types.ErrorSeverityWarning, name == "memory"},
			{types.ErrorSeverityNotice, false},
		} {
			status := &types.AppInstanceStatus{}
			*cond(status) = types.ErrorDescription{Error: "x", ErrorSeverity: tc.severity}
			assert.Equal(t, tc.fails, failedToStart(status), "%s %v", name, tc.severity)
		}
	}
	assert.False(t, failedToStart(&types.AppInstanceStatus{}))
}

// A stop for a device operation excuses only the stop itself: an app the
// local profile has stopped no longer holds, also when the device reboots.
func TestADeviceStopExcusesOnlyTheStop(t *testing.T) {
	ctx, config, status := holderTestApp(t)
	config.ProfileList = []string{"day"}
	config.Activate = false
	config.StopForDeviceOperation = true
	useAppConfig(t, ctx, config)
	ctx.currentProfile = "day"
	publishAppInstanceStatus(ctx, status)
	assert.True(t, status.Holder)

	ctx.currentProfile = "night"
	publishAppInstanceStatus(ctx, status)
	assert.False(t, status.Holder)
}

// A record that cannot be read leaves the holders out of step; the next
// freeResourceChecker tick reads it again and each status takes its word.
func TestARecordThatCannotBeReadIsReadAgain(t *testing.T) {
	ctx, config, status := holderTestApp(t)
	dir := ctx.holderDir
	notADir := filepath.Join(t.TempDir(), "file")
	assert.NoError(t, os.WriteFile(notADir, nil, 0o600))
	ctx.holderDir = notADir
	assert.False(t, holderOnDisk(ctx, config))
	assert.True(t, ctx.holdersOutOfStep)

	syncHolders(ctx)
	assert.True(t, ctx.holdersOutOfStep, "still unreadable")

	ctx.holderDir = dir
	ctx.checkFreedResources = false
	syncHolders(ctx)
	assert.False(t, ctx.holdersOutOfStep)
	assert.True(t, ctx.checkFreedResources)
	assert.True(t, lookupAppInstanceStatus(ctx, config.Key()).Holder)
	assert.True(t, status.Holder)
}

// A holder ahead of the app that has no config yet, such as one from before
// a reboot, leaves the app unable to know what memory it leaves.
func TestAHolderAheadWithoutAConfigIsUnknown(t *testing.T) {
	ctx, _, status := startableTestApp(t)
	assert.False(t, holderAheadUnknown(ctx, status))
	other := "00000000-0000-0000-0000-000000000001"
	assert.NoError(t, activeapp.CreateLocalAppActiveFile(ctx.holderDir, other))
	assert.True(t, holderAheadUnknown(ctx, status))

	status.Holder = true
	assert.True(t, holderAheadUnknown(ctx, status), "ahead of it by UUID")
	assert.NoError(t, activeapp.DelLocalAppActiveFile(ctx.holderDir, other))
	later := "ffffffff-0000-0000-0000-000000000001"
	assert.NoError(t, activeapp.CreateLocalAppActiveFile(ctx.holderDir, later))
	assert.False(t, holderAheadUnknown(ctx, status), "after it by UUID")
	status.Holder = false
	assert.True(t, holderAheadUnknown(ctx, status), "every holder is ahead of a non-holder")
}

// Holders that no longer fit together, say after one asked for more memory,
// are told apart by UUID: a holder counts the holders ahead of it, so the
// first gets its memory and the one after it does not fit, and gives up
// holding (TestAMemoryWaitEndsHoldingBeforeTheStart). Neither counts itself.
func TestHoldersThatDoNotFitGiveWayByUUID(t *testing.T) {
	ctx, config, status := startableTestApp(t)
	config.FixedResources.Memory = 2 << 20
	second := config
	second.UUIDandVersion.UUID = uuid.NewV5(uuid.NamespaceOID, "second holder")
	second.DisplayName = "second"
	if second.Key() < config.Key() {
		t.Fatal("the test needs second to sort after the first holder")
	}
	useAppConfig(t, ctx, config, second)
	ctx.subAppInstanceConfig.ProcessChange(pubsub.Change{Operation: pubsub.Restart, Key: "1"})
	status.Holder = true
	publishAppInstanceStatus(ctx, status)
	secondStatus := types.AppInstanceStatus{
		UUIDandVersion: second.UUIDandVersion,
		DisplayName:    second.DisplayName,
		Holder:         true,
	}
	publishAppInstanceStatus(ctx, &secondStatus)

	remaining, _, _, err := getRemainingMemory(ctx, status)
	assert.NoError(t, err)
	assert.Equal(t, uint64(3<<30), remaining, "the first holder counts neither itself nor the second")
	remaining, _, _, err = getRemainingMemory(ctx, &secondStatus)
	assert.NoError(t, err)
	assert.Equal(t, uint64(1<<30), remaining, "the second counts the first: 2 GiB does not fit")
}

// A running app is counted at the memory it runs with, not at a change that
// waits for its restart.
func TestARunningAppCountsItsRunningMemory(t *testing.T) {
	ctx, config, status := runningTestApp(t)
	overheadPerKiB(t, 0)
	ctx.globalConfig.SetGlobalValueBool(types.IgnoreMemoryCheckForApps, false)
	ctx.globalConfig.SetGlobalValueInt(types.EveMemoryLimitInBytes, 1<<30)
	useHostMemory(t, ctx, 4096)
	status.RunningConfig.FixedResources.Memory = 1 << 20
	publishAppInstanceStatus(ctx, status)
	config.FixedResources.Memory = 3 << 20
	useAppConfig(t, ctx, config)

	other := types.AppInstanceStatus{UUIDandVersion: types.UUIDandVersion{
		UUID: uuid.NewV5(uuid.NamespaceOID, "other")}}
	remaining, _, _, err := getRemainingMemory(ctx, &other)
	assert.NoError(t, err)
	assert.Equal(t, uint64(2<<30), remaining, "3 GiB for apps, 1 used")
}

// The demand set tells domainmgr which apps hold their resources and which
// adapters each is configured with, and follows a change of holding.
func TestTheDemandSetNamesHolders(t *testing.T) {
	ctx, config, status := runningTestApp(t)
	config.IoAdapterList = []types.IoAdapter{{Type: types.IoNetEth, Name: "eth1"}}
	useAppConfig(t, ctx, config)
	publishAppInstanceStatus(ctx, status)
	set := publishedDemandSet(t, ctx)
	if assert.Len(t, set.Apps, 1) {
		assert.True(t, set.Apps[0].Holder)
		assert.Equal(t, config.IoAdapterList, set.Apps[0].IoAdapterList)
	}

	config.StopForDeviceOperation = true
	config.Activate = false
	useAppConfig(t, ctx, config)
	publishAppInstanceStatus(ctx, status)
	assert.True(t, status.Holder)

	config.StopForDeviceOperation = false
	useAppConfig(t, ctx, config)
	config.Activate = true
	useAppConfig(t, ctx, config)
	status.Activated = false
	setCondition(&status.Conditions.Config, types.ErrorDescription{Error: "invalid config"})
	publishAppInstanceStatus(ctx, status)
	set = publishedDemandSet(t, ctx)
	if assert.Len(t, set.Apps, 1) {
		assert.False(t, set.Apps[0].Holder)
	}
}
