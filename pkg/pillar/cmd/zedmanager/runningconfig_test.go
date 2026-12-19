// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package zedmanager

import (
	"errors"
	"testing"

	"github.com/lf-edge/eve/pkg/pillar/pubsub"
	"github.com/lf-edge/eve/pkg/pillar/types"
	uuid "github.com/satori/go.uuid"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
)

// runningTestApp is an app of newActivatableTestContext that has started and
// whose domain domainmgr reports running.
func runningTestApp(t *testing.T) (*zedmanagerContext, types.AppInstanceConfig, *types.AppInstanceStatus) {
	t.Helper()
	ctx, config := newActivatableTestContext(t)
	status := lookupAppInstanceStatus(ctx, config.Key())
	status.VolumeRefStatusList[0].ActiveFileLocation = "/persist/vault/volumes/test"
	useVolumeRefStatus(t, ctx, status.VolumeRefStatusList[0])
	config.FixedResources.VCpus = 2
	config.AppNetAdapterList = []types.AppNetAdapterConfig{{Name: "eth0", IntfOrder: 1}}

	doUpdate(ctx, config, status)
	assert.True(t, status.ActivateInprogress)
	networkFollows(t, ctx, config)
	doUpdate(ctx, config, status)
	domainRuns(t, ctx, config, true)
	doUpdate(ctx, config, status)
	assert.True(t, status.Activated)
	return ctx, config, status
}

// networkFollows makes zedrouter report the app's network as up with the
// adapters zedmanager gave it.
func networkFollows(t *testing.T, ctx *zedmanagerContext, config types.AppInstanceConfig) {
	t.Helper()
	nc := lookupAppNetworkConfig(ctx, config.Key())
	if !assert.NotNil(t, nc) {
		return
	}
	ns := types.AppNetworkStatus{
		UUIDandVersion: config.UUIDandVersion,
		Activated:      true,
	}
	for _, adapter := range nc.AppNetAdapterList {
		ns.AppNetAdapterList = append(ns.AppNetAdapterList,
			types.AppNetAdapterStatus{AppNetAdapterConfig: adapter})
	}
	ps := pubsub.New(pubsub.NewMemoryDriver(), logrus.StandardLogger(), log)
	pub, err := ps.NewPublication(pubsub.PublicationOptions{
		AgentName: "zedrouter",
		TopicType: types.AppNetworkStatus{},
	})
	assert.NoError(t, err)
	assert.NoError(t, pub.Publish(ns.Key(), ns))
	ctx.subAppNetworkStatus, err = ps.NewSubscription(pubsub.SubscriptionOptions{
		AgentName:   "zedrouter",
		MyAgentName: agentName,
		TopicImpl:   types.AppNetworkStatus{},
		Persistent:  true,
	})
	assert.NoError(t, err)
	assert.NoError(t, ctx.subAppNetworkStatus.Activate())
}

// domainRuns makes domainmgr report the app's domain as running or down.
func domainRuns(t *testing.T, ctx *zedmanagerContext, config types.AppInstanceConfig, running bool) {
	t.Helper()
	ds := types.DomainStatus{
		UUIDandVersion: config.UUIDandVersion,
		DisplayName:    config.DisplayName,
		State:          types.HALTED,
		Activated:      running,
	}
	if running {
		ds.State = types.RUNNING
	}
	useDomainStatus(t, ctx, ds)
}

// The instance starts with the app's config, and domainmgr is given what it
// started with.
func TestAnInstanceStartsWithItsConfig(t *testing.T) {
	ctx, config, status := runningTestApp(t)

	assert.Equal(t, config.FixedResources, status.RunningConfig.FixedResources)
	assert.Equal(t, config.AppNetAdapterList, status.RunningConfig.AppNetAdapterList)
	assert.Equal(t, config.VolumeRefConfigList, status.RunningConfig.Volumes)
	dc := lookupDomainConfig(ctx, config.Key())
	if assert.NotNil(t, dc) {
		assert.Equal(t, 2, dc.VmConfig.VCpus)
	}
}

// A change to the settings a domain is started with waits for a restart:
// domainmgr keeps being given the settings the domain runs with, so neither
// agent is ahead of the running domain.
func TestAChangeWaitsForARestart(t *testing.T) {
	ctx, config, status := runningTestApp(t)

	config.FixedResources.VCpus = 4
	doUpdate(ctx, config, status)
	assert.Equal(t, 2, status.RunningConfig.FixedResources.VCpus)
	assert.Equal(t, 2, lookupDomainConfig(ctx, config.Key()).VmConfig.VCpus)

	status.RestartInprogress = types.BringDown
	doUpdate(ctx, config, status)
	assert.False(t, lookupDomainConfig(ctx, config.Key()).Activate, "the restart brings the domain down")
	assert.Equal(t, 2, status.RunningConfig.FixedResources.VCpus, "the domain still runs with 2")

	domainRuns(t, ctx, config, false)
	doUpdate(ctx, config, status)
	assert.Equal(t, types.BringUp, status.RestartInprogress)
	assert.Equal(t, 4, status.RunningConfig.FixedResources.VCpus)
	doUpdate(ctx, config, status)
	dc := lookupDomainConfig(ctx, config.Key())
	assert.True(t, dc.Activate)
	assert.Equal(t, 4, dc.VmConfig.VCpus, "the domain comes up with the new settings")
}

// A stopped instance starts with the config it has when it is started again.
func TestAStoppedInstanceStartsWithTheNewConfig(t *testing.T) {
	ctx, config, status := runningTestApp(t)

	config.Activate = false
	doUpdate(ctx, config, status)
	domainRuns(t, ctx, config, false)
	doUpdate(ctx, config, status)
	assert.False(t, status.Activated)

	config.FixedResources.VCpus = 4
	config.Activate = true
	doUpdate(ctx, config, status)
	assert.Equal(t, 4, status.RunningConfig.FixedResources.VCpus)
	assert.Equal(t, 4, lookupDomainConfig(ctx, config.Key()).VmConfig.VCpus)
}

// The memory a VM needs besides its own is worked out again whenever it
// starts: an overhead from the old settings would count the wrong memory as
// used once the domain runs with the new ones.
func TestTheOverheadFollowsTheSettingsAtARestart(t *testing.T) {
	ctx, config, status := runningTestApp(t)
	overheadPerKiB(t, 1)
	ctx.globalConfig.SetGlobalValueBool(types.IgnoreMemoryCheckForApps, false)
	useHostMemory(t, ctx, 1<<20)
	ctx.globalConfig.SetGlobalValueInt(types.EveMemoryLimitInBytes, 1<<30)
	status.MemOverhead = 123 // what the old settings needed

	config.FixedResources.Memory = 2048
	doUpdate(ctx, config, status)
	assert.Equal(t, uint64(123), status.MemOverhead, "kept while the domain runs with the old settings")

	status.RestartInprogress = types.BringDown
	doUpdate(ctx, config, status)
	domainRuns(t, ctx, config, false)
	doUpdate(ctx, config, status)
	assert.Equal(t, 2048, status.RunningConfig.FixedResources.Memory)
	assert.Equal(t, uint64(2048), status.MemOverhead, "worked out for the new settings")
}

// overheadPerKiB stands in for the hypervisor: a VM needs perKiB bytes
// besides its own for every KiB of its memory.
func overheadPerKiB(t *testing.T, perKiB uint64) {
	t.Helper()
	saved := countMemOverhead
	t.Cleanup(func() { countMemOverhead = saved })
	countMemOverhead = func(_ *zedmanagerContext, _ uuid.UUID, _ string,
		fixed types.VmConfig, _ []types.IoAdapter) (uint64, error) {
		return uint64(fixed.Memory) * perKiB, nil
	}
}

// startableTestApp is an app of newActivatableTestContext whose volume is
// ready, with the memory check on, that has not started yet.
func startableTestApp(t *testing.T) (*zedmanagerContext, types.AppInstanceConfig, *types.AppInstanceStatus) {
	t.Helper()
	ctx, config := newActivatableTestContext(t)
	status := lookupAppInstanceStatus(ctx, config.Key())
	status.VolumeRefStatusList[0].ActiveFileLocation = "/persist/vault/volumes/test"
	useVolumeRefStatus(t, ctx, status.VolumeRefStatusList[0])
	overheadPerKiB(t, 0)
	ctx.globalConfig.SetGlobalValueBool(types.IgnoreMemoryCheckForApps, false)
	ctx.globalConfig.SetGlobalValueInt(types.EveMemoryLimitInBytes, 1<<30)
	useHostMemory(t, ctx, 4096)
	config.FixedResources.Memory = 1 << 20 // KiB
	config.FixedResources.VCpus = 2
	useAppConfig(t, ctx, config)
	ctx.subAppInstanceConfig.ProcessChange(pubsub.Change{Operation: pubsub.Restart, Key: "1"})
	return ctx, config, status
}

// An overhead the hypervisor cannot work out with the adapters is estimated
// without them; the app is not held back by it.
func TestAnOverheadWithoutItsAdaptersIsEstimated(t *testing.T) {
	ctx, config, status := startableTestApp(t)
	countMemOverhead = func(_ *zedmanagerContext, _ uuid.UUID, _ string,
		fixed types.VmConfig, adapters []types.IoAdapter) (uint64, error) {
		if len(adapters) > 0 {
			return 0, errors.New("adapter not known")
		}
		return 1234, nil
	}
	fixed := status.RunningConfig.FixedResources
	adapters := []types.IoAdapter{{Type: types.IoUSB, Name: "USB1"}}
	assert.Equal(t, uint64(1234), memOverhead(ctx, config.UUIDandVersion.UUID,
		config.DisplayName, fixed, adapters))

	countMemOverhead = func(*zedmanagerContext, uuid.UUID, string,
		types.VmConfig, []types.IoAdapter) (uint64, error) {
		return 0, errors.New("no hypervisor")
	}
	assert.Zero(t, memOverhead(ctx, config.UUIDandVersion.UUID,
		config.DisplayName, fixed, adapters))
	doUpdate(ctx, config, status)
	assert.True(t, status.ActivateInprogress, "an unknown overhead does not hold the app back")
}

// An app with passthrough adapters waits to start, with a Notice, until the
// adapters of the device are known, and starts once they are.
func TestAnAppWithAdaptersWaitsForTheAdapterList(t *testing.T) {
	ctx, config, status := startableTestApp(t)
	config.IoAdapterList = []types.IoAdapter{{Type: types.IoUSB, Name: "USB1"}}
	useAppConfig(t, ctx, config)
	ctx.subAppInstanceConfig.ProcessChange(pubsub.Change{Operation: pubsub.Restart, Key: "1"})
	ctx.assignableAdapters.Initialized = false
	doUpdate(ctx, config, status)
	assert.False(t, status.ActivateInprogress)
	assert.Equal(t, types.ErrorSeverityNotice, status.Conditions.Memory.ErrorSeverity)
	assert.Contains(t, status.Conditions.Memory.Error, "adapters of the device")

	ctx.assignableAdapters.Initialized = true
	doUpdate(ctx, config, status)
	assert.True(t, status.ActivateInprogress)
	assert.Empty(t, status.Conditions.Memory.Error)
}

// Until the instance starts it runs with nothing, so a change of the config
// is taken at once, and nothing waits for a restart.
func TestTheConfigIsTakenUntilTheStart(t *testing.T) {
	ctx, config, status := startableTestApp(t)
	useHostMemory(t, ctx, 1024+512) // 512 MiB for apps: the app does not fit
	doUpdate(ctx, config, status)
	assert.False(t, status.ActivateInprogress)

	config.FixedResources.VCpus = 4
	config.FixedResources.Memory = 256 << 10
	doUpdate(ctx, config, status)
	assert.Equal(t, 4, status.RunningConfig.FixedResources.VCpus)
	assert.Empty(t, status.Conditions.Pending.Error)
	assert.True(t, status.ActivateInprogress, "fits with its new memory")
	networkFollows(t, ctx, config)
	doUpdate(ctx, config, status)
	if dc := lookupDomainConfig(ctx, config.Key()); assert.NotNil(t, dc) {
		assert.Equal(t, 4, dc.VmConfig.VCpus)
	}
}

// A domain that boots has started: a change waits for a restart.
func TestABootingDomainHasStarted(t *testing.T) {
	ctx, config, status := startableTestApp(t)
	useDomainStatus(t, ctx, types.DomainStatus{
		UUIDandVersion: config.UUIDandVersion,
		State:          types.BOOTING,
	})
	assert.True(t, instanceStarted(ctx, status))
	running := status.RunningConfig
	config.FixedResources.VCpus = 4
	assert.False(t, followPendingConfig(ctx, config, status))
	assert.Equal(t, running, status.RunningConfig)
}

// A restart of an app whose instance never started brings it up at once,
// with the current config: there is no domain to bring down.
func TestARestartWithoutAnInstanceStartsAtOnce(t *testing.T) {
	ctx, config, status := startableTestApp(t)
	useHostMemory(t, ctx, 1024+512)
	doUpdate(ctx, config, status)
	assert.False(t, status.ActivateInprogress, "does not fit")

	status.RestartInprogress = types.BringDown
	config.FixedResources.Memory = 256 << 10
	doUpdate(ctx, config, status)
	assert.NotEqual(t, types.BringDown, status.RestartInprogress)
	assert.Equal(t, 256<<10, status.RunningConfig.FixedResources.Memory)
}

// Stopping an app whose instance never started, here one waiting for its
// network, is done at once: there is no domain to wait for, and the memory
// it was given is free for the others.
func TestStoppingAnAppThatNeverStartedIsImmediate(t *testing.T) {
	ctx, config, status := startableTestApp(t)
	doUpdate(ctx, config, status)
	assert.True(t, status.ActivateInprogress)
	assert.False(t, instanceStarted(ctx, status))

	config.Activate = false
	ctx.checkFreedResources = false
	doUpdate(ctx, config, status)
	assert.False(t, status.ActivateInprogress)
	assert.False(t, status.Activated)
	assert.True(t, ctx.checkFreedResources)
}

// The installed volumes change only with a purge, which recreates them.
func TestVolumesChangeOnlyWithAPurge(t *testing.T) {
	ctx, config, status := runningTestApp(t)
	installed := status.RunningConfig.Volumes

	changed := config
	changed.VolumeRefConfigList = append([]types.VolumeRefConfig{}, config.VolumeRefConfigList...)
	changed.VolumeRefConfigList[0].GenerationCounter++
	status.RestartInprogress = types.BringDown
	doUpdate(ctx, changed, status)
	domainRuns(t, ctx, changed, false)
	doUpdate(ctx, changed, status)
	assert.Equal(t, installed, status.RunningConfig.Volumes, "a restart does not install volumes")
	doUpdate(ctx, changed, status)
	if dc := lookupDomainConfig(ctx, config.Key()); assert.NotNil(t, dc) &&
		assert.Len(t, dc.DiskConfigList, 1) {
		assert.Equal(t, status.VolumeRefStatusList[0].VolumeKey(), dc.DiskConfigList[0].VolumeKey,
			"the domain comes up with the disks it had")
	}

	purgeCmdDone(ctx, changed, status)
	assert.Equal(t, changed.VolumeRefConfigList, status.RunningConfig.Volumes)
}

// zedrouter applies a change of ACLs at once, so the adapters zedrouter is
// given carry the current ACLs while any other change of an adapter waits for
// a restart.
func TestACLsApplyAtOnce(t *testing.T) {
	running := []types.AppNetAdapterConfig{
		{Name: "eth0", IntfOrder: 1},
		{Name: "eth1", IntfOrder: 2},
	}
	configured := []types.AppNetAdapterConfig{
		{Name: "eth0", IntfOrder: 1, ACLs: []types.ACE{{RuleID: 1}}},
		{Name: "eth1", IntfOrder: 2, AppMacAddr: []byte{2, 0, 0, 0, 0, 1}, ACLs: []types.ACE{{RuleID: 2}}},
		{Name: "eth2", IntfOrder: 3},
	}

	adapters := runningAdapters(running, configured)
	if assert.Len(t, adapters, 2, "an added adapter waits for a restart") {
		assert.Equal(t, configured[0].ACLs, adapters[0].ACLs)
		assert.Empty(t, adapters[1].ACLs, "the adapter changed otherwise: all of it waits")
		assert.Empty(t, adapters[1].AppMacAddr)
	}
	assert.Empty(t, running[0].ACLs, "the running config is not changed")
}

// The pending config is published for debugging next to the status, and goes
// with it.
func TestThePendingConfigIsPublishedWithTheApp(t *testing.T) {
	ctx, config, status := runningTestApp(t)

	config.FixedResources.VCpus = 4
	doUpdate(ctx, config, status)
	item, err := ctx.pubAppInstancePendingConfig.Get(config.Key())
	if assert.NoError(t, err) {
		assert.Equal(t, 4, item.(types.AppInstancePendingConfig).FixedResources.VCpus)
	}

	publishAppInstanceStatus(ctx, status)
	unpublishAppInstanceStatus(ctx, status)
	_, err = ctx.pubAppInstancePendingConfig.Get(config.Key())
	assert.Error(t, err)
}

// useHostMemory makes the device report totalMB of memory.
func useHostMemory(t *testing.T, ctx *zedmanagerContext, totalMB uint64) {
	t.Helper()
	ps := pubsub.New(pubsub.NewMemoryDriver(), logrus.StandardLogger(), log)
	pub, err := ps.NewPublication(pubsub.PublicationOptions{
		AgentName: "domainmgr",
		TopicType: types.HostMemory{},
	})
	assert.NoError(t, err)
	assert.NoError(t, pub.Publish("global", types.HostMemory{TotalMemoryMB: totalMB}))
	ctx.subHostMemory, err = ps.NewSubscription(pubsub.SubscriptionOptions{
		AgentName:   "domainmgr",
		MyAgentName: agentName,
		TopicImpl:   types.HostMemory{},
		Persistent:  true,
	})
	assert.NoError(t, err)
	assert.NoError(t, ctx.subHostMemory.Activate())
}

// A start with less memory than the instance was counted at wakes the apps
// that wait for memory; an overhead that changed alone is a change too.
func TestAStartWithLessMemoryWakesTheWaitingApps(t *testing.T) {
	ctx, config, status := startableTestApp(t)
	overheadPerKiB(t, 1)
	assert.True(t, startInstance(ctx, config, status))
	assert.Equal(t, uint64(config.FixedResources.Memory), status.MemOverhead)

	ctx.checkFreedResources = false
	assert.False(t, startInstance(ctx, config, status))
	overheadPerKiB(t, 2)
	assert.True(t, startInstance(ctx, config, status), "the overhead changed")
	assert.False(t, ctx.checkFreedResources, "needs more")

	config.FixedResources.Memory /= 2
	assert.True(t, startInstance(ctx, config, status))
	assert.True(t, ctx.checkFreedResources)
}

// A restart that has brought the domain down starts the instance anew until
// zedmanager asks domainmgr to run it again.
func TestARestartComesUpAsAStart(t *testing.T) {
	ctx, config, status := runningTestApp(t)
	assert.False(t, restartComesUp(ctx, status))
	status.RestartInprogress = types.BringUp
	if dc := lookupDomainConfig(ctx, config.Key()); assert.NotNil(t, dc) {
		dc.Activate = false
		publishDomainConfig(ctx, dc)
		assert.True(t, restartComesUp(ctx, status))
		dc.Activate = true
		publishDomainConfig(ctx, dc)
		assert.False(t, restartComesUp(ctx, status))
	}
	unpublishDomainConfig(ctx, config.Key())
	assert.True(t, restartComesUp(ctx, status))
}

// An app that has to wait gives back the memory it was counted at, and the
// apps waiting for memory try again.
func TestWaitingToStartGivesBackTheMemory(t *testing.T) {
	ctx, config := newActivatableTestContext(t)
	status := lookupAppInstanceStatus(ctx, config.Key())
	status.ActivateInprogress = true
	ctx.checkFreedResources = false
	waitToStart(ctx, status, types.ErrorDescription{
		Error: "waits", ErrorSeverity: types.ErrorSeverityNotice})
	assert.False(t, status.ActivateInprogress)
	assert.True(t, ctx.checkFreedResources)
	assert.Equal(t, "waits", status.Conditions.Memory.Error)
}
