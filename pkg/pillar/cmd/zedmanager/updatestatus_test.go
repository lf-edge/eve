// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package zedmanager

import (
	"testing"

	"github.com/lf-edge/eve/pkg/pillar/base"
	"github.com/lf-edge/eve/pkg/pillar/pubsub"
	"github.com/lf-edge/eve/pkg/pillar/types"
	uuid "github.com/satori/go.uuid"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
)

// newDoInstallTestContext builds a zedmanagerContext wired up with just
// enough pub/sub plumbing for doInstall: an (empty) DomainConfig
// publication - no domain owns any volume - zedmanager's own outgoing
// VolumeRefConfig publication, and a VolumeRefStatus subscription seeded
// with whatever volumemgr is pretending to have live status for.
func newDoInstallTestContext(t *testing.T, liveVolumeRefStatus []types.VolumeRefStatus) *zedmanagerContext {
	t.Helper()
	logger := logrus.StandardLogger()
	log = base.NewSourceLogObject(logger, agentName, 0)
	ps := pubsub.New(pubsub.NewMemoryDriver(), logger, log)

	pubDomainConfig, err := ps.NewPublication(pubsub.PublicationOptions{
		AgentName: agentName,
		TopicType: types.DomainConfig{},
	})
	assert.NoError(t, err)

	pubVolumeRefConfig, err := ps.NewPublication(pubsub.PublicationOptions{
		AgentName: agentName,
		TopicType: types.VolumeRefConfig{},
	})
	assert.NoError(t, err)

	volumemgrPub, err := ps.NewPublication(pubsub.PublicationOptions{
		AgentName: "volumemgr",
		TopicType: types.VolumeRefStatus{},
	})
	assert.NoError(t, err)
	for _, vrs := range liveVolumeRefStatus {
		assert.NoError(t, volumemgrPub.Publish(vrs.Key(), vrs))
	}

	subVolumeRefStatus, err := ps.NewSubscription(pubsub.SubscriptionOptions{
		AgentName:   "volumemgr",
		MyAgentName: agentName,
		TopicImpl:   types.VolumeRefStatus{},
		Persistent:  true,
	})
	assert.NoError(t, err)
	assert.NoError(t, subVolumeRefStatus.Activate())

	return &zedmanagerContext{
		pubDomainConfig:    pubDomainConfig,
		pubVolumeRefConfig: pubVolumeRefConfig,
		subVolumeRefStatus: subVolumeRefStatus,
	}
}

// TestDoInstallDropsStaleVolumeRefWithNoLiveStatus is the regression test
// for the reboot-purge wedge: a VolumeRefStatus entry that the current
// AppInstanceConfig no longer wants, and that volumemgr has no live status
// for at all (never republished this boot, or already deleted), must be
// dropped immediately instead of parked on PendingAdd waiting for a delete
// event that can never arrive - which previously left doInstall returning
// early forever, never even requesting the newly desired volume.
func TestDoInstallDropsStaleVolumeRefWithNoLiveStatus(t *testing.T) {
	appUUID := uuid.Must(uuid.FromString("11111111-1111-1111-1111-111111111111"))
	staleVolumeID := uuid.Must(uuid.FromString("22222222-2222-2222-2222-222222222222"))
	newVolumeID := uuid.Must(uuid.FromString("33333333-3333-3333-3333-333333333333"))

	// volumemgr has nothing live for the stale volume at all.
	ctx := newDoInstallTestContext(t, nil)

	// zedmanager itself still has a live VolumeRefConfig request out for the
	// stale volume (as it would across a reboot, if that publication is what
	// survived while volumemgr's own side did not) - doInstall must still
	// unpublish it, even though it drops the status entry immediately.
	staleVrc := types.VolumeRefConfig{VolumeID: staleVolumeID, AppUUID: appUUID, VerifyOnly: true}
	assert.NoError(t, ctx.pubVolumeRefConfig.Publish(staleVrc.Key(), staleVrc))

	config := types.AppInstanceConfig{
		UUIDandVersion: types.UUIDandVersion{UUID: appUUID, Version: "1"},
		VolumeRefConfigList: []types.VolumeRefConfig{
			{VolumeID: newVolumeID, AppUUID: appUUID, VerifyOnly: true},
		},
	}
	status := &types.AppInstanceStatus{
		UUIDandVersion:  config.UUIDandVersion,
		PurgeInprogress: types.DownloadAndVerify,
		VolumeRefStatusList: []types.VolumeRefStatus{
			{
				VolumeID:   staleVolumeID,
				AppUUID:    appUUID,
				State:      types.LOADED,
				PendingAdd: false,
				VerifyOnly: true,
			},
		},
	}

	doInstall(ctx, config, status)

	for _, vrs := range status.VolumeRefStatusList {
		assert.NotEqual(t, staleVolumeID, vrs.VolumeID,
			"stale VolumeRefStatus must be dropped once volumemgr has no live status for it")
	}
	if assert.Len(t, status.VolumeRefStatusList, 1) {
		assert.Equal(t, newVolumeID, status.VolumeRefStatusList[0].VolumeID)
	}
	staleVrcAfter, _ := ctx.pubVolumeRefConfig.Get(staleVrc.Key())
	assert.Nil(t, staleVrcAfter,
		"the stale VolumeRefConfig request to volumemgr must still be unpublished")
}

// TestDoInstallWaitsForStaleVolumeRefWithLiveStatus pins the other half of
// the same invariant: if volumemgr still has a live VolumeRefStatus for the
// stale ref, doInstall must not drop it out from under an in-flight async
// removal - it should mark it PendingAdd and wait for volumemgr's delete,
// exactly as before this fix.
func TestDoInstallWaitsForStaleVolumeRefWithLiveStatus(t *testing.T) {
	appUUID := uuid.Must(uuid.FromString("11111111-1111-1111-1111-111111111111"))
	staleVolumeID := uuid.Must(uuid.FromString("22222222-2222-2222-2222-222222222222"))
	newVolumeID := uuid.Must(uuid.FromString("33333333-3333-3333-3333-333333333333"))

	staleVrs := types.VolumeRefStatus{
		VolumeID:   staleVolumeID,
		AppUUID:    appUUID,
		State:      types.LOADED,
		PendingAdd: false,
		VerifyOnly: true,
	}
	// volumemgr still reports this volume as live.
	ctx := newDoInstallTestContext(t, []types.VolumeRefStatus{staleVrs})

	config := types.AppInstanceConfig{
		UUIDandVersion: types.UUIDandVersion{UUID: appUUID, Version: "1"},
		VolumeRefConfigList: []types.VolumeRefConfig{
			{VolumeID: newVolumeID, AppUUID: appUUID, VerifyOnly: true},
		},
	}
	status := &types.AppInstanceStatus{
		UUIDandVersion:      config.UUIDandVersion,
		PurgeInprogress:     types.DownloadAndVerify,
		VolumeRefStatusList: []types.VolumeRefStatus{staleVrs},
	}

	doInstall(ctx, config, status)

	if assert.Len(t, status.VolumeRefStatusList, 1) {
		assert.Equal(t, staleVolumeID, status.VolumeRefStatusList[0].VolumeID)
		assert.True(t, status.VolumeRefStatusList[0].PendingAdd,
			"must be marked pending removal while waiting for volumemgr's delete")
	}
}

// newBringDownTestContext has what bringing an app down publishes and reads:
// the domain and the app network, with nothing in them.
func newBringDownTestContext(t *testing.T) *zedmanagerContext {
	t.Helper()
	logger := logrus.StandardLogger()
	log = base.NewSourceLogObject(logger, agentName, 0)
	ps := pubsub.New(pubsub.NewMemoryDriver(), logger, log)

	newPub := func(agent string, topic interface{}) pubsub.Publication {
		pub, err := ps.NewPublication(pubsub.PublicationOptions{
			AgentName: agent,
			TopicType: topic,
		})
		assert.NoError(t, err)
		return pub
	}
	// Persistent makes Activate fill the subscription synchronously.
	newSub := func(agent string, topic interface{}) pubsub.Subscription {
		sub, err := ps.NewSubscription(pubsub.SubscriptionOptions{
			AgentName:   agent,
			MyAgentName: agentName,
			TopicImpl:   topic,
			Persistent:  true,
		})
		assert.NoError(t, err)
		assert.NoError(t, sub.Activate())
		return sub
	}
	newPub("domainmgr", types.DomainStatus{})
	newPub("zedrouter", types.AppNetworkStatus{})

	return &zedmanagerContext{
		pubDomainConfig:     newPub(agentName, types.DomainConfig{}),
		pubAppNetworkConfig: newPub(agentName, types.AppNetworkConfig{}),
		subDomainStatus:     newSub("domainmgr", types.DomainStatus{}),
		subAppNetworkStatus: newSub("zedrouter", types.AppNetworkStatus{}),
	}
}

// Once a purge has brought the app down, it must be published as HALTED: what
// follows may wait for a long time, or leave the app stopped for good.
func TestPurgeReportsHaltedOnceDown(t *testing.T) {
	ctx := newBringDownTestContext(t)
	ps := pubsub.New(pubsub.NewMemoryDriver(), logrus.StandardLogger(), log)
	var err error
	ctx.pubAppInstanceStatus, err = ps.NewPublication(pubsub.PublicationOptions{
		AgentName: agentName,
		TopicType: types.AppInstanceStatus{},
	})
	assert.NoError(t, err)
	// The app has no config, so it is removed once it is down.
	recorder := &statusRecorder{Publication: ctx.pubAppInstanceStatus}
	ctx.pubAppInstanceStatus = recorder
	newConfigSub := func(agent string) pubsub.Subscription {
		sub, err := ps.NewSubscription(pubsub.SubscriptionOptions{
			AgentName:   agent,
			MyAgentName: agentName,
			TopicImpl:   types.AppInstanceConfig{},
			Persistent:  true,
		})
		assert.NoError(t, err)
		assert.NoError(t, sub.Activate())
		return sub
	}
	ctx.subAppInstanceConfig = newConfigSub("zedagent")
	ctx.subLocalAppInstanceConfig = newConfigSub(agentName)
	snap := newSnapshotWaitTestContext(t, nil, nil)
	ctx.pubVolumesSnapConfig = snap.pubVolumesSnapConfig
	ctx.subVolumesSnapStatus = snap.subVolumesSnapStatus
	ctx.snapshotsRestored = true

	status := &types.AppInstanceStatus{
		UUIDandVersion: types.UUIDandVersion{
			UUID:    uuid.Must(uuid.FromString("11111111-1111-1111-1111-111111111111")),
			Version: "1",
		},
		State:           types.HALTING,
		PurgeInprogress: types.BringDown,
	}
	removeAIStatus(ctx, status)

	if assert.NotEmpty(t, recorder.published) {
		published := recorder.published[0]
		assert.Equal(t, types.RecreateVolumes, published.PurgeInprogress)
		assert.Equal(t, types.HALTED, published.State)
	}
}

// statusRecorder keeps what is published, as a removed app leaves nothing.
type statusRecorder struct {
	pubsub.Publication
	published []types.AppInstanceStatus
}

func (r *statusRecorder) Publish(key string, item interface{}) error {
	r.published = append(r.published, item.(types.AppInstanceStatus))
	return r.Publication.Publish(key, item)
}
