// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package zedmanager

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	zconfig "github.com/lf-edge/eve-api/go/config"
	"github.com/lf-edge/eve/pkg/pillar/layers"
	"github.com/lf-edge/eve/pkg/pillar/pubsub"
	"github.com/lf-edge/eve/pkg/pillar/types"
	uuid "github.com/satori/go.uuid"
	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
)

// useLocalAppConfig makes config the one that zedmanager has put in place of
// the config of the controller.
func useLocalAppConfig(t *testing.T, ctx *zedmanagerContext, config types.AppInstanceConfig) {
	t.Helper()
	ps := pubsub.New(pubsub.NewMemoryDriver(), logrus.StandardLogger(), log)
	pub, err := ps.NewPublication(pubsub.PublicationOptions{
		AgentName: agentName,
		TopicType: types.AppInstanceConfig{},
	})
	assert.NoError(t, err)
	assert.NoError(t, pub.Publish(config.Key(), config))
	ctx.subLocalAppInstanceConfig, err = ps.NewSubscription(pubsub.SubscriptionOptions{
		AgentName:   agentName,
		MyAgentName: agentName,
		TopicImpl:   types.AppInstanceConfig{},
		Persistent:  true,
	})
	assert.NoError(t, err)
	assert.NoError(t, ctx.subLocalAppInstanceConfig.Activate())
}

// keepAppConfigsInMemory makes the app configs of snapshots go to the map
// that it returns, and not to /persist.
func keepAppConfigsInMemory(t *testing.T) map[string]types.AppInstanceConfig {
	t.Helper()
	saved := map[string]types.AppInstanceConfig{}
	savedLoad, savedSave := loadSnapshotAppConfig, saveSnapshotAppConfig
	t.Cleanup(func() { loadSnapshotAppConfig, saveSnapshotAppConfig = savedLoad, savedSave })
	loadSnapshotAppConfig = func(snapshotID string) *types.AppInstanceConfig {
		if config, ok := saved[snapshotID]; ok {
			return &config
		}
		return nil
	}
	saveSnapshotAppConfig = func(config types.AppInstanceConfig, snapshotID string) error {
		saved[snapshotID] = config
		return nil
	}
	return saved
}

// appWithWantedSnapshot is the app of the rollback tests, running, with a
// config that lists one more snapshot, "new", which volumemgr knows nothing
// of. Its volume is created and no update of EVE is on trial.
func appWithWantedSnapshot(t *testing.T, snapshotType types.SnapshotType) (*zedmanagerContext,
	types.AppInstanceConfig, *types.AppInstanceStatus) {
	t.Helper()
	ctx, config := runningTestApp(t)
	ctx.updateTestOver = true
	config.Snapshot.Snapshots = append(config.Snapshot.Snapshots, snapshotDesc("new", snapshotType))
	useAppConfig(t, ctx, config)
	useLocalAppConfig(t, ctx, config)
	status := lookupAppInstanceStatus(ctx, config.Key())
	status.VolumeRefStatusList[0].ContentFormat = zconfig.Format_QCOW2
	useVolumeRefStatus(t, ctx, status.VolumeRefStatusList...)
	return ctx, config, status
}

// withLayers gives the volume of the app a file with a layer directory,
// which is what QEMU needs to take a snapshot while the app runs.
func withLayers(t *testing.T, status *types.AppInstanceStatus) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "volumes")
	assert.NoError(t, os.Mkdir(dir, 0700))
	file := filepath.Join(dir, "a#0.qcow2")
	assert.NoError(t, os.WriteFile(file, nil, 0600))
	assert.NoError(t, layers.Ensure(file))
	status.VolumeRefStatusList[0].ActiveFileLocation = file
}

// A snapshot that the config lists and that volumemgr knows nothing of is
// wanted. Whether it is asked for now follows from its type and from the
// state of the app alone, so it is found again in every pass and after a
// reboot.
func TestWhenASnapshotIsTaken(t *testing.T) {
	t.Run("at once of an app that is down", func(t *testing.T) {
		saved := keepAppConfigsInMemory(t)
		ctx, config, status := appWithWantedSnapshot(t, types.SnapshotTypeImmediate)

		assert.True(t, takeSnapshots(ctx, config, status, true))

		assert.Equal(t, &types.VolumesSnapshotConfig{
			SnapshotID:    "new",
			AppUUID:       config.UUIDandVersion.UUID,
			VolumeIDs:     []uuid.UUID{config.VolumeRefConfigList[0].VolumeID},
			SnapshotType:  types.SnapshotTypeImmediate,
			ConfigVersion: config.UUIDandVersion,
		}, snapshotConfig(ctx, "new"))
		assert.Equal(t, config, saved["new"], "a rollback needs the config of the app")
		assert.False(t, takeSnapshots(ctx, config, status, true), "it is asked for once")
	})
	t.Run("at once of an app that runs, if QEMU can do it", func(t *testing.T) {
		keepAppConfigsInMemory(t)
		ctx, config, status := appWithWantedSnapshot(t, types.SnapshotTypeImmediate)
		withLayers(t, status)

		assert.True(t, takeSnapshots(ctx, config, status, false))
		assert.NotNil(t, snapshotConfig(ctx, "new"))
		assert.Equal(t, types.NotInprogress, status.PurgeInprogress)
	})
	t.Run("once the app is brought down for it, if QEMU cannot", func(t *testing.T) {
		keepAppConfigsInMemory(t)
		ctx, config, status := appWithWantedSnapshot(t, types.SnapshotTypeImmediate)

		assert.False(t, takeSnapshots(ctx, config, status, false))
		assert.Nil(t, snapshotConfig(ctx, "new"))
		assert.Equal(t, types.DownloadAndVerify, status.PurgeInprogress, "the app is brought down as for a purge")
		assert.Equal(t, types.DownloadAndVerify, lookupAppInstanceStatus(ctx, config.Key()).PurgeInprogress)

		status.PurgeInprogress = types.BringDown
		assert.False(t, takeSnapshots(ctx, config, status, false), "the domain is not down yet")
		assert.Equal(t, types.BringDown, status.PurgeInprogress)
		assert.True(t, takeSnapshots(ctx, config, status, true))
	})
	// volumemgr fails such a snapshot and tells why. Stopping the app for
	// that would be for nothing.
	t.Run("at once and without a stop, if a volume cannot have a snapshot", func(t *testing.T) {
		keepAppConfigsInMemory(t)
		ctx, config, status := appWithWantedSnapshot(t, types.SnapshotTypeImmediate)
		savedType := persistType
		t.Cleanup(func() { persistType = savedType })
		persistType = func() types.PersistType { return types.PersistExt4 }
		for _, format := range []zconfig.Format{zconfig.Format_VMDK, zconfig.Format_ISO, zconfig.Format_CONTAINER} {
			status.VolumeRefStatusList[0].ContentFormat = format
			assert.False(t, snapshotPossible(status), format.String())
		}
		status.VolumeRefStatusList[0].ContentFormat = zconfig.Format_VMDK

		// On ZFS it is a zvol, which can have one, with the app down.
		persistType = func() types.PersistType { return types.PersistZFS }
		assert.True(t, snapshotPossible(status))
		status.VolumeRefStatusList[0].ContentFormat = zconfig.Format_ISO
		assert.False(t, snapshotPossible(status), "an ISO image is a file there as well")

		assert.True(t, takeSnapshots(ctx, config, status, false))
		assert.NotNil(t, snapshotConfig(ctx, "new"))
		assert.Equal(t, types.NotInprogress, status.PurgeInprogress, "the app is not brought down")
	})
	t.Run("with a restart that is under way, and not right before it", func(t *testing.T) {
		keepAppConfigsInMemory(t)
		ctx, config, status := appWithWantedSnapshot(t, types.SnapshotTypeImmediate)
		withLayers(t, status)
		status.RestartInprogress = types.BringDown

		assert.False(t, takeSnapshots(ctx, config, status, false))
		assert.Equal(t, types.NotInprogress, status.PurgeInprogress, "the restart brings the app down")
		assert.True(t, takeSnapshots(ctx, config, status, true))
	})
	t.Run("of an update of the app only when the app is down", func(t *testing.T) {
		keepAppConfigsInMemory(t)
		ctx, config, status := appWithWantedSnapshot(t, types.SnapshotTypeAppUpdate)
		withLayers(t, status)

		assert.False(t, takeSnapshots(ctx, config, status, false))
		assert.Equal(t, types.NotInprogress, status.PurgeInprogress, "the update brings the app down")
		assert.True(t, takeSnapshots(ctx, config, status, true))
		assert.Equal(t, types.SnapshotTypeAppUpdate, snapshotConfig(ctx, "new").SnapshotType)
	})
	t.Run("not while an update of EVE is on trial", func(t *testing.T) {
		keepAppConfigsInMemory(t)
		ctx, config, status := appWithWantedSnapshot(t, types.SnapshotTypeImmediate)
		ctx.updateTestOver = false

		assert.False(t, takeSnapshots(ctx, config, status, true))
		assert.False(t, takeSnapshots(ctx, config, status, false))
		assert.Nil(t, snapshotConfig(ctx, "new"))
		assert.Equal(t, types.NotInprogress, status.PurgeInprogress, "and the app is not brought down for it")
	})
	t.Run("not before volumemgr has created its volumes", func(t *testing.T) {
		keepAppConfigsInMemory(t)
		ctx, config, status := appWithWantedSnapshot(t, types.SnapshotTypeImmediate)
		volume := status.VolumeRefStatusList[0]

		useVolumeRefStatus(t, ctx)
		assert.False(t, takeSnapshots(ctx, config, status, true), "volumemgr has not answered for the volume")
		volume.State = types.DOWNLOADING
		useVolumeRefStatus(t, ctx, volume)
		assert.False(t, takeSnapshots(ctx, config, status, true))
		assert.Nil(t, snapshotConfig(ctx, "new"))

		// volumemgr tells with the snapshot what is wrong with the volume.
		useVolumeRefStatus(t, ctx, unusableVolume(&types.AppInstanceStatus{
			VolumeRefStatusList: []types.VolumeRefStatus{volume}}))
		assert.True(t, takeSnapshots(ctx, config, status, true))
	})
	t.Run("of the volumes and with the version of the config that was kept for it", func(t *testing.T) {
		saved := keepAppConfigsInMemory(t)
		ctx, config, status := appWithWantedSnapshot(t, types.SnapshotTypeAppUpdate)
		before := config
		before.UUIDandVersion.Version = "1"
		saved["new"] = before
		// The update replaces the volume. The one from before it is still
		// there when the app is down.
		replaced := uuid.Must(uuid.FromString("33333333-3333-3333-3333-333333333333"))
		config.VolumeRefConfigList = []types.VolumeRefConfig{{VolumeID: replaced, AppUUID: config.UUIDandVersion.UUID}}

		assert.True(t, takeSnapshots(ctx, config, status, true))
		request := snapshotConfig(ctx, "new")
		assert.Equal(t, []uuid.UUID{before.VolumeRefConfigList[0].VolumeID}, request.VolumeIDs)
		assert.Equal(t, before.UUIDandVersion, request.ConfigVersion)
		assert.Equal(t, before, saved["new"])
	})
	t.Run("of a volume that is gone, so that volumemgr tells", func(t *testing.T) {
		saved := keepAppConfigsInMemory(t)
		ctx, config, status := appWithWantedSnapshot(t, types.SnapshotTypeAppUpdate)
		saved["new"] = config
		useVolumeRefStatus(t, ctx)
		config.VolumeRefConfigList = nil

		assert.True(t, takeSnapshots(ctx, config, status, true))
	})
	t.Run("not if the config of the app cannot be kept for it", func(t *testing.T) {
		saved := keepAppConfigsInMemory(t)
		ctx, config, status := appWithWantedSnapshot(t, types.SnapshotTypeImmediate)
		save := saveSnapshotAppConfig
		saveSnapshotAppConfig = func(types.AppInstanceConfig, string) error { return errors.New("disk full") }

		assert.False(t, takeSnapshots(ctx, config, status, true))
		assert.Nil(t, snapshotConfig(ctx, "new"), "a rollback to it could not restore the app")
		assert.Contains(t, status.Error, "disk full")
		assert.Contains(t, status.Error, "new")

		assert.False(t, takeSnapshots(ctx, config, status, false))
		assert.Equal(t, types.NotInprogress, status.PurgeInprogress,
			"the app is not brought down for a snapshot that cannot be taken")

		// What comes after it in a pass must leave the warning.
		config.Activate = false
		doUpdate(ctx, config, status)
		assert.Contains(t, status.Error, "disk full")

		saveSnapshotAppConfig = save
		assert.True(t, takeSnapshots(ctx, config, status, true))
		assert.Empty(t, status.Error)
		assert.Contains(t, saved, "new")
	})
	t.Run("and another error of the app is not lost for that", func(t *testing.T) {
		keepAppConfigsInMemory(t)
		ctx, config, status := appWithWantedSnapshot(t, types.SnapshotTypeImmediate)
		saveSnapshotAppConfig = func(types.AppInstanceConfig, string) error { return errors.New("disk full") }
		status.SetErrorWithSource("no memory", types.AppInstanceConfig{}, time.Now())

		assert.False(t, takeSnapshots(ctx, config, status, true))
		assert.Equal(t, "no memory", status.Error)
	})
}

// The volumes and the config that a snapshot keeps are those from before the
// change that lists it. They are saved with the snapshot at once: what asks
// for the snapshot later has only the config of then.
func TestSnapshotKeepsTheConfigFromBeforeTheChangeThatListsIt(t *testing.T) {
	saved := keepAppConfigsInMemory(t)
	oldConfig, config := snapshotTestConfig(2, "s1"), snapshotTestConfig(2, "s1", "s2")
	oldConfig.UUIDandVersion.Version = "1"

	keepConfigForNewSnapshots(oldConfig, config)
	assert.Equal(t, oldConfig, saved["s2"])
	assert.NotContains(t, saved, "s1", "it was listed before")

	later := snapshotTestConfig(2, "s2")
	later.UUIDandVersion.Version = "3"
	keepConfigForNewSnapshots(snapshotTestConfig(2), later)
	assert.Equal(t, oldConfig, saved["s2"], "a config that is kept stays")
}

// A restart for an update of the app has the domain down for a moment. The
// snapshot is asked for then, and the app stays down until volumemgr has it.
func TestSnapshotIsTakenWhileARestartHasTheAppDown(t *testing.T) {
	keepAppConfigsInMemory(t)
	ctx, config, status := appWithWantedSnapshot(t, types.SnapshotTypeAppUpdate)
	status.RestartInprogress = types.BringDown
	publishDomainConfig(ctx, &types.DomainConfig{UUIDandVersion: status.UUIDandVersion})
	useDomainStatus(t, ctx, types.DomainStatus{UUIDandVersion: status.UUIDandVersion, State: types.HALTED})

	assert.True(t, doUpdate(ctx, config, status))

	assert.NotNil(t, snapshotConfig(ctx, "new"))
	assert.Equal(t, types.BringDown, status.RestartInprogress)
	assert.False(t, lookupDomainConfig(ctx, config.Key()).Activate)

	// Kubernetes scheduling the app here does not start it either.
	publishAppInstanceStatus(ctx, status)
	activateAIStatusUUID(ctx, config.Key())
	assert.Equal(t, types.BringDown, lookupAppInstanceStatus(ctx, config.Key()).RestartInprogress)
	assert.False(t, lookupDomainConfig(ctx, config.Key()).Activate)
}

// A purge replaces the volumes once the app is down. The snapshot is asked
// for before that.
func TestSnapshotIsTakenWhileAPurgeHasTheAppDown(t *testing.T) {
	keepAppConfigsInMemory(t)
	ctx, config, status := appWithWantedSnapshot(t, types.SnapshotTypeAppUpdate)
	status.PurgeInprogress = types.BringDown
	publishDomainConfig(ctx, &types.DomainConfig{UUIDandVersion: status.UUIDandVersion})
	useDomainStatus(t, ctx, types.DomainStatus{UUIDandVersion: status.UUIDandVersion, State: types.HALTED})

	removeAIStatus(ctx, status)

	assert.NotNil(t, snapshotConfig(ctx, "new"))
	assert.Equal(t, types.BringDown, status.PurgeInprogress, "the purge waits for the snapshot")
	assert.Len(t, config.VolumeRefConfigList, 1)
}

// No snapshot is taken while an update of EVE is on trial: the EVE that the
// device falls back to may not know what to do with it. A restart or a purge
// of an app that a snapshot is wanted of waits with it: it would change what
// the snapshot is to keep. Nothing else waits.
func TestUpdateTestHoldsWhatASnapshotHasToComeBefore(t *testing.T) {
	t.Run("which is what brings the app down", func(t *testing.T) {
		ctx, config, _ := appWithWantedSnapshot(t, types.SnapshotTypeAppUpdate)
		assert.False(t, snapshotWaitsForUpdateTest(ctx, config))
		ctx.updateTestOver = false
		assert.True(t, snapshotWaitsForUpdateTest(ctx, config))
		config.Snapshot.Snapshots = config.Snapshot.Snapshots[:1]
		assert.False(t, snapshotWaitsForUpdateTest(ctx, config), "no snapshot is wanted")
	})
	t.Run("a purge", func(t *testing.T) {
		keepAppConfigsInMemory(t)
		ctx, config, status := appWithWantedSnapshot(t, types.SnapshotTypeAppUpdate)
		ctx.updateTestOver = false
		status.PurgeInprogress = types.DownloadAndVerify
		publishDomainConfig(ctx, &types.DomainConfig{UUIDandVersion: status.UUIDandVersion, Activate: true})
		useDomainStatus(t, ctx, types.DomainStatus{
			UUIDandVersion: status.UUIDandVersion, State: types.RUNNING, Activated: true})

		doUpdate(ctx, config, status)
		assert.Equal(t, types.DownloadAndVerify, status.PurgeInprogress)
		assert.True(t, lookupDomainConfig(ctx, config.Key()).Activate)

		ctx.updateTestOver = true
		doUpdate(ctx, config, status)
		assert.Equal(t, types.BringDown, status.PurgeInprogress)
	})
	t.Run("until nodeagent tells that the trial is over", func(t *testing.T) {
		keepAppConfigsInMemory(t)
		ctx, config, status := appWithWantedSnapshot(t, types.SnapshotTypeImmediate)
		ctx.updateTestOver = false
		config.Activate = false
		useAppConfig(t, ctx, config)
		useLocalAppConfig(t, ctx, config)
		status.Activated = false
		publishAppInstanceStatus(ctx, status)

		handleNodeAgentStatusModify(ctx, "nodeagent", types.NodeAgentStatus{UpdateInprogress: true}, nil)
		updateAIStatusUUID(ctx, config.Key())
		assert.Nil(t, snapshotConfig(ctx, "new"))

		handleNodeAgentStatusModify(ctx, "nodeagent", types.NodeAgentStatus{}, nil)
		assert.NotNil(t, snapshotConfig(ctx, "new"), "every app is looked at again")
	})
}

// A restart waits like a purge. The app runs on, and a stop of the app does
// not wait: it is not what the snapshot has to come before.
func TestUpdateTestHoldsARestart(t *testing.T) {
	keepAppConfigsInMemory(t)
	ctx, config, status := appWithWantedSnapshot(t, types.SnapshotTypeAppUpdate)
	ctx.updateTestOver = false
	ctx.globalConfig = types.DefaultConfigItemValueMap()
	// The config of a domain needs the file of the volume.
	withLayers(t, status)
	status.RestartInprogress = types.BringDown
	publishDomainConfig(ctx, &types.DomainConfig{UUIDandVersion: status.UUIDandVersion, Activate: true})
	useDomainStatus(t, ctx, types.DomainStatus{
		UUIDandVersion: status.UUIDandVersion, State: types.RUNNING, Activated: true})
	ps := pubsub.New(pubsub.NewMemoryDriver(), logrus.StandardLogger(), log)
	pub, err := ps.NewPublication(pubsub.PublicationOptions{
		AgentName: "zedrouter",
		TopicType: types.AppNetworkStatus{},
	})
	assert.NoError(t, err)
	network := types.AppNetworkStatus{UUIDandVersion: status.UUIDandVersion, Activated: true}
	assert.NoError(t, pub.Publish(network.Key(), network))
	ctx.subAppNetworkStatus, err = ps.NewSubscription(pubsub.SubscriptionOptions{
		AgentName:   "zedrouter",
		MyAgentName: agentName,
		TopicImpl:   types.AppNetworkStatus{},
		Persistent:  true,
	})
	assert.NoError(t, err)
	assert.NoError(t, ctx.subAppNetworkStatus.Activate())

	doUpdate(ctx, config, status)
	assert.True(t, lookupDomainConfig(ctx, config.Key()).Activate, "the app is not brought down")
	assert.Equal(t, types.BringDown, status.RestartInprogress)

	ctx.updateTestOver = true
	doUpdate(ctx, config, status)
	assert.False(t, lookupDomainConfig(ctx, config.Key()).Activate, "the restart goes on")
	assert.Nil(t, snapshotConfig(ctx, "new"), "the domain is not down yet")

	// A guest that has shut down is not started again either.
	ctx.updateTestOver = false
	publishDomainConfig(ctx, &types.DomainConfig{UUIDandVersion: status.UUIDandVersion, Activate: true})
	useDomainStatus(t, ctx, types.DomainStatus{UUIDandVersion: status.UUIDandVersion, State: types.HALTED})
	doUpdate(ctx, config, status)
	assert.Equal(t, types.BringDown, status.RestartInprogress)
}
