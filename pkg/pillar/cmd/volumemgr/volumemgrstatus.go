// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package volumemgr

import (
	"github.com/lf-edge/eve/pkg/pillar/flextimer"
	"github.com/lf-edge/eve/pkg/pillar/pubsub"
	"github.com/lf-edge/eve/pkg/pillar/types"
)

// storageWaitPending is the condition reported while the EVE-k cluster-storage
// wait is still running, as opposed to having given up.
const storageWaitPending = "waiting for cluster storage (longhorn+CDI)"

// initStatusPublications creates the publications volumeMgrStatusTask needs.
// They are created ahead of the EVE-k cluster-storage wait, rather than with the
// rest of the publications further down Run(), because the task reports through
// them while that wait is still in progress.
func initStatusPublications(ps *pubsub.PubSub, ctx *volumemgrContext) {
	pubVolumeMgrStatus, err := ps.NewPublication(pubsub.PublicationOptions{
		AgentName: agentName,
		TopicType: types.VolumeMgrStatus{},
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx.pubVolumeMgrStatus = pubVolumeMgrStatus

	pubContentTreeStatus, err := ps.NewPublication(pubsub.PublicationOptions{
		AgentName: agentName,
		TopicType: types.ContentTreeStatus{},
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx.pubContentTreeStatus = pubContentTreeStatus

	pubVolumeStatus, err := ps.NewPublication(pubsub.PublicationOptions{
		AgentName: agentName,
		TopicType: types.VolumeStatus{},
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx.pubVolumeStatus = pubVolumeStatus

	pubDiskMetric, err := ps.NewPublication(pubsub.PublicationOptions{
		AgentName: agentName,
		TopicType: types.DiskMetric{},
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx.pubDiskMetric = pubDiskMetric
}

// volumeMgrStatusTask publishes VolumeMgrStatus for the lifetime of volumemgr:
// once immediately, then on every trigger from the startup path and on a timer
// at the disk-metric interval so RemainingSpace keeps up with actual usage. The
// ticker is created by the caller, which keeps its handle to apply a changed
// interval.
//
// It is the sole publisher of the topic and runs separately from
// diskMetricsTimerTask so that it can start before the EVE-k cluster-storage
// wait, which the disk-metrics task runs after. No watchdog is registered: a
// stall here leaves a stale status, which does not warrant rebooting the device.
func volumeMgrStatusTask(ctx *volumemgrContext, ticker flextimer.FlexTickerHandle) {
	log.Functionln("starting volumeMgrStatusTask")

	for {
		publishVolumeMgrStatus(ctx)
		select {
		case <-ctx.statusTrigger:
		case <-ticker.C:
		}
	}
}

// publishVolumeMgrStatus publishes volumemgr's own status. A device whose
// remaining space cannot be determined publishes nothing rather than a zero,
// which nodeagent would read as a reason to enter MaintenanceMode.
func publishVolumeMgrStatus(ctx *volumemgrContext) {
	space, err := getDiskSpace(ctx, true)
	if err != nil {
		log.Error(err)
		return
	}
	st := ctx.volumeMgrStatus(space)
	ctx.pubVolumeMgrStatus.Publish(st.Key(), st)
}

// volumeMgrStatus describes volumemgr itself: whether storage is usable, the
// gate still outstanding when it is not, and the space left for volumes after
// everything reserved for EVE has been subtracted. The space that a vault trim
// is going to release does not count as reserved, see
// getRemainingDiskSpaceAfterTrim.
func (ctx *volumemgrContext) volumeMgrStatus(space diskSpace) types.VolumeMgrStatus {
	state, unmet := ctx.storageReadiness()
	tieBreakerPending := ctx.getTieBreakerPending()
	if state == types.StorageStateReady && tieBreakerPending != "" {
		state = types.StorageStateNotReady
		unmet = tieBreakerPending
	}
	return types.VolumeMgrStatus{
		Name:           agentName,
		Initialized:    state == types.StorageStateReady,
		StorageState:   state,
		UnmetCondition: unmet,
		RemainingSpace: space.remaining,

		AdmissionRemainingSpace: space.admission,
		TrimmableSpace:          space.trimmable,
		ZFSPoolAvailable:        space.poolAvail,
	}
}

// setStorageReadiness records the storage verdict and wakes the status task so
// the change is reported without waiting for the next tick.
func (ctx *volumemgrContext) setStorageReadiness(state types.StorageState, unmet string) {
	ctx.storageMu.Lock()
	ctx.storageState = state
	ctx.storageUnmet = unmet
	ctx.storageMu.Unlock()
	ctx.triggerStatus()
}

// getTieBreakerPending returns why volume creation waits for the
// tie-breaker config, "" when it does not.
func (ctx *volumemgrContext) getTieBreakerPending() string {
	ctx.storageMu.Lock()
	defer ctx.storageMu.Unlock()
	return ctx.tieBreakerPending
}

// setTieBreakerPending records why volume creation waits for the
// tie-breaker config, "" when it does not, and reports a change.
func (ctx *volumemgrContext) setTieBreakerPending(why string) {
	ctx.storageMu.Lock()
	changed := why != ctx.tieBreakerPending
	ctx.tieBreakerPending = why
	ctx.storageMu.Unlock()
	if !changed {
		return
	}
	if why == "" {
		log.Noticef("volume creation no longer waits for the tie-breaker config")
	} else {
		log.Noticef("volume creation waits for the tie-breaker config: %s", why)
	}
	ctx.triggerStatus()
}

// triggerStatus wakes the status task so a change is reported without
// waiting for the next tick.
func (ctx *volumemgrContext) triggerStatus() {
	select {
	case ctx.statusTrigger <- struct{}{}:
	default:
	}
}

// storageReadiness returns whether storage is usable and, when it is not, the
// outstanding gate.
func (ctx *volumemgrContext) storageReadiness() (types.StorageState, string) {
	ctx.storageMu.Lock()
	defer ctx.storageMu.Unlock()
	return ctx.storageState, ctx.storageUnmet
}
