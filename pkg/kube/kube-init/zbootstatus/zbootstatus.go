// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package zbootstatus subscribes to pillar's ZbootStatus topic (published
// by baseosmgr under /run/baseosmgr/ZbootStatus/, one entry per A/B
// partition label) and answers the one question kube-init needs of it:
// is the running partition committed, or can EVE still fall back to the
// other one?
//
// A partition's state is what zboot reads from its GPT attributes
// (pkg/gpt-tools/files/zboot, partstate):
//
//   - "updating": to be tried on the next boot, once.
//   - "inprogress": booted on that one try and under test. nodeagent waits
//     for controller connectivity for timer.test.baseimage.update; a
//     failed test, or any reboot, boots the other partition.
//   - "active": committed. baseosmgr moves the running partition from
//     inprogress to active (zboot.MarkCurrentPartitionStateActive) once
//     nodeagent reports the test passed (ZbootConfig.TestComplete), and it
//     stays active on every later boot.
//   - "unused": holds nothing to boot.
//
// Only "active" is committed. No delivery yet, no entry flagged
// CurrentPartition, or any other state, all read as not committed.
package zbootstatus

import (
	"sync"

	"github.com/lf-edge/eve/pkg/kube/kube-init/pubsubclient"
	"github.com/lf-edge/eve/pkg/pillar/pubsub"
	"github.com/lf-edge/eve/pkg/pillar/types"
)

// SubscriptionLabel is the Manager label kube-init registers this
// subscription under.
const SubscriptionLabel = "ZbootStatus"

// publisherAgentName is baseosmgr, the pillar agent that owns
// ZbootStatus. Publication is /run-only.
const publisherAgentName = "baseosmgr"

// stateActive is the partition state that means committed.
const stateActive = "active"

var (
	mu sync.RWMutex
	// byLabel holds the latest status per partition label (IMGA, IMGB).
	byLabel     = make(map[string]types.ZbootStatus)
	subscribers []chan struct{}
)

// Register creates the ZbootStatus subscription on the supplied Manager.
// Handlers update the package-local cache.
func Register(m *pubsubclient.Manager) error {
	_, err := m.Register(SubscriptionLabel, pubsub.SubscriptionOptions{
		AgentName:     publisherAgentName,
		MyAgentName:   pubsubclient.AgentName(),
		TopicImpl:     types.ZbootStatus{},
		Persistent:    false,
		CreateHandler: handleCreate,
		ModifyHandler: handleModify,
		DeleteHandler: handleDelete,
	})
	return err
}

func handleCreate(_ interface{}, key string, val interface{}) {
	store(key, val.(types.ZbootStatus))
}

func handleModify(_ interface{}, key string, val interface{}, _ interface{}) {
	store(key, val.(types.ZbootStatus))
}

func handleDelete(_ interface{}, key string, _ interface{}) {
	mu.Lock()
	delete(byLabel, key)
	subs := append([]chan struct{}(nil), subscribers...)
	mu.Unlock()
	notify(subs)
}

func store(key string, st types.ZbootStatus) {
	mu.Lock()
	byLabel[key] = st
	subs := append([]chan struct{}(nil), subscribers...)
	mu.Unlock()
	notify(subs)
}

// notify fans out a non-blocking edge to every subscriber. The channel
// is buffered size-1, so a slow consumer still gets at least one wake-up
// per burst; further edges coalesce harmlessly.
func notify(subs []chan struct{}) {
	for _, ch := range subs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// Subscribe returns a buffered (size-1) channel that receives an empty
// struct on every cache change (create, modify or delete). The cancel
// function removes the channel from the fan-out list; callers MUST
// invoke it when they stop waiting.
//
// The channel is coalescing: a burst of changes delivers at most one
// wake-up. Consumers read the current state with Current or
// CurrentPartitionCommitted after each wake.
func Subscribe() (ch <-chan struct{}, cancel func()) {
	c := make(chan struct{}, 1)
	mu.Lock()
	subscribers = append(subscribers, c)
	mu.Unlock()
	return c, func() {
		mu.Lock()
		for i, x := range subscribers {
			if x == c {
				subscribers = append(subscribers[:i], subscribers[i+1:]...)
				break
			}
		}
		mu.Unlock()
	}
}

// Current returns the status of the partition EVE is running from, and
// whether such an entry has been delivered at all.
func Current() (types.ZbootStatus, bool) {
	mu.RLock()
	defer mu.RUnlock()
	for _, st := range byLabel {
		if st.CurrentPartition {
			return st, true
		}
	}
	return types.ZbootStatus{}, false
}

// CurrentPartitionCommitted reports whether the running partition is
// committed, so that EVE no longer falls back to the other partition.
//
// It reads PartitionState, not TestComplete: TestComplete marks the
// moment a test finished and means something only during an upgrade,
// while PartitionState describes the standing situation, and is also
// right on the ordinary boot of a partition that has been active for
// months.
func CurrentPartitionCommitted() bool {
	st, ok := Current()
	return ok && st.PartitionState == stateActive
}

// SetForTest stores st under its label, as a delivery would, and wakes
// the subscribers. Exported so cross-package tests can stage a partition.
func SetForTest(st types.ZbootStatus) {
	store(st.PartitionLabel, st)
}

// ResetForTest wipes the cache.
func ResetForTest() {
	mu.Lock()
	byLabel = make(map[string]types.ZbootStatus)
	mu.Unlock()
}
