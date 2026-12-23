// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

//go:build k

package zedkube

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/lf-edge/eve/pkg/pillar/types"
	v1 "k8s.io/api/core/v1"
)

func TestQuorumMissing(t *testing.T) {
	local := drainTestNode("local")
	notReady := withReady(v1.ConditionFalse)

	tests := []struct {
		name  string
		nodes []v1.Node
		want  string
	}{
		{"3 members, both peers ready",
			[]v1.Node{local, drainTestNode("b"), drainTestNode("c")}, ""},
		{"3 members, one peer not ready",
			[]v1.Node{local, drainTestNode("b", notReady), drainTestNode("c")}, "2 control-plane nodes needed, 1 ready (b not ready)"},
		{"3 members, one peer unknown",
			[]v1.Node{local, drainTestNode("b", withReady(v1.ConditionUnknown)),
				drainTestNode("c")}, "2 control-plane nodes needed, 1 ready (b not ready)"},
		{"3 members, one peer without a Ready condition",
			[]v1.Node{local, drainTestNode("c"), drainTestNode("b",
				func(n *v1.Node) { n.Status.Conditions = nil })}, "2 control-plane nodes needed, 1 ready (b not ready)"},
		{"3 members, ready peer cordoned",
			[]v1.Node{local, drainTestNode("b", withCordon(time.Time{})),
				drainTestNode("c")}, ""},
		{"local node not ready does not count",
			[]v1.Node{drainTestNode("local", notReady), drainTestNode("b"),
				drainTestNode("c")}, ""},
		{"worker nodes do not vote",
			[]v1.Node{local, drainTestNode("b"), drainTestNode("c", notReady),
				drainTestNode("w", withoutEtcd)}, "2 control-plane nodes needed, 1 ready (c not ready)"},
		{"5 members, 3 peers ready",
			[]v1.Node{local, drainTestNode("b"), drainTestNode("c"), drainTestNode("d"),
				drainTestNode("e", notReady)}, ""},
		{"5 members, 2 peers ready",
			[]v1.Node{local, drainTestNode("b"), drainTestNode("c"),
				drainTestNode("d", notReady), drainTestNode("e", notReady)}, "3 control-plane nodes needed, 2 ready (d, e not ready)"},
		{"1 member", []v1.Node{local}, ""},
		{"2 members, peer not ready",
			[]v1.Node{local, drainTestNode("b", notReady)}, ""},
		{"local node is not a member",
			[]v1.Node{drainTestNode("local", withoutEtcd), drainTestNode("b", notReady),
				drainTestNode("c"), drainTestNode("d")}, ""},
		// The witness votes in etcd without being a Kubernetes node; only the
		// device hosting it shows, through its annotation.
		{"2-node HA with a witness",
			[]v1.Node{local, drainTestNode("b", notReady, func(n *v1.Node) {
				n.Annotations = witnessNode(t, "b", types.WitnessEtcdStateJoined).Annotations
			})}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := quorumMissing(tt.nodes, drainTestLocalUUID); got != tt.want {
				t.Errorf("quorumMissing = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestEvictionTargetMissing(t *testing.T) {
	const none = "no other node is ready and schedulable"
	local := drainTestNode("local")
	cordoned := withCordon(time.Time{})
	notReady := withReady(v1.ConditionFalse)
	tests := []struct {
		name  string
		nodes []v1.Node
		want  string
	}{
		{"one usable peer is enough", []v1.Node{local,
			drainTestNode("b", cordoned), drainTestNode("c")}, ""},
		{"local node is no target", []v1.Node{local}, none},
		{"all peers cordoned", []v1.Node{local,
			drainTestNode("b", cordoned), drainTestNode("c", cordoned)}, none},
		{"crashed peer is not cordoned", []v1.Node{local,
			drainTestNode("b", notReady), drainTestNode("c", cordoned)}, none},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := evictionTargetMissing(tt.nodes, drainTestLocalUUID); got != tt.want {
				t.Errorf("evictionTargetMissing = %q, want %q", got, tt.want)
			}
		})
	}
}

// fakeDrain runs a drainWait on a fake clock and records what happens in order.
// polls holds the answer to each node list; the last one repeats.
type fakeDrain struct {
	polls  []func() ([]v1.Node, error)
	poll   int
	clock  time.Time
	events []string
}

func (f *fakeDrain) wait(budget time.Duration) *drainWait {
	return &drainWait{
		nodeUUID: drainTestLocalUUID,
		budget:   budget,
		listNodes: func() ([]v1.Node, error) {
			answer := f.polls[min(f.poll, len(f.polls)-1)]
			f.poll++
			return answer()
		},
		now:       func() time.Time { return f.clock },
		sleep:     func(d time.Duration) { f.clock = f.clock.Add(d) },
		setReason: func(reason string) { f.events = append(f.events, "reason:"+reason) },
	}
}

func TestDrainSafely(t *testing.T) {
	nodes := func(nodes ...v1.Node) func() ([]v1.Node, error) {
		return func() ([]v1.Node, error) { return nodes, nil }
	}
	local := drainTestNode("local")
	cordoned := withCordon(time.Time{})
	allUp := nodes(local, drainTestNode("b"), drainTestNode("c"))
	oneDown := nodes(local, drainTestNode("b", withReady(v1.ConditionFalse)), drainTestNode("c"))
	allCordoned := nodes(local, drainTestNode("b", cordoned), drainTestNode("c", cordoned))
	listError := func() ([]v1.Node, error) { return nil, errors.New("connection refused") }

	const (
		noQuorum = "reason:2 control-plane nodes needed, 1 ready (b not ready)"
		noTarget = "reason:no other node is ready and schedulable"
		noList   = "reason:cannot read the cluster nodes"
		cleared  = "reason:"
		evict    = "evict"
	)
	evictErr := errors.New("evict failed")
	type polls = []func() ([]v1.Node, error)
	tests := []struct {
		name        string
		budget      time.Duration
		polls       polls
		evictTakes  time.Duration
		clusterWide bool
		evictErr    error
		events      []string
		took        time.Duration
	}{
		{name: "nothing to wait for", budget: time.Hour, polls: polls{allUp},
			events: []string{evict}},
		{name: "peer down before the eviction only delays the stop", budget: time.Hour,
			polls:  polls{oneDown, oneDown, oneDown, allUp},
			events: []string{evict, noQuorum, cleared}, took: 2 * drainWaitPollInterval},
		{name: "peer goes down during the eviction", budget: time.Hour,
			polls:  polls{allUp, oneDown, allUp},
			events: []string{evict, noQuorum, cleared}, took: drainWaitPollInterval},
		{name: "waits for a peer to be uncordoned", budget: time.Hour,
			polls:  polls{allCordoned, allUp},
			events: []string{noTarget, cleared, evict}, took: drainWaitPollInterval},
		{name: "no eviction if all peers stay cordoned", budget: time.Minute,
			polls:  polls{allCordoned},
			events: []string{noTarget, cleared}, took: time.Minute},
		{name: "stops without quorum at the timeout", budget: 40 * time.Second,
			polls:  polls{oneDown},
			events: []string{evict, noQuorum, cleared}, took: 40 * time.Second},
		{name: "waits share the budget, eviction time is not counted", budget: time.Minute,
			polls: polls{allCordoned, allCordoned, oneDown}, evictTakes: time.Hour,
			events: []string{noTarget, cleared, evict, noQuorum, cleared},
			took:   time.Hour + time.Minute},
		{name: "keeps waiting through list errors", budget: time.Hour,
			polls:  polls{allUp, oneDown, listError, listError, allUp},
			events: []string{evict, noQuorum, noList, cleared}, took: 3 * drainWaitPollInterval},
		{name: "no eviction if the nodes stay unreadable", budget: time.Minute,
			polls:  polls{listError},
			events: []string{noList, cleared, noList, cleared}, took: time.Minute},
		{name: "cluster-wide drain does not wait for quorum", budget: time.Hour,
			polls: polls{oneDown}, clusterWide: true, events: []string{evict}},
		{name: "failed eviction does not wait for quorum", budget: time.Hour,
			polls: polls{oneDown}, evictErr: evictErr, events: []string{evict}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			start := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
			f := &fakeDrain{polls: tt.polls, clock: start}
			err := f.wait(tt.budget).drainSafely(func() (bool, error) {
				f.events = append(f.events, evict)
				f.clock = f.clock.Add(tt.evictTakes)
				return tt.clusterWide, tt.evictErr
			})
			if !errors.Is(err, tt.evictErr) {
				t.Errorf("err = %v, want %v", err, tt.evictErr)
			}
			if !reflect.DeepEqual(f.events, tt.events) {
				t.Errorf("events %q, want %q", f.events, tt.events)
			}
			if took := f.clock.Sub(start); took != tt.took {
				t.Errorf("took %v, want %v", took, tt.took)
			}
		})
	}
}
