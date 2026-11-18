// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package update

import "testing"

// TestReplicaPatch pins when the engine upgrade lowers a volume's
// replica count and when it restores it.
func TestReplicaPatch(t *testing.T) {
	const (
		lower   = `{"metadata":{"annotations":{"eve.lfedge.org/replicas-before-engine-upgrade":"3"}},"spec":{"numberOfReplicas":1}}`
		restore = `{"metadata":{"annotations":{"eve.lfedge.org/replicas-before-engine-upgrade":null}},"spec":{"numberOfReplicas":3}}`
	)
	degraded := lhVolume{replicas: 3, degraded: true}
	lowered := lhVolume{replicas: 1, saved: "3"}
	cases := []struct {
		name       string
		v          lhVolume
		running    int64
		single     bool
		restoreAll bool
		want       string
	}{
		{name: "single node, degraded on the old engine", v: degraded, running: 1, single: true, want: lower},
		{name: "cluster, degraded on the old engine", v: degraded, running: 2},
		{name: "no running replica", v: degraded, single: true},
		{name: "every replica running", v: degraded, running: 3, single: true},
		{name: "detached or healthy", v: lhVolume{replicas: 3}, running: 1, single: true},
		{name: "already on the new engine", v: lhVolume{replicas: 3, degraded: true, upgraded: true}, running: 1, single: true},
		{name: "lowered, engine not upgraded yet", v: lowered, single: true},
		{name: "lowered, engine upgraded", v: lhVolume{replicas: 1, saved: "3", upgraded: true}, single: true, want: restore},
		{name: "lowered, node has since joined a cluster", v: lhVolume{replicas: 1, saved: "3", upgraded: true}, want: restore},
		{name: "lowered, wait given up", v: lowered, single: true, restoreAll: true, want: restore},
		{name: "wait given up, nothing lowered", v: degraded, running: 1, single: true, restoreAll: true},
		{name: "unreadable saved count", v: lhVolume{replicas: 1, saved: "x", upgraded: true}, single: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := replicaPatch(c.v, c.running, c.single, c.restoreAll); got != c.want {
				t.Errorf("replicaPatch = %q, want %q", got, c.want)
			}
		})
	}
}
