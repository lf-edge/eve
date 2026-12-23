// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

//go:build k

package zedkube

import (
	"testing"
	"time"

	"github.com/lf-edge/eve/pkg/pillar/kubeapi"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const drainTestLocalUUID = "uuid-local"

type drainTestNodeOpt func(*v1.Node)

// drainTestNode is a Ready, schedulable etcd member unless opts say otherwise.
func drainTestNode(name string, opts ...drainTestNodeOpt) v1.Node {
	node := v1.Node{
		ObjectMeta: metav1.ObjectMeta{
			Name: name,
			Labels: map[string]string{
				nodeUUIDLabel: "uuid-" + name,
				etcdRoleLabel: "true",
			},
		},
		Status: v1.NodeStatus{Conditions: []v1.NodeCondition{
			{Type: v1.NodeReady, Status: v1.ConditionTrue},
		}},
	}
	for _, opt := range opts {
		opt(&node)
	}
	return node
}

func withReady(status v1.ConditionStatus) drainTestNodeOpt {
	return func(node *v1.Node) { node.Status.Conditions[0].Status = status }
}

func withCordon(since time.Time) drainTestNodeOpt {
	return func(node *v1.Node) {
		node.Spec.Unschedulable = true
		taint := v1.Taint{Key: v1.TaintNodeUnschedulable, Effect: v1.TaintEffectNoSchedule}
		if !since.IsZero() {
			taint.TimeAdded = &metav1.Time{Time: since}
		}
		node.Spec.Taints = append(node.Spec.Taints, taint)
	}
}

func withLabel(key, value string) drainTestNodeOpt {
	return func(node *v1.Node) { node.Labels[key] = value }
}

func withoutEtcd(node *v1.Node) { delete(node.Labels, etcdRoleLabel) }

func TestPeersCordonedSince(t *testing.T) {
	request := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	since := request.Add(-2 * time.Minute)
	tieBreaker := withLabel(kubeapi.TieBreakerNodeLbl, kubeapi.TieBreakerNodeSet)
	local := drainTestNode("local", withCordon(request))

	tests := []struct {
		name  string
		nodes []v1.Node
		want  bool
	}{
		{"all peers cordoned around the request", []v1.Node{local,
			drainTestNode("b", withCordon(request.Add(-time.Minute))),
			drainTestNode("c", withCordon(request.Add(30*time.Second)))}, true},
		{"cordoned exactly at the limit", []v1.Node{local,
			drainTestNode("b", withCordon(since))}, true},
		{"one stale cordon, one peer mid-update", []v1.Node{local,
			drainTestNode("b", withCordon(request.Add(-5*time.Hour))),
			drainTestNode("c", withCordon(request.Add(-15*time.Minute)),
				withReady(v1.ConditionFalse))}, false},
		{"one stale cordon among recent ones", []v1.Node{local,
			drainTestNode("b", withCordon(request)),
			drainTestNode("c", withCordon(request.Add(-15*time.Minute)))}, false},
		{"cordon without a time", []v1.Node{local,
			drainTestNode("b", withCordon(request)),
			drainTestNode("c", withCordon(time.Time{}))}, false},
		{"unschedulable but not tainted yet", []v1.Node{local,
			drainTestNode("b", withCordon(request)),
			drainTestNode("c", func(n *v1.Node) { n.Spec.Unschedulable = true })}, false},
		{"one peer schedulable", []v1.Node{local,
			drainTestNode("b", withCordon(request)), drainTestNode("c")}, false},
		{"tie-breaker cordoned for good, other peer just now", []v1.Node{local,
			drainTestNode("b", withCordon(request)),
			drainTestNode("tb", tieBreaker, withCordon(request.Add(-240*time.Hour)))}, true},
		{"tie-breaker cordoned for good, other peer mid-update", []v1.Node{local,
			drainTestNode("b", withCordon(request.Add(-15*time.Minute))),
			drainTestNode("tb", tieBreaker, withCordon(request.Add(-240*time.Hour)))}, false},
		{"no peers left", []v1.Node{local}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := peersCordonedSince(tt.nodes, drainTestLocalUUID, since); got != tt.want {
				t.Errorf("peersCordonedSince = %v, want %v", got, tt.want)
			}
		})
	}
}
