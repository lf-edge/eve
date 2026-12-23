// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

//go:build k

package zedkube

import (
	"fmt"
	"strings"
	"time"

	"github.com/lf-edge/eve/pkg/pillar/kubeapi"
	v1 "k8s.io/api/core/v1"
)

const (
	// etcdRoleLabel is set by k3s on every node running an etcd member.
	etcdRoleLabel = "node-role.kubernetes.io/etcd"

	drainWaitPollInterval = 15 * time.Second
)

// quorumMissing returns what etcd lacks to keep quorum once the local node
// stops, or "". Clusters below three members, which includes 2-Node HA, are
// never held.
func quorumMissing(nodes []v1.Node, localNodeUUID string) string {
	members, ready := 0, 0
	localIsMember := false
	var notReady []string
	for i := range nodes {
		node := &nodes[i]
		if _, isMember := node.Labels[etcdRoleLabel]; !isMember {
			continue
		}
		members++
		if node.Labels[nodeUUIDLabel] == localNodeUUID {
			localIsMember = true
		} else if kubeapi.HasReadyCondition(node) {
			ready++
		} else {
			notReady = append(notReady, node.Name)
		}
	}
	needed := members/2 + 1
	if !localIsMember || members < 3 || ready >= needed {
		return ""
	}
	return fmt.Sprintf("%d control-plane nodes needed, %d ready (%s not ready)",
		needed, ready, strings.Join(notReady, ", "))
}

// evictionTargetMissing returns why no other node can take over the evicted
// workloads, or "".
func evictionTargetMissing(nodes []v1.Node, localNodeUUID string) string {
	for i := range nodes {
		node := &nodes[i]
		if node.Labels[nodeUUIDLabel] == localNodeUUID {
			continue
		}
		if cordoned, _ := nodeCordon(node); !cordoned && kubeapi.HasReadyCondition(node) {
			return ""
		}
	}
	return "no other node is ready and schedulable"
}

// drainWait holds a drain until the other nodes allow it to go on. The
// function fields are what a test replaces.
type drainWait struct {
	nodeUUID string
	budget   time.Duration // shared by all waits of one drain

	listNodes func() ([]v1.Node, error)
	now       func() time.Time
	sleep     func(time.Duration)
	setReason func(reason string)
}

// until waits until missing returns "". It returns false when the budget runs
// out first.
func (w *drainWait) until(missing func(nodes []v1.Node, localNodeUUID string) string) bool {
	start := w.now()
	deadline := start.Add(w.budget)
	defer func() { w.budget = max(0, deadline.Sub(w.now())) }()
	waitingFor := ""
	for {
		var reason, detail string
		nodes, err := w.listNodes()
		if err != nil {
			// The error text can differ on every poll, keep it out of the reason.
			reason = "cannot read the cluster nodes"
			detail = ": " + err.Error()
		} else {
			reason = missing(nodes, w.nodeUUID)
		}
		if reason == "" {
			if waitingFor != "" {
				log.Noticef("cordonAndDrainNode nodedrain-step:drain-wait-done after:%v", w.now().Sub(start))
				w.setReason("")
			}
			return true
		}
		if reason != waitingFor {
			log.Noticef("cordonAndDrainNode nodedrain-step:drain-wait %s%s", reason, detail)
			w.setReason(reason)
			waitingFor = reason
		}
		remaining := deadline.Sub(w.now())
		if remaining <= 0 {
			log.Warnf("cordonAndDrainNode nodedrain-step:drain-wait-timeout after:%v, continuing: %s",
				w.now().Sub(start), reason)
			w.setReason("")
			return false
		}
		w.sleep(min(remaining, drainWaitPollInterval))
	}
}

// drainSafely evicts the workloads once another node can take them, then waits
// until etcd keeps quorum without this node. The quorum check comes last as a
// peer can go down during the eviction. evict reports whether the whole cluster
// turned out to be draining, in which case there is no quorum to wait for.
func (w *drainWait) drainSafely(evict func() (clusterWide bool, err error)) error {
	if w.until(evictionTargetMissing) {
		clusterWide, err := evict()
		if err != nil || clusterWide {
			return err
		}
	} else {
		log.Noticef("cordonAndDrainNode nodedrain-step:drain-skip-no-schedulable-nodes after wait")
	}
	w.until(quorumMissing)
	return nil
}
