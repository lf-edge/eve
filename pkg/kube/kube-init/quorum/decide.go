// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package quorum converges this node to the controller's quorum-recovery
// generation. A cluster that lost quorum cannot recover on its own, so the
// controller names a new seed (join_server_ip) and increments
// quorum_recovery_generation. The seed forces its etcd into a single-member
// cluster. Other members have their cluster config withdrawn and rejoin
// through the ordinary join workflow, so this package acts only for the seed.
package quorum

import (
	"fmt"
	"log"
	"time"

	"github.com/lf-edge/eve/pkg/kube/kube-init/encconfig"
	"github.com/lf-edge/eve/pkg/kube/kube-init/k3s"
)

// Action is what a node must do to converge to a generation.
type Action int

// Actions.
const (
	// ActionNone: already converged, or only the baseline needs recording.
	ActionNone Action = iota
	// ActionPromote: force this node's etcd into a single-member cluster
	// and become the sole bootstrap.
	ActionPromote
	// ActionReject: the generation changed on a node that was already the
	// seed, which is not a recovery. Reported instead of acted on.
	ActionReject
)

// String returns the action name, as recorded in the intent.
func (a Action) String() string {
	switch a {
	case ActionPromote:
		return "promote"
	case ActionReject:
		return "reject"
	default:
		return "none"
	}
}

// MarshalText stores the action by name in the record.
func (a Action) MarshalText() ([]byte, error) {
	return []byte(a.String()), nil
}

// UnmarshalText reads back what MarshalText wrote.
func (a *Action) UnmarshalText(text []byte) error {
	action, err := parseAction(string(text))
	if err != nil {
		return err
	}
	*a = action
	return nil
}

// parseAction reads back what String wrote. A reject is never recorded.
func parseAction(s string) (Action, error) {
	switch s {
	case "promote":
		return ActionPromote, nil
	case "none":
		return ActionNone, nil
	}
	return ActionNone, fmt.Errorf("unknown recovery action %q", s)
}

// Inputs is what the decision is made from.
type Inputs struct {
	// Want is the generation the controller is asking for.
	Want k3s.Generation
	// Applied is what this node last converged to, if Recorded.
	Applied  k3s.Generation
	Recorded bool
	// AppliedAsSeed: this node was the seed when it recorded Applied, and
	// has been ever since.
	AppliedAsSeed bool
	// IsSeed: this node owns join_server_ip.
	IsSeed bool
	// HasEtcdState: this node has an initialised etcd data directory.
	HasEtcdState bool
}

// Decide returns the action that converges this node to in.Want.
//
// Generations are compared for equality, not order: a restore or a
// reprovision can move the counter backwards. Only the seed acts. A non-seed
// converges by rejoining, and leaves the change unrecorded in case it is
// made the seed later (see nextApplied).
func Decide(in Inputs) Action {
	if in.Recorded && in.Applied == in.Want {
		return ActionNone
	}
	// A recovery moves join_server_ip to the survivor, so a change seen by
	// a node that was already the seed is not one: acting would reset a
	// cluster that still has quorum. Another cluster ID is a different
	// cluster, not a change.
	if in.IsSeed && in.Recorded && in.AppliedAsSeed &&
		in.Applied.ClusterID == in.Want.ClusterID {
		return ActionReject
	}
	if !in.IsSeed {
		return ActionNone
	}
	if !in.Recorded {
		// Counter 0: no recovery has ever happened (a new member, or one
		// upgraded from an EVE without the record), and promoting would
		// reset a working cluster. Without etcd state there is nothing to
		// reset. Otherwise this node was a member before the recovery and
		// must promote.
		if in.Want.Counter == 0 || !in.HasEtcdState {
			return ActionNone
		}
	}
	return ActionPromote
}

// Evaluate reports the action this node owes, if any. An interrupted action
// is resumed rather than decided again, and a node without cluster config is
// left alone. When nothing is owed, the generation is recorded the first time
// it is seen, so that a change made while the node was off is noticed later.
func Evaluate() (in Intent, needed bool, err error) {
	cs, err := k3s.GetClusterStatus()
	if err != nil {
		return Intent{}, false, nil //nolint:nilerr // not clustered
	}
	if resumed, found, err := Resume(); err != nil {
		return Intent{}, false, err
	} else if found {
		log.Printf("resuming %s for generation %s", resumed.Action, resumed.Generation)
		return resumed, true, nil
	}

	applied, appliedAsSeed, recorded, err := readApplied()
	if err != nil {
		return Intent{}, false, err
	}
	want, isSeed := controllerIntent(cs)
	action := Decide(Inputs{
		Want:          want,
		Applied:       applied,
		AppliedAsSeed: appliedAsSeed,
		Recorded:      recorded,
		IsSeed:        isSeed,
		HasEtcdState:  k3s.EtcdClusterInitialized(),
	})
	switch action {
	case ActionReject:
		return Intent{}, false, reportRejection(applied, want)
	case ActionNone:
		in := Inputs{Want: want, Applied: applied, AppliedAsSeed: appliedAsSeed,
			Recorded: recorded, IsSeed: isSeed}
		if g, asSeed, write := nextApplied(in); write {
			if err := WriteApplied(g, asSeed); err != nil {
				return Intent{}, false, err
			}
			log.Printf("recorded quorum-recovery baseline %s", g)
		}
		if !isSeed || (recorded && applied == want) {
			// Nothing is being rejected any more: the controller
			// withdrew the bump, or this node is no longer the seed.
			if err := ClearFailure(); err != nil {
				return Intent{}, false, err
			}
		}
		return Intent{}, false, nil
	}
	return Intent{Generation: want, Action: action, StartedAt: time.Now()}, true, nil
}

// nextApplied returns what to record when nothing is owed, and whether to
// write it. A change seen by a non-seed stays unrecorded: the controller may
// make this node the seed in a later config change, and it must then still
// promote. Only its role bit is refreshed. Another cluster ID is a different
// cluster, not a pending change.
func nextApplied(in Inputs) (g k3s.Generation, asSeed, write bool) {
	switch {
	case !in.Recorded:
		return in.Want, in.IsSeed, true
	case !in.IsSeed && in.Applied.ClusterID == in.Want.ClusterID:
		return in.Applied, false, in.AppliedAsSeed
	case in.Applied == in.Want:
		return in.Applied, in.AppliedAsSeed, false
	default:
		return in.Want, in.IsSeed, true
	}
}

// reportRejection records why a generation change was ignored, for
// StampNodeStatus to report. It is rewritten only when the reason changes.
func reportRejection(applied, want k3s.Generation) error {
	cause := fmt.Errorf("this device already owns join_server_ip, so changing the "+
		"generation from %d to %d does not name a new seed; ignoring it "+
		"(a recovery moves join_server_ip to the surviving device)",
		applied.Counter, want.Counter)
	msg := fmt.Sprintf("Failed to promote cluster to generation %d: %v", want.Counter, cause)
	if prev, _, found, err := ReadFailure(); err == nil && found && prev == msg {
		return nil
	}
	log.Printf("quorum recovery: %v", cause)
	return WriteFailure(want, cause)
}

// controllerIntent returns the generation owed and whether this node is the
// seed, from the config zedagent publishes rather than zedkube's status:
// without quorum, zedkube's Kubernetes calls stall and its status lags by
// minutes, and the reset must not wait for it. The status still supplies the
// decrypted token, which a recovery preserves. Falls back to the status when
// no config has arrived.
func controllerIntent(cs *k3s.ClusterStatus) (want k3s.Generation, isSeed bool) {
	want = k3s.Generation{
		ClusterID: cs.ClusterID,
		Counter:   cs.QuorumRecoveryGeneration,
	}
	isSeed = cs.IsBootstrapNode
	if !encconfig.Present() {
		return want, isSeed
	}
	cfg, ok := encconfig.Get()
	if !ok {
		return want, isSeed
	}
	return k3s.Generation{
		ClusterID: cfg.ClusterID.UUID.String(),
		Counter:   cfg.QuorumRecoveryGeneration,
	}, cfg.BootstrapNode
}
