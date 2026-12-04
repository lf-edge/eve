// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package update

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/lf-edge/eve/pkg/kube/kube-init/edgenodeinfo"
	"github.com/lf-edge/eve/pkg/kube/kube-init/kubeclient"
	"github.com/lf-edge/eve/pkg/kube/kube-init/nodeagentstatus"
	"github.com/lf-edge/eve/pkg/kube/kube-init/state"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// The component pass of a release runs on one node: the last node to
// boot that release, once its image is committed. It claims the pass
// with a ConfigMap, which Create makes atomic, and deletes it once the
// components are updated. Every other node only records the applied
// kube version, once the claim is gone and the components are at
// target. So no node runs old pillar against new components, and a
// node that falls back during its test window never leaves them half
// updated.
const (
	passClaimNamespace  = "kube-system"
	passClaimName       = "eve-kube-component-pass"
	passClaimNodeKey    = "node"
	passClaimReleaseKey = "release"
	passClaimSinceKey   = "since"
)

// passAction is what a node with a pending pass does next.
type passAction int

const (
	passWait         passAction = iota // defer, for the reason given
	passRun                            // run the pass as its owner
	passRecord                         // components at target: record the version
	passClaimAndWait                   // claim the pass, run it after the commit
	passClaimAndRun                    // claim the pass and run it now
)

// passView is what the decision needs to know about the cluster.
type passView struct {
	release       string   // this node's EVE release (its osImage)
	behind        []string // nodes not on release
	claimNode     string   // claim holder, empty without a claim
	claimRelease  string   // release the claim is for
	claimIsMine   bool     // the claim names this node
	claimNodeGone bool     // the holder has no Kubernetes node any more
	underTest     bool     // this node's image is not committed yet
	atTarget      bool     // every installed component is at target
}

// decidePass picks the next step of a pending pass. A claim for
// another release is left over from an earlier one and counts as
// none. A claim whose holder was removed from the cluster is taken
// over: the controller has replaced that node.
func decidePass(v passView) (passAction, string) {
	claimed := v.claimNode != "" && v.claimRelease == v.release
	switch {
	case claimed && v.claimIsMine && v.underTest:
		return passWait, "waiting for this node's EVE image to be committed"
	case claimed && v.claimIsMine:
		return passRun, ""
	case claimed && !v.claimNodeGone:
		return passWait, fmt.Sprintf("component pass claimed by %s", v.claimNode)
	}
	if len(v.behind) > 0 {
		if v.atTarget {
			return passRecord, ""
		}
		return passWait, fmt.Sprintf("waiting for nodes %s to run %s",
			strings.Join(v.behind, ", "), v.release)
	}
	switch {
	case v.underTest:
		return passClaimAndWait, "claimed the component pass, waiting for " +
			"this node's EVE image to be committed"
	case claimed:
		return passClaimAndRun, ""
	case v.atTarget:
		return passRecord, ""
	}
	return passWait, "waiting for the last node to run " + v.release +
		" to claim the component pass"
}

// passStep reads the cluster, decides the next step of the pending
// pass, and makes the claim when that is the step. claim false only
// decides.
func passStep(ctx context.Context, claim bool) (passAction, string, error) {
	cs := kubeclient.Default().Clientset
	self := state.ToK8sName(edgenodeinfo.DeviceName())
	nodes, err := cs.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil {
		return passWait, "", fmt.Errorf("list nodes: %w", err)
	}
	var v passView
	releases := make(map[string]string, len(nodes.Items))
	for _, n := range nodes.Items {
		releases[n.Name] = n.Status.NodeInfo.OSImage
	}
	v.release = releases[self]
	if v.release == "" {
		return passWait, "", fmt.Errorf("no EVE release reported for node %s", self)
	}
	for _, n := range nodes.Items {
		if releases[n.Name] != v.release {
			v.behind = append(v.behind, n.Name)
		}
	}
	cm, err := cs.CoreV1().ConfigMaps(passClaimNamespace).
		Get(ctx, passClaimName, metav1.GetOptions{})
	switch {
	case apierrors.IsNotFound(err):
		cm = nil
	case err != nil:
		return passWait, "", fmt.Errorf("get pass claim: %w", err)
	default:
		v.claimNode = cm.Data[passClaimNodeKey]
		v.claimRelease = cm.Data[passClaimReleaseKey]
		v.claimIsMine = v.claimNode == self
		_, held := releases[v.claimNode]
		v.claimNodeGone = !held
	}
	v.underTest = nodeagentstatus.ImageUnderTest()
	if v.atTarget, err = componentsAtTarget(ctx); err != nil {
		return passWait, "", err
	}
	action, reason := decidePass(v)
	if !claim || (action != passClaimAndWait && action != passClaimAndRun) {
		return action, reason, nil
	}
	if err := claimPass(ctx, cm, self, v.release); err != nil {
		return passWait, "", err
	}
	return action, reason, nil
}

// claimPass replaces old, a claim left over or held by a removed
// node, if not nil, and creates this node's. The delete is bound to
// old's UID and the create fails if another node got there first, so
// at most one node holds the claim.
func claimPass(ctx context.Context, old *corev1.ConfigMap, self, release string) error {
	cms := kubeclient.Default().Clientset.CoreV1().ConfigMaps(passClaimNamespace)
	if old != nil {
		uid := old.UID
		err := cms.Delete(ctx, passClaimName, metav1.DeleteOptions{
			Preconditions: &metav1.Preconditions{UID: &uid},
		})
		if err != nil && !apierrors.IsNotFound(err) {
			return fmt.Errorf("replace pass claim of %s: %w",
				old.Data[passClaimNodeKey], err)
		}
		log.Printf("update: replaced the component pass claim of %s for %s",
			old.Data[passClaimNodeKey], old.Data[passClaimReleaseKey])
	}
	_, err := cms.Create(ctx, &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: passClaimName, Namespace: passClaimNamespace},
		Data: map[string]string{
			passClaimNodeKey:    self,
			passClaimReleaseKey: release,
			passClaimSinceKey:   time.Now().UTC().Format(time.RFC3339),
		},
	}, metav1.CreateOptions{})
	if err != nil {
		return fmt.Errorf("claim component pass: %w", err)
	}
	log.Printf("update: claimed the component pass for %s", release)
	return nil
}

// releasePassClaim deletes this node's claim, once its pass has
// updated the components. A claim of another node is left alone.
func releasePassClaim(ctx context.Context) error {
	cms := kubeclient.Default().Clientset.CoreV1().ConfigMaps(passClaimNamespace)
	cm, err := cms.Get(ctx, passClaimName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("get pass claim: %w", err)
	}
	if cm.Data[passClaimNodeKey] != state.ToK8sName(edgenodeinfo.DeviceName()) {
		return nil
	}
	uid := cm.UID
	err = cms.Delete(ctx, passClaimName, metav1.DeleteOptions{
		Preconditions: &metav1.Preconditions{UID: &uid},
	})
	if err != nil && !apierrors.IsNotFound(err) {
		return fmt.Errorf("release pass claim: %w", err)
	}
	log.Printf("update: released the component pass claim")
	return nil
}

// componentsAtTarget reports whether every installed component runs
// the version this build expects.
func componentsAtTarget(ctx context.Context) (bool, error) {
	for _, comp := range passComponents {
		installed, err := componentIsInstalled(ctx, comp)
		if err != nil {
			return false, err
		}
		if !installed {
			continue
		}
		atVersion, err := compIsRunningExpectedVersion(ctx, comp)
		if err != nil {
			return false, err
		}
		if !atVersion {
			return false, nil
		}
	}
	return true, nil
}

// PassGate decides whether this node goes on with its pending pass,
// and claims the pass when it is the node to run it. It returns nil
// to run the pass, as owner or only to record the version, and an
// error wrapping ErrUpdateDeferred to wait.
func PassGate(ctx context.Context) error {
	action, reason, err := passStep(ctx, true)
	if err != nil {
		return err
	}
	switch action {
	case passRun, passRecord, passClaimAndRun:
		return nil
	}
	return fmt.Errorf("%s: %w", reason, ErrUpdateDeferred)
}
