// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package update

import (
	"context"
	"encoding/json"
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
	"k8s.io/apimachinery/pkg/types"
)

// The component pass of a release runs on one node, once every node
// runs that release and has committed it. Each node marks its own Node
// object with the release it has committed. The first node to find
// every node marked claims the pass with a ConfigMap, which Create
// makes atomic, and deletes it once the components are updated. Every
// other node only records the applied kube version, once the claim is
// gone and the components are at target. So no node runs old pillar
// against new components, and a node that falls back during its test
// window never leaves them half updated.
const (
	passClaimNamespace  = "kube-system"
	passClaimName       = "eve-kube-component-pass"
	passClaimNodeKey    = "node"
	passClaimReleaseKey = "release"
	passClaimSinceKey   = "since"

	// committedReleaseAnnotation names, on a Node, the EVE release
	// whose image that node has committed. kube-init sets it on its
	// own node and clears it while its image is under test.
	committedReleaseAnnotation = "eve.lfedge.org/committed-release"
)

// passAction is what a node with a pending pass does next.
type passAction int

const (
	passWait        passAction = iota // defer, for the reason given
	passRun                           // run the pass as its owner
	passRecord                        // components at target: record the version
	passClaimAndRun                   // claim the pass and run it now
)

// passView is what the decision needs to know about the cluster.
type passView struct {
	release       string   // this node's EVE release (its osImage)
	behind        []string // nodes not on release
	uncommitted   []string // other nodes that have not committed release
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
	case v.underTest:
		return passWait, "waiting for this node's EVE image to be committed"
	case claimed && v.claimIsMine:
		return passRun, ""
	case claimed && !v.claimNodeGone:
		return passWait, fmt.Sprintf("component pass claimed by %s", v.claimNode)
	case v.atTarget && !claimed:
		return passRecord, ""
	case len(v.behind) > 0:
		return passWait, fmt.Sprintf("waiting for nodes %s to run %s",
			strings.Join(v.behind, ", "), v.release)
	case len(v.uncommitted) > 0:
		return passWait, fmt.Sprintf("waiting for nodes %s to commit %s",
			strings.Join(v.uncommitted, ", "), v.release)
	}
	return passClaimAndRun, ""
}

// passStep reads the cluster, decides the next step of the pending
// pass, and makes the claim when that is the step. It also keeps this
// node's commit mark current; claim false otherwise only decides.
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
	v.underTest = nodeagentstatus.ImageUnderTest()
	for i := range nodes.Items {
		n := &nodes.Items[i]
		switch {
		case n.Name == self:
			if err := markCommitted(ctx, n, v.release, !v.underTest); err != nil {
				return passWait, "", err
			}
		case releases[n.Name] != v.release:
			v.behind = append(v.behind, n.Name)
		case n.Annotations[committedReleaseAnnotation] != v.release:
			v.uncommitted = append(v.uncommitted, n.Name)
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
	if v.atTarget, err = componentsAtTarget(ctx); err != nil {
		return passWait, "", err
	}
	action, reason := decidePass(v)
	if !claim || action != passClaimAndRun {
		return action, reason, nil
	}
	if err := claimPass(ctx, cm, self, v.release); err != nil {
		if apierrors.IsAlreadyExists(err) || apierrors.IsConflict(err) {
			return passWait, "component pass claimed by another node", nil
		}
		return passWait, "", err
	}
	return action, reason, nil
}

// KeepCommitMark keeps this node's commit mark current, also with no
// pass pending here: the passes pending on the other nodes wait for it.
func KeepCommitMark(ctx context.Context) error {
	self := state.ToK8sName(edgenodeinfo.DeviceName())
	node, err := kubeclient.Default().Clientset.CoreV1().Nodes().
		Get(ctx, self, metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("get node %s: %w", self, err)
	}
	return markCommitted(ctx, node, node.Status.NodeInfo.OSImage,
		!nodeagentstatus.ImageUnderTest())
}

// markCommitted sets node's commit mark to release when committed and
// clears it otherwise, writing only a change.
func markCommitted(ctx context.Context, node *corev1.Node, release string, committed bool) error {
	want := ""
	if committed {
		want = release
	}
	if node.Annotations[committedReleaseAnnotation] == want {
		return nil
	}
	patch, err := commitMarkPatch(want)
	if err != nil {
		return err
	}
	_, err = kubeclient.Default().Clientset.CoreV1().Nodes().
		Patch(ctx, node.Name, types.MergePatchType, patch, metav1.PatchOptions{})
	if err != nil {
		return fmt.Errorf("mark node %s committed: %w", node.Name, err)
	}
	log.Printf("update: node %s commit mark set to %q", node.Name, want)
	return nil
}

// commitMarkPatch is the merge patch that sets the commit mark to
// release, or deletes it when release is empty.
func commitMarkPatch(release string) ([]byte, error) {
	var value interface{}
	if release != "" {
		value = release
	}
	return json.Marshal(map[string]interface{}{
		"metadata": map[string]interface{}{
			"annotations": map[string]interface{}{committedReleaseAnnotation: value},
		},
	})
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
