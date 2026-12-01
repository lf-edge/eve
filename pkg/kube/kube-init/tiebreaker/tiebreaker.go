// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package tiebreaker configures the third "tie-breaker" node in a
// three-node EVE-K cluster. The tie-breaker hosts no workloads —
// its only purpose is to give etcd a quorum third vote so single-
// node loss doesn't strand the cluster.
//
// The configuration touches several layers:
//   - Kubernetes nodes: label the tie-breaker, cordon it, set the
//     opposite label on the two worker nodes.
//   - KubeVirt: scale virt-operator + KubeVirt CR to 2 replicas;
//     set the KubeVirt CR workloads nodeSelector, which keeps
//     virt-handler off the tie-breaker. The cordon keeps VMs off.
//   - CDI: set the nodeSelector in the CDI CR spec.infra and on
//     every cdi-namespace Deployment.
//   - Longhorn: wait for the tie-breaker's Longhorn node to be
//     synced by its manager, disable scheduling on it + its disks;
//     scale CSI sidecars to 2 replicas; patch longhorn-system
//     DaemonSets with the nodeSelector.
//   - Drain the tie-breaker so any pre-existing workloads move
//     before the labels take effect.
//
// ConfigApply is the entry the FSM calls; everything else is the
// implementation detail of a single phase.
//
// ConfigApply runs once per cluster. A Longhorn upgrade undoes part
// of what it set, so the component update pass calls
// LonghornConfigReapply afterwards. LonghornNodeReconcile keeps the
// tie-breaker's Longhorn node synced and unschedulable on every tick.
package tiebreaker

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"strings"
	"time"

	"github.com/lf-edge/eve/pkg/kube/kube-init/encconfig"
	"github.com/lf-edge/eve/pkg/kube/kube-init/kubeclient"
	"github.com/lf-edge/eve/pkg/kube/kube-init/kubectlx"
	"github.com/lf-edge/eve/pkg/kube/kube-init/state"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/types"
	corev1client "k8s.io/client-go/kubernetes/typed/core/v1"
)

const (
	tieBreakerNodeLabel  = "tie-breaker-node"
	tieBreakerLabelSet   = "true"
	tieBreakerLabelUnset = "false"

	// tieBreakerStatusLabel is applied to every node once the
	// tie-breaker configuration phase succeeds. Used by StatusGet to
	// detect "already done".
	tieBreakerStatusLabel = "tie-breaker-config-applied=1"

	// cdiCRName and cdiOperatorDeployment name the CDI CR and the
	// Deployment its manifest installs.
	cdiCRName             = "cdi"
	cdiOperatorDeployment = "cdi-operator"

	// Longhorn names an engine-image DaemonSet after its engine
	// image and labels it as that component.
	longhornComponentLabel      = "longhorn.io/component"
	longhornEngineImageLabel    = "engine-image"
	longhornEngineImageDSPrefix = "engine-image-"

	// clusterNodeCount is the size of an EVE-K HA cluster. Three
	// nodes: two workers and one tie-breaker.
	clusterNodeCount = 3
)

// ConfigIsSet reports whether the EdgeNodeClusterConfig
// subscription has delivered a payload with a non-empty
// TieBreakerNodeID. No delivery yet OR a zero UUID both collapse
// to false — the caller is expected to skip tie-breaker work in
// that case.
func ConfigIsSet() bool {
	return encconfig.TieBreakerUUID() != ""
}

// ConfigGetNodeUUID returns the tie-breaker's device UUID from
// the cached EdgeNodeClusterConfig.
func ConfigGetNodeUUID() (string, error) {
	id := encconfig.TieBreakerUUID()
	if id == "" {
		return "", fmt.Errorf(
			"TieBreakerNodeID is not set in EdgeNodeClusterConfig subscription")
	}
	return id, nil
}

// StatusIsSelf reports whether the tie-breaker UUID is the local
// node's UUID. Caller passes both so the function doesn't need to
// thread a context for hostname lookup.
func StatusIsSelf(tieUUID, selfUUID string) bool {
	return tieUUID == selfUUID
}

// StatusSet stamps every node with the tie-breaker-config-applied=1
// label. ConfigApply calls this only after the rest of the phase
// succeeds, so the label is a true "we got to the end" marker.
//
// client-go has no "label --all" bulk operation; we List then Patch
// each node with a merge patch. A per-node error is fatal (the
// caller retries the whole phase).
func StatusSet(ctx context.Context) error {
	log.Printf("tiebreaker: setting status label on all nodes")
	nodes := kubeclient.Default().Clientset.CoreV1().Nodes()
	list, err := nodes.List(ctx, metav1.ListOptions{})
	if err != nil {
		return fmt.Errorf("list nodes: %w", err)
	}
	patch, err := kubectlx.BuildMergeLabelPatch(
		map[string]string{"tie-breaker-config-applied": "1"}, nil)
	if err != nil {
		return fmt.Errorf("build tie-breaker status patch: %w", err)
	}
	for _, n := range list.Items {
		if _, err := nodes.Patch(ctx, n.Name,
			types.MergePatchType, patch, metav1.PatchOptions{}); err != nil {
			return fmt.Errorf("label node %s: %w", n.Name, err)
		}
	}
	return nil
}

// StatusGet reports whether the status label has been applied to
// every node in the cluster (exactly clusterNodeCount nodes).
func StatusGet(ctx context.Context) bool {
	applied, _ := statusGet(ctx)
	return applied
}

// statusGet is StatusGet with the API error, for a caller that must
// tell "not applied" from "could not ask".
func statusGet(ctx context.Context) (bool, error) {
	list, err := kubeclient.Default().Clientset.CoreV1().Nodes().
		List(ctx, metav1.ListOptions{LabelSelector: "tie-breaker-config-applied=1"})
	if err != nil {
		return false, fmt.Errorf("list tie-breaker status nodes: %w", err)
	}
	return len(list.Items) == clusterNodeCount, nil
}

// NodeCountIsCluster reports whether the cluster currently has the
// expected three nodes. Used to gate ConfigApply: until all three
// have joined we can't pick a tie-breaker.
func NodeCountIsCluster(ctx context.Context) bool {
	list, err := kubeclient.Default().Clientset.CoreV1().Nodes().
		List(ctx, metav1.ListOptions{})
	if err != nil {
		return false
	}
	return len(list.Items) == clusterNodeCount
}

// nodeNameFromUUID maps a device UUID onto its Kubernetes node name
// via the node-uuid=<uuid> label that k3s readiness applies.
func nodeNameFromUUID(ctx context.Context, uuid string) (string, error) {
	list, err := kubeclient.Default().Clientset.CoreV1().Nodes().
		List(ctx, metav1.ListOptions{LabelSelector: "node-uuid=" + uuid})
	if err != nil {
		return "", fmt.Errorf("get node name for uuid %s: %w", uuid, err)
	}
	if len(list.Items) == 0 {
		return "", fmt.Errorf("no node found with uuid %s", uuid)
	}
	return list.Items[0].Name, nil
}

// nodesConfigApply labels the tie-breaker with tie-breaker-node=true
// and cordons it; every other node gets tie-breaker-node=false and
// an uncordon (defensive — they may already be ready).
func nodesConfigApply(ctx context.Context, tieUUID string) error {
	tieName, err := nodeNameFromUUID(ctx, tieUUID)
	if err != nil {
		return err
	}
	nodes := kubeclient.Default().Clientset.CoreV1().Nodes()
	list, err := nodes.List(ctx, metav1.ListOptions{})
	if err != nil {
		return fmt.Errorf("list nodes: %w", err)
	}
	for _, n := range list.Items {
		labelValue := tieBreakerLabelUnset
		wantCordon := false
		if n.Name == tieName {
			log.Printf("tiebreaker: labeling %s as tie-breaker", n.Name)
			labelValue = tieBreakerLabelSet
			wantCordon = true
		} else {
			log.Printf("tiebreaker: labeling %s as worker", n.Name)
		}
		labelPatch, err := kubectlx.BuildMergeLabelPatch(
			map[string]string{tieBreakerNodeLabel: labelValue}, nil)
		if err != nil {
			return fmt.Errorf("build tie-breaker label patch for %s: %w", n.Name, err)
		}
		if _, err := nodes.Patch(ctx, n.Name,
			types.MergePatchType, labelPatch, metav1.PatchOptions{}); err != nil {
			return fmt.Errorf("label node %s: %w", n.Name, err)
		}
		if err := setCordoned(ctx, nodes, n.Name, wantCordon); err != nil {
			return err
		}
	}
	return nil
}

// setCordoned flips spec.unschedulable on the named node.
// Idempotent: patching to the same value is a no-op at the API server.
func setCordoned(ctx context.Context, nodes corev1client.NodeInterface, name string, cordon bool) error {
	patch := fmt.Sprintf(`{"spec":{"unschedulable":%v}}`, cordon)
	if _, err := nodes.Patch(ctx, name,
		types.MergePatchType, []byte(patch), metav1.PatchOptions{}); err != nil {
		verb := "cordon"
		if !cordon {
			verb = "uncordon"
		}
		return fmt.Errorf("%s node %s: %w", verb, name, err)
	}
	return nil
}

// kubevirtConfig sets the KubeVirt control-plane replica count
// (virt-operator Deployment + KubeVirt CR's .spec.infra.replicas).
func kubevirtConfig(ctx context.Context, replicas int) error {
	log.Printf("tiebreaker: scaling kubevirt to %d replicas", replicas)
	kc := kubeclient.Default()
	deployPatch := fmt.Sprintf(`{"spec":{"replicas":%d}}`, replicas)
	if _, err := kc.Clientset.AppsV1().Deployments(kubectlx.KubeVirtNamespace).
		Patch(ctx, "virt-operator", types.MergePatchType,
			[]byte(deployPatch), metav1.PatchOptions{}); err != nil {
		return fmt.Errorf("scale virt-operator: %w", err)
	}
	crPatch := fmt.Sprintf(`{"spec":{"infra":{"replicas":%d}}}`, replicas)
	if _, err := kc.Dynamic.Resource(kubectlx.KubeVirtGVR).Namespace(kubectlx.KubeVirtNamespace).
		Patch(ctx, "kubevirt", types.MergePatchType, []byte(crPatch),
			metav1.PatchOptions{}); err != nil {
		return fmt.Errorf("patch kubevirt CR replicas: %w", err)
	}
	return nil
}

// kubevirtWorkloadsConfig sets the tie-breaker nodeSelector in the
// KubeVirt CR's spec.workloads.nodePlacement. virt-operator applies it to
// virt-handler on every sync, also across upgrades, and VMs run only where
// virt-handler runs. A missing CR means KubeVirt is not installed.
func kubevirtWorkloadsConfig(ctx context.Context) error {
	kvs := kubeclient.Default().Dynamic.Resource(kubectlx.KubeVirtGVR).
		Namespace(kubectlx.KubeVirtNamespace)
	cr, err := kvs.Get(ctx, "kubevirt", metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("get kubevirt: %w", err)
	}
	if tieBreakerUnset(cr.Object, "spec", "workloads", "nodePlacement", "nodeSelector") {
		return nil
	}
	patch := fmt.Sprintf(`{"spec":{"workloads":{"nodePlacement":{"nodeSelector":{"%s":"%s"}}}}}`,
		tieBreakerNodeLabel, tieBreakerLabelUnset)
	if _, err := kvs.Patch(ctx, "kubevirt", types.MergePatchType,
		[]byte(patch), metav1.PatchOptions{}); err != nil {
		return fmt.Errorf("patch kubevirt workloads nodeSelector: %w", err)
	}
	log.Printf("tiebreaker: set the kubevirt workloads nodeSelector")
	return nil
}

// cdiConfig patches every Deployment in the cdi namespace with the
// tie-breaker nodeSelector.
func cdiConfig(ctx context.Context) error {
	log.Printf("tiebreaker: patching cdi deployments with nodeSelector")
	kc := kubeclient.Default()
	deps, err := kc.Clientset.AppsV1().Deployments(kubectlx.CDINamespace).
		List(ctx, metav1.ListOptions{})
	if err != nil {
		return fmt.Errorf("list cdi deployments: %w", err)
	}
	patch := nodeSelectorPatch(tieBreakerNodeLabel, tieBreakerLabelUnset)
	for _, d := range deps.Items {
		if _, err := kc.Clientset.AppsV1().Deployments(kubectlx.CDINamespace).
			Patch(ctx, d.Name, types.MergePatchType, []byte(patch),
				metav1.PatchOptions{}); err != nil {
			return fmt.Errorf("patch cdi deployment %s: %w", d.Name, err)
		}
	}
	return nil
}

// cdiInfraConfig sets the tie-breaker nodeSelector in the CDI CR's
// spec.infra, which the CDI operator applies to the Deployments it
// manages and keeps across upgrades. A missing CR means CDI is not
// installed.
func cdiInfraConfig(ctx context.Context) error {
	cdis := kubeclient.Default().Dynamic.Resource(kubectlx.CDIGVR)
	cr, err := cdis.Get(ctx, cdiCRName, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("get cdi: %w", err)
	}
	if tieBreakerUnset(cr.Object, "spec", "infra", "nodeSelector") {
		return nil
	}
	patch := fmt.Sprintf(`{"spec":{"infra":{"nodeSelector":{"%s":"%s"}}}}`,
		tieBreakerNodeLabel, tieBreakerLabelUnset)
	if _, err := cdis.Patch(ctx, cdiCRName, types.MergePatchType,
		[]byte(patch), metav1.PatchOptions{}); err != nil {
		return fmt.Errorf("patch cdi infra nodeSelector: %w", err)
	}
	log.Printf("tiebreaker: set the cdi infra nodeSelector")
	return nil
}

// cdiOperatorConfig sets the tie-breaker nodeSelector on the
// cdi-operator Deployment, which comes from the CDI manifest rather
// than the operator. A server-side apply of a new manifest replaces
// its nodeSelector as a whole.
func cdiOperatorConfig(ctx context.Context) error {
	deps := kubeclient.Default().Clientset.AppsV1().Deployments(kubectlx.CDINamespace)
	dep, err := deps.Get(ctx, cdiOperatorDeployment, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("get %s: %w", cdiOperatorDeployment, err)
	}
	if dep.Spec.Template.Spec.NodeSelector[tieBreakerNodeLabel] == tieBreakerLabelUnset {
		return nil
	}
	if _, err := deps.Patch(ctx, cdiOperatorDeployment, types.MergePatchType,
		[]byte(nodeSelectorPatch(tieBreakerNodeLabel, tieBreakerLabelUnset)),
		metav1.PatchOptions{}); err != nil {
		return fmt.Errorf("patch %s nodeSelector: %w", cdiOperatorDeployment, err)
	}
	log.Printf("tiebreaker: set the %s nodeSelector", cdiOperatorDeployment)
	return nil
}

// WorkloadConfigReconcile restores the CDI and KubeVirt tie-breaker
// nodeSelectors that a component upgrade can drop. It writes only what
// is missing and does nothing until ConfigApply has completed, or on a
// node without a kube client. An error means it could not check and
// must be called again.
func WorkloadConfigReconcile(ctx context.Context) error {
	if !kubeclient.HasDefault() || !ConfigIsSet() {
		return nil
	}
	if applied, err := statusGet(ctx); err != nil || !applied {
		return err
	}
	if err := cdiInfraConfig(ctx); err != nil {
		return err
	}
	if err := cdiOperatorConfig(ctx); err != nil {
		return err
	}
	return kubevirtWorkloadsConfig(ctx)
}

// tieBreakerUnset reports whether the string map at fields in obj
// already keeps pods off the tie-breaker.
func tieBreakerUnset(obj map[string]interface{}, fields ...string) bool {
	sel, _, _ := unstructured.NestedStringMap(obj, fields...)
	return sel[tieBreakerNodeLabel] == tieBreakerLabelUnset
}

// patchDaemonSetsInNamespace applies the tie-breaker nodeSelector
// merge-patch to every DaemonSet in the given namespace, retrying
// each patch up to maxRetries times. The retry count matters for
// longhorn-system where longhorn-manager occasionally races us
// during initial install; kubevirt namespace usage passes 1.
// DaemonSets for which skip returns true are left alone; a nil skip
// patches them all.
func patchDaemonSetsInNamespace(ctx context.Context, ns string, maxRetries int,
	skip func(*appsv1.DaemonSet) bool) error {
	if maxRetries < 1 {
		maxRetries = 1
	}
	kc := kubeclient.Default()
	dsClient := kc.Clientset.AppsV1().DaemonSets(ns)
	list, err := dsClient.List(ctx, metav1.ListOptions{})
	if err != nil {
		return fmt.Errorf("list daemonsets in %s: %w", ns, err)
	}
	patch := nodeSelectorPatch(tieBreakerNodeLabel, tieBreakerLabelUnset)
	for i := range list.Items {
		ds := &list.Items[i]
		if skip != nil && skip(ds) {
			log.Printf("tiebreaker: leaving %s daemonset %s unpatched", ns, ds.Name)
			continue
		}
		var lastErr error
		for i := 0; i < maxRetries; i++ {
			_, lastErr = dsClient.Patch(ctx, ds.Name,
				types.MergePatchType, []byte(patch), metav1.PatchOptions{})
			if lastErr == nil {
				break
			}
			if i < maxRetries-1 {
				log.Printf("tiebreaker: retry %d/%d patching %s daemonset %s: %v",
					i+1, maxRetries, ns, ds.Name, lastErr)
			}
		}
		if lastErr != nil {
			return fmt.Errorf("patch %s daemonset %s after %d retries: %w",
				ns, ds.Name, maxRetries, lastErr)
		}
	}
	return nil
}

// nodeSelectorPatch returns the merge-patch JSON that sets
// .spec.template.spec.nodeSelector[label]=value.
func nodeSelectorPatch(label, value string) string {
	return fmt.Sprintf(
		`{"spec":{"template":{"spec":{"nodeSelector":{"%s":"%s"}}}}}`,
		label, value)
}

// longhornNodeDisks captures just the disk names from a Longhorn
// node's spec, which is enough to enumerate disks for patching.
type longhornNodeDisks struct {
	Spec struct {
		Disks map[string]json.RawMessage `json:"disks"`
	} `json:"spec"`
}

// longhornNodeSetSched flips allowScheduling + evictionRequested on
// the named Longhorn node AND every one of its disks. enabled=false
// is how we tell Longhorn to evict replicas off the tie-breaker.
func longhornNodeSetSched(ctx context.Context, nodeName string, enabled bool) error {
	log.Printf("tiebreaker: longhorn node %s scheduling=%v", nodeName, enabled)
	sched := enabled
	evict := !enabled

	obj, err := kubeclient.Default().Dynamic.Resource(kubectlx.LonghornNodesGVR).
		Namespace(kubectlx.LonghornNamespace).Get(ctx, nodeName, metav1.GetOptions{})
	if err != nil {
		return fmt.Errorf("get longhorn node %s: %w", nodeName, err)
	}
	raw, err := json.Marshal(obj.Object)
	if err != nil {
		return fmt.Errorf("marshal longhorn node %s: %w", nodeName, err)
	}
	var lhNode longhornNodeDisks
	if err := json.Unmarshal(raw, &lhNode); err != nil {
		return fmt.Errorf("parse longhorn node %s: %w", nodeName, err)
	}

	if err := longhornJSONPatch(ctx, nodeName, "/spec/allowScheduling", sched); err != nil {
		return err
	}
	if err := longhornJSONPatch(ctx, nodeName, "/spec/evictionRequested", evict); err != nil {
		return err
	}
	for diskName := range lhNode.Spec.Disks {
		if err := longhornJSONPatch(ctx, nodeName,
			fmt.Sprintf("/spec/disks/%s/allowScheduling", diskName),
			sched); err != nil {
			return fmt.Errorf("disk %s: %w", diskName, err)
		}
		if err := longhornJSONPatch(ctx, nodeName,
			fmt.Sprintf("/spec/disks/%s/evictionRequested", diskName),
			evict); err != nil {
			return fmt.Errorf("disk %s: %w", diskName, err)
		}
	}
	return nil
}

// longhornJSONPatch applies a single-op JSON Patch to the named
// Longhorn node CR.
func longhornJSONPatch(ctx context.Context, nodeName, path string, value bool) error {
	patch := fmt.Sprintf(`[{"op":"replace","path":"%s","value":%v}]`, path, value)
	if _, err := kubeclient.Default().Dynamic.Resource(kubectlx.LonghornNodesGVR).
		Namespace(kubectlx.LonghornNamespace).Patch(ctx, nodeName,
		types.JSONPatchType, []byte(patch), metav1.PatchOptions{}); err != nil {
		return fmt.Errorf("patch longhorn node %s %s: %w", nodeName, path, err)
	}
	return nil
}

// longhornMountPropagationCondition is the Longhorn node condition the
// CSI driver deployer requires, at its start, on every Longhorn node.
const longhornMountPropagationCondition = "MountPropagation"

// longhornNodeRepair is what a Longhorn node lacks when its
// longhorn-manager left before the node's first sync. Only a manager
// on the node records its disk status and conditions, and the
// tie-breaker runs none once longhornRescale has moved it off.
type longhornNodeRepair struct {
	// missingDiskStatus lists the spec disks without a status entry.
	// Longhorn's webhook rejects every spec change while it is not
	// empty.
	missingDiskStatus []string
	missingMountProp  bool
	// schedulable is set when the node or any of its disks still
	// allows scheduling.
	schedulable bool
}

func (r longhornNodeRepair) statusNeeded() bool {
	return len(r.missingDiskStatus) > 0 || r.missingMountProp
}

// longhornNodeRepairFor reports what the Longhorn node obj needs.
func longhornNodeRepairFor(obj map[string]interface{}) longhornNodeRepair {
	var r longhornNodeRepair
	disks, _, _ := unstructured.NestedMap(obj, "spec", "disks")
	diskStatus, _, _ := unstructured.NestedMap(obj, "status", "diskStatus")
	for name, d := range disks {
		if _, ok := diskStatus[name]; !ok {
			r.missingDiskStatus = append(r.missingDiskStatus, name)
		}
		if disk, ok := d.(map[string]interface{}); ok {
			if sched, _ := disk["allowScheduling"].(bool); sched {
				r.schedulable = true
			}
		}
	}
	sort.Strings(r.missingDiskStatus)
	if sched, _, _ := unstructured.NestedBool(obj, "spec", "allowScheduling"); sched {
		r.schedulable = true
	}
	r.missingMountProp = true
	conditions, _, _ := unstructured.NestedSlice(obj, "status", "conditions")
	for _, c := range conditions {
		if cond, ok := c.(map[string]interface{}); ok &&
			cond["type"] == longhornMountPropagationCondition {
			r.missingMountProp = false
		}
	}
	return r
}

// addLonghornNodeStatus records in obj what the node's manager would
// have: an empty status for each disk in r, which Longhorn then fills
// in as not ready, and MountPropagation, which holds on every EVE node.
func addLonghornNodeStatus(obj map[string]interface{}, r longhornNodeRepair,
	now time.Time) error {
	if _, ok := obj["status"].(map[string]interface{}); !ok {
		obj["status"] = map[string]interface{}{}
	}
	if len(r.missingDiskStatus) > 0 {
		diskStatus, _, err := unstructured.NestedMap(obj, "status", "diskStatus")
		if err != nil || diskStatus == nil {
			diskStatus = map[string]interface{}{}
		}
		for _, name := range r.missingDiskStatus {
			diskStatus[name] = map[string]interface{}{}
		}
		if err := unstructured.SetNestedMap(obj, diskStatus, "status", "diskStatus"); err != nil {
			return fmt.Errorf("set disk status: %w", err)
		}
	}
	if r.missingMountProp {
		conditions, _, _ := unstructured.NestedSlice(obj, "status", "conditions")
		conditions = append(conditions, map[string]interface{}{
			"type":               longhornMountPropagationCondition,
			"status":             "True",
			"reason":             "",
			"message":            "recorded by kube-init for the tie-breaker",
			"lastProbeTime":      "",
			"lastTransitionTime": now.UTC().Format(time.RFC3339),
		})
		if err := unstructured.SetNestedSlice(obj, conditions, "status", "conditions"); err != nil {
			return fmt.Errorf("set conditions: %w", err)
		}
	}
	return nil
}

// longhornManagerKeptOffTieBreaker reports whether the longhorn-manager
// DaemonSet carries the tie-breaker nodeSelector, so no manager will
// sync the tie-breaker's Longhorn node.
func longhornManagerKeptOffTieBreaker(ctx context.Context) (bool, error) {
	ds, err := kubeclient.Default().Clientset.AppsV1().
		DaemonSets(kubectlx.LonghornNamespace).
		Get(ctx, "longhorn-manager", metav1.GetOptions{})
	if err != nil {
		return false, fmt.Errorf("get longhorn-manager daemonset: %w", err)
	}
	return ds.Spec.Template.Spec.NodeSelector[tieBreakerNodeLabel] == tieBreakerLabelUnset, nil
}

// longhornNodeSynced ensures the tie-breaker's Longhorn node has its
// disk status and MountPropagation. While a manager may still run on
// the node it waits for that manager's first sync; once none can, it
// records them itself. Returns the node's repair state.
func longhornNodeSynced(ctx context.Context, nodeName string) (longhornNodeRepair, error) {
	res := kubeclient.Default().Dynamic.Resource(kubectlx.LonghornNodesGVR).
		Namespace(kubectlx.LonghornNamespace)
	obj, err := res.Get(ctx, nodeName, metav1.GetOptions{})
	if err != nil {
		return longhornNodeRepair{}, fmt.Errorf("get longhorn node %s: %w", nodeName, err)
	}
	r := longhornNodeRepairFor(obj.Object)
	if !r.statusNeeded() {
		return r, nil
	}
	keptOff, err := longhornManagerKeptOffTieBreaker(ctx)
	if err != nil {
		return r, err
	}
	if !keptOff {
		return r, fmt.Errorf("longhorn node %s: waiting for longhorn-manager's first sync",
			nodeName)
	}
	log.Printf("tiebreaker: longhorn node %s has no first sync (disks without status %v, "+
		"MountPropagation missing %v), recording it", nodeName,
		r.missingDiskStatus, r.missingMountProp)
	if err := addLonghornNodeStatus(obj.Object, r, time.Now()); err != nil {
		return r, fmt.Errorf("longhorn node %s: %w", nodeName, err)
	}
	if _, err := res.UpdateStatus(ctx, obj, metav1.UpdateOptions{}); err != nil {
		return r, fmt.Errorf("update longhorn node %s status: %w", nodeName, err)
	}
	return r, nil
}

// LonghornNodeReconcile keeps the tie-breaker's Longhorn node as
// ConfigApply leaves it: synced, so the CSI driver deployer can start,
// and with scheduling disabled. A node whose manager left before its
// first sync lacks both, as does one kube-init recreated after a
// delete. It runs only on the tie-breaker and only once ConfigApply
// has completed, and costs one Get when nothing is missing.
func LonghornNodeReconcile(ctx context.Context, selfUUID string) error {
	if !kubeclient.HasDefault() || !ConfigIsSet() {
		return nil
	}
	tieUUID, err := ConfigGetNodeUUID()
	if err != nil {
		return err
	}
	if !StatusIsSelf(tieUUID, selfUUID) {
		return nil
	}
	if applied, err := statusGet(ctx); err != nil || !applied {
		return err
	}
	tieName, err := nodeNameFromUUID(ctx, tieUUID)
	if err != nil {
		return err
	}
	r, err := longhornNodeSynced(ctx, tieName)
	if err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return err
	}
	if r.schedulable {
		return longhornNodeSetSched(ctx, tieName, false)
	}
	return nil
}

// longhornRescale scales the Longhorn CSI sidecar Deployments to
// `replicas` and patches every longhorn-system DaemonSet with the
// tie-breaker nodeSelector. DaemonSet patches retry 5x because
// longhorn-manager occasionally races us during initial install.
// skip is passed on to patchDaemonSetsInNamespace.
func longhornRescale(ctx context.Context, replicas int,
	skip func(*appsv1.DaemonSet) bool) error {
	log.Printf("tiebreaker: rescaling longhorn components to %d replicas", replicas)
	kc := kubeclient.Default()

	deployPatch := fmt.Sprintf(`{"spec":{"replicas":%d}}`, replicas)
	for _, deploy := range []string{
		"csi-attacher", "csi-provisioner", "csi-resizer", "csi-snapshotter",
	} {
		if _, err := kc.Clientset.AppsV1().Deployments(kubectlx.LonghornNamespace).
			Patch(ctx, deploy, types.MergePatchType,
				[]byte(deployPatch), metav1.PatchOptions{}); err != nil {
			return fmt.Errorf("scale longhorn deployment %s: %w", deploy, err)
		}
	}

	return patchDaemonSetsInNamespace(ctx, kubectlx.LonghornNamespace, 5, skip)
}

// isLonghornEngineImageDaemonSet reports whether ds is one of
// Longhorn's engine-image DaemonSets.
func isLonghornEngineImageDaemonSet(ds *appsv1.DaemonSet) bool {
	return ds.Labels[longhornComponentLabel] == longhornEngineImageLabel ||
		strings.HasPrefix(ds.Name, longhornEngineImageDSPrefix)
}

// LonghornConfigReapply puts back the part of the tie-breaker
// configuration that a Longhorn upgrade undoes. Longhorn recreates
// its CSI plugin DaemonSet, which drops the nodeSelector, and its
// CSI sidecar Deployments, which returns them to three replicas.
// Scheduling on the tie-breaker's Longhorn node is a field of the
// Longhorn node object and survives, so no replica lands there
// either way.
//
// The engine-image DaemonSets are left alone: changing their pod
// template restarts the pods, and with volumes attached that can
// leave the engine image unavailable. The cost is an engine-image
// pod on the tie-breaker for the new engine image.
//
// It works through the API, so any node can call it. Returns false
// when there is nothing to put back: no tie-breaker is configured,
// or ConfigApply has not completed for this cluster yet and will
// set all of this itself.
func LonghornConfigReapply(ctx context.Context) (bool, error) {
	if !ConfigIsSet() {
		return false, nil
	}
	if applied, err := statusGet(ctx); err != nil {
		return false, fmt.Errorf("list tie-breaker nodes: %w", err)
	} else if !applied {
		return false, nil
	}
	log.Printf("tiebreaker: re-applying longhorn configuration")
	if err := longhornRescale(ctx, 2, isLonghornEngineImageDaemonSet); err != nil {
		return false, fmt.Errorf("longhornRescale: %w", err)
	}
	return true, nil
}

// ConfigApply is the entry point. Returns nil and logs the reason
// when a precondition is unmet (config not set, labels not yet
// applied, fewer than 3 nodes, not the tie-breaker, already done).
// Returns an error only when an actual configuration step fails.
func ConfigApply(ctx context.Context, selfUUID string) error {
	if !ConfigIsSet() {
		log.Printf("tiebreaker: config not set, skipping")
		return nil
	}

	labeled, err := state.IsMarked(state.NodeLabelsInitialized)
	if err != nil {
		return fmt.Errorf("check %s marker: %w",
			state.NodeLabelsInitialized, err)
	}
	if !labeled {
		log.Printf("tiebreaker: node labels not yet initialized, skipping")
		return nil
	}

	if !NodeCountIsCluster(ctx) {
		log.Printf("tiebreaker: cluster does not have %d nodes yet, skipping",
			clusterNodeCount)
		return nil
	}

	tieUUID, err := ConfigGetNodeUUID()
	if err != nil {
		return fmt.Errorf("get tie-breaker node UUID: %w", err)
	}

	if !StatusIsSelf(tieUUID, selfUUID) {
		log.Printf("tiebreaker: this node (%s) is not the tie-breaker (%s), skipping",
			selfUUID, tieUUID)
		return nil
	}

	if StatusGet(ctx) {
		log.Printf("tiebreaker: config already applied, skipping")
		return nil
	}

	log.Printf("tiebreaker: applying configuration")

	tieName, err := nodeNameFromUUID(ctx, tieUUID)
	if err != nil {
		return fmt.Errorf("resolve tie-breaker node name: %w", err)
	}

	for _, step := range []struct {
		name string
		fn   func() error
	}{
		{"nodesConfigApply", func() error { return nodesConfigApply(ctx, tieUUID) }},
		{"kubevirtConfig", func() error { return kubevirtConfig(ctx, 2) }},
		{"kubevirtWorkloadsConfig", func() error { return kubevirtWorkloadsConfig(ctx) }},
		{"cdiConfig", func() error { return cdiConfig(ctx) }},
		{"cdiInfraConfig", func() error { return cdiInfraConfig(ctx) }},
		{"longhornNodeSynced", func() error {
			_, err := longhornNodeSynced(ctx, tieName)
			return err
		}},
		{"longhornNodeSetSched", func() error { return longhornNodeSetSched(ctx, tieName, false) }},
		{"longhornRescale", func() error { return longhornRescale(ctx, 2, nil) }},
	} {
		if err := step.fn(); err != nil {
			return fmt.Errorf("%s: %w", step.name, err)
		}
	}

	log.Printf("tiebreaker: draining %s", tieName)
	if err := drainNode(ctx, tieName); err != nil {
		return fmt.Errorf("drain tie-breaker node %s: %w", tieName, err)
	}

	if err := StatusSet(ctx); err != nil {
		return fmt.Errorf("set tie-breaker status: %w", err)
	}
	log.Printf("tiebreaker: configuration applied successfully")
	return nil
}

// drainNode is the client-go equivalent of `kubectl drain <node>
// --ignore-daemonsets --delete-emptydir-data --force`. It:
//   - lists every pod scheduled on the node,
//   - skips DaemonSet-owned pods (they're re-created immediately
//     anyway; kubectl's --ignore-daemonsets does the same),
//   - issues an Eviction (respecting PodDisruptionBudgets) for every
//     other pod,
//   - waits until each evicted pod has actually disappeared from
//     the node.
//
// `--delete-emptydir-data` is implicit here: the Eviction API
// terminates pods regardless of emptyDir volumes, and any local
// data goes with them — same effective behaviour as the kubectl
// flag. `--force` semantics are also inherent: we evict every
// unmanaged pod without prompting.
func drainNode(ctx context.Context, nodeName string) error {
	kc := kubeclient.Default()
	nodes := kc.Clientset.CoreV1().Nodes()

	// Ensure the node is cordoned before draining, matching kubectl
	// drain's own precondition (kubectl cordons first if needed).
	if err := setCordoned(ctx, nodes, nodeName, true); err != nil {
		return err
	}

	pods, err := kc.Clientset.CoreV1().Pods("").List(ctx, metav1.ListOptions{
		FieldSelector: "spec.nodeName=" + nodeName,
	})
	if err != nil {
		return fmt.Errorf("list pods on node %s: %w", nodeName, err)
	}

	toEvict := make([]corev1.Pod, 0, len(pods.Items))
	for _, p := range pods.Items {
		if isDaemonSetPod(&p) {
			continue
		}
		toEvict = append(toEvict, p)
	}

	for i := range toEvict {
		p := &toEvict[i]
		eviction := &policyv1.Eviction{
			ObjectMeta: metav1.ObjectMeta{
				Name: p.Name, Namespace: p.Namespace,
			},
		}
		if err := kc.Clientset.PolicyV1().
			Evictions(p.Namespace).Evict(ctx, eviction); err != nil {
			// NotFound = pod already gone (fine); TooManyRequests
			// means a PDB blocks eviction — retry once after a
			// short wait since drain is supposed to be forceful.
			if apierrors.IsNotFound(err) {
				continue
			}
			if apierrors.IsTooManyRequests(err) {
				time.Sleep(2 * time.Second)
				if err := kubectlx.IgnoreNotFound(
					kc.Clientset.PolicyV1().Evictions(p.Namespace).
						Evict(ctx, eviction)); err != nil {
					return fmt.Errorf("evict %s/%s: %w", p.Namespace, p.Name, err)
				}
				continue
			}
			return fmt.Errorf("evict %s/%s: %w", p.Namespace, p.Name, err)
		}
	}

	return waitForPodsGone(ctx, nodeName, toEvict)
}

// isDaemonSetPod matches kubectl drain's --ignore-daemonsets rule:
// any pod owned by a DaemonSet is skipped.
func isDaemonSetPod(p *corev1.Pod) bool {
	for _, ref := range p.OwnerReferences {
		if ref.Kind == "DaemonSet" {
			return true
		}
	}
	return false
}

// waitForPodsGone blocks until every pod in `evicted` has left the
// node — either deleted or rescheduled elsewhere. Polls at 2s
// intervals; caller's ctx bounds the overall wait.
func waitForPodsGone(ctx context.Context, nodeName string, evicted []corev1.Pod) error {
	if len(evicted) == 0 {
		return nil
	}
	kc := kubeclient.Default()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	deadline := time.Now().Add(5 * time.Minute)
	for {
		remaining := 0
		for i := range evicted {
			p := &evicted[i]
			cur, err := kc.Clientset.CoreV1().Pods(p.Namespace).
				Get(ctx, p.Name, metav1.GetOptions{})
			if apierrors.IsNotFound(err) {
				continue
			}
			if err == nil && cur.Spec.NodeName != nodeName {
				continue
			}
			remaining++
		}
		if remaining == 0 {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("drain %s: %d pods still on node after 5m",
				nodeName, remaining)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}
