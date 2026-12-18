// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package update

import (
	"context"
	"fmt"
	"log"
	"strconv"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8stypes "k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic"

	"github.com/lf-edge/eve/pkg/kube/kube-init/encstatus"
	"github.com/lf-edge/eve/pkg/kube/kube-init/kubeclient"
	"github.com/lf-edge/eve/pkg/kube/kube-init/kubectlx"
)

// replicasSavedAnnotation holds a volume's numberOfReplicas while the
// engine upgrade has it lowered.
const replicasSavedAnnotation = "eve.lfedge.org/replicas-before-engine-upgrade"

// tieBreakerReplicas is the most replicas a cluster with a tie-breaker
// can hold: the tie-breaker's Longhorn node takes no replicas, so only
// its two other nodes do. EVE gives such a cluster's volumes the
// lh-sc-rep2 class.
const tieBreakerReplicas = 2

// lhVolume is what the replica step reads from a Longhorn volume.
type lhVolume struct {
	replicas int64  // spec.numberOfReplicas
	saved    string // replicasSavedAnnotation, "" when not lowered
	degraded bool   // attached and degraded
	upgraded bool   // runs the default engine image
}

// replicaPatch returns the merge patch the engine upgrade needs on a
// volume, or "" for none. Longhorn upgrades the engine of an attached
// volume only while the volume is healthy, and a volume on a single node
// never is: it asks for more replicas than the node can hold. So the
// count is lowered to the running replicas, which makes the volume
// healthy, and restored once the engine is upgraded. In a cluster a
// degraded volume has lost a replica, and is left alone. restoreAll
// stops waiting and restores every lowered volume.
//
// In a cluster with a tie-breaker, a volume asking for more than
// tieBreakerReplicas can never be healthy, so its engine is never
// upgraded. Such a volume was created before the tie-breaker was
// labelled, with the three-replica class. Its count is lowered to
// tieBreakerReplicas for good, and a restore stops there too.
func replicaPatch(v lhVolume, running int64, single, tieBreaker, restoreAll bool) string {
	const patch = `{"metadata":{"annotations":{%q:%s}},"spec":{"numberOfReplicas":%d}}`
	if v.saved != "" {
		count, err := strconv.ParseInt(v.saved, 10, 64)
		if err != nil || (!v.upgraded && !restoreAll) {
			return ""
		}
		if tieBreaker && count > tieBreakerReplicas {
			count = tieBreakerReplicas
		}
		return fmt.Sprintf(patch, replicasSavedAnnotation, "null", count)
	}
	if tieBreaker && v.replicas > tieBreakerReplicas {
		return fmt.Sprintf(`{"spec":{"numberOfReplicas":%d}}`, tieBreakerReplicas)
	}
	if !single || restoreAll || !v.degraded || v.upgraded ||
		running < 1 || running >= v.replicas {
		return ""
	}
	return fmt.Sprintf(patch, replicasSavedAnnotation,
		strconv.Quote(strconv.FormatInt(v.replicas, 10)), running)
}

// longhornReplicaStep applies replicaPatch to every Longhorn volume.
func longhornReplicaStep(ctx context.Context, restoreAll bool) error {
	if !kubeclient.HasDefault() {
		return nil
	}
	lh := func(resource string) dynamic.ResourceInterface {
		return kubeclient.Default().Dynamic.Resource(schema.GroupVersionResource{
			Group: "longhorn.io", Version: "v1beta2", Resource: resource,
		}).Namespace(kubectlx.LonghornNamespace)
	}
	str := func(obj unstructured.Unstructured, fields ...string) string {
		s, _, _ := unstructured.NestedString(obj.Object, fields...)
		return s
	}

	setting, err := lh("settings").Get(ctx, "default-engine-image", metav1.GetOptions{})
	if err != nil {
		return err
	}
	defaultImage := str(*setting, "value")
	if defaultImage == "" {
		return nil
	}
	vols, err := lh("volumes").List(ctx, metav1.ListOptions{})
	if err != nil {
		return err
	}
	single := !encstatus.Present()
	tieBreaker := false
	if !single {
		tieBreakers, err := kubeclient.Default().Clientset.CoreV1().Nodes().List(ctx,
			metav1.ListOptions{LabelSelector: tieBreakerNodeLabel + "=true"})
		if err != nil {
			return err
		}
		tieBreaker = len(tieBreakers.Items) > 0
	}
	var replicas *unstructured.UnstructuredList
	for _, vol := range vols.Items {
		v := lhVolume{
			saved: vol.GetAnnotations()[replicasSavedAnnotation],
			degraded: str(vol, "status", "state") == "attached" &&
				str(vol, "status", "robustness") == "degraded",
			upgraded: str(vol, "spec", "image") == defaultImage &&
				str(vol, "status", "currentImage") == defaultImage,
		}
		v.replicas, _, _ = unstructured.NestedInt64(vol.Object, "spec", "numberOfReplicas")

		var running int64
		if v.saved == "" && v.degraded && !v.upgraded {
			if replicas == nil {
				if replicas, err = lh("replicas").List(ctx, metav1.ListOptions{}); err != nil {
					return err
				}
			}
			for _, r := range replicas.Items {
				if str(r, "spec", "volumeName") == vol.GetName() &&
					str(r, "status", "currentState") == "running" &&
					str(r, "spec", "failedAt") == "" {
					running++
				}
			}
		}

		patch := replicaPatch(v, running, single, tieBreaker, restoreAll)
		if patch == "" {
			continue
		}
		if _, err := lh("volumes").Patch(ctx, vol.GetName(), k8stypes.MergePatchType,
			[]byte(patch), metav1.PatchOptions{}); err != nil {
			return fmt.Errorf("volume %s: %w", vol.GetName(), err)
		}
		log.Printf("update: longhorn volume %s (numberOfReplicas %d) patched for the engine upgrade: %s",
			vol.GetName(), v.replicas, patch)
	}
	return nil
}
