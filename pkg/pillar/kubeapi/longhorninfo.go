// Copyright (c) 2025-2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

//go:build k

package kubeapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/lf-edge/eve/pkg/pillar/base"
	"github.com/lf-edge/eve/pkg/pillar/types"
	lhv1beta2 "github.com/longhorn/longhorn-manager/k8s/pkg/apis/longhorn/v1beta2"
	"github.com/longhorn/longhorn-manager/k8s/pkg/client/clientset/versioned"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ktypes "k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
)

const longhornNamespace = "longhorn-system"

// VolumeDirInternalEntriesMap returns filenames placed in volume directories
// (VolumeEncryptedDirName, VolumeClearDirName) by subsystems other than
// volumemgr. gcObjects skips these entries to avoid spurious errors during
// garbage collection. Add an entry here when a new subsystem co-locates
// files alongside EVE volumes.
func VolumeDirInternalEntriesMap() map[string]struct{} {
	return map[string]struct{}{
		"longhorn-disk.cfg": {},
		"replicas":          {},
		"backing-images":    {},
	}
}

// LonghornVolumeSizeDetails returns the provisionedBytes and allocatedBytes size values for a longhorn volume
func LonghornVolumeSizeDetails(longhornVolumeName string) (provisionedBytes uint64, allocatedBytes uint64, err error) {
	apiExists, err := longhornAPIExists()
	if err != nil {
		return 0, 0, err
	}
	if !apiExists {
		return 0, 0, nil
	}

	config, err := GetKubeConfig()
	if err != nil {
		return 0, 0, fmt.Errorf("LonghornVolumeSizeDetails can't get kubeconfig %v", err)
	}

	lhClient, err := versioned.NewForConfig(config)
	if err != nil {
		return 0, 0, fmt.Errorf("LonghornVolumeSizeDetails can't get versioned config: %v", err)
	}

	// Don't allow a k8s api timeout keep us waiting forever, set this one explicitly as its used in metrics path
	shortContext, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	lhVol, err := lhClient.LonghornV1beta2().Volumes(longhornNamespace).Get(shortContext, longhornVolumeName, metav1.GetOptions{})
	if err != nil || lhVol == nil {
		return 0, 0, fmt.Errorf("LonghornVolumeSizeDetails can't get lh vol err:%v", err)
	}

	return uint64(lhVol.Spec.Size), uint64(lhVol.Status.ActualSize), nil
}

// LonghornVolumeSnapshotBytes returns the total bytes consumed by all snapshots
// for the given Longhorn volume, excluding the live-data volume-head entry.
// Returns 0 with no error when the Longhorn API is unavailable or no snapshots exist.
func LonghornVolumeSnapshotBytes(longhornVolumeName string) (int64, error) {
	apiExists, err := longhornAPIExists()
	if err != nil || !apiExists {
		return 0, err
	}
	config, err := GetKubeConfig()
	if err != nil {
		return 0, fmt.Errorf("LonghornVolumeSnapshotBytes: kubeconfig: %v", err)
	}
	lhClient, err := versioned.NewForConfig(config)
	if err != nil {
		return 0, fmt.Errorf("LonghornVolumeSnapshotBytes: client: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return longhornVolumeSnapshotBytes(ctx, lhClient, longhornVolumeName)
}

func longhornVolumeSnapshotBytes(ctx context.Context, lhClient versioned.Interface,
	longhornVolumeName string) (int64, error) {
	snaps, err := lhClient.LonghornV1beta2().Snapshots(longhornNamespace).List(
		ctx, metav1.ListOptions{LabelSelector: "longhornvolume=" + longhornVolumeName})
	if err != nil {
		return 0, fmt.Errorf("LonghornVolumeSnapshotBytes: list: %v", err)
	}
	return sumSnapshotBytes(snaps.Items), nil
}

// sumSnapshotBytes sums Status.Size for all non-head snapshots in the list.
// MarkRemoved snapshots are intentionally included: they remain on disk until GC
// completes, and omitting them would silently under-report disk usage if GC stalls.
func sumSnapshotBytes(snaps []lhv1beta2.Snapshot) int64 {
	var total int64
	for _, s := range snaps {
		if !strings.HasSuffix(s.Name, "-volume-head") {
			total += s.Status.Size
		}
	}
	return total
}

func min(a, b types.ServiceStatus) types.ServiceStatus {
	if a < b {
		return a
	}
	return b
}

// replicaHasNoFsBacking : No disk image created on any nodes yet
// exists only as a kubernetes object so far
func replicaHasNoFsBacking(lhReplica lhv1beta2.Replica) bool {
	// If the replica existed on some other node and accepted data in the past
	// it would have an OwnerID at a minimum.  This set of conditions marks
	// a replica which has not scheduled/started.
	return (lhReplica.Status.OwnerID == "") &&
		(lhReplica.Status.InstanceManagerName == "") &&
		(lhReplica.Status.CurrentImage == "")
}

// replicaModeProgress maps the engine's ReplicaModeMap entry for a single replica
// to the three KubeVolumeReplicaInfo fields that populateKVIFromPVCName needs to set.
// It always returns a definitive repStatus for each mode map state.
// isConsistent is true only for RW replicas that should be counted toward consistentReps.
func replicaModeProgress(
	inModeMap bool,
	mode lhv1beta2.ReplicaMode,
	hasRebuildEntry bool,
	rebuildProgress int,
) (percentage uint8, repStatus types.StorageVolumeReplicaStatus, isConsistent bool) {
	repStatus = types.StorageVolumeReplicaStatusOnline
	switch {
	case !inModeMap:
		// Running but not yet registered in the engine's ReplicaModeMap — sync
		// state is unknown; report Unknown rather than Online to avoid a false
		// healthy signal during the brief window before the engine registers the replica.
		repStatus = types.StorageVolumeReplicaStatusUnknown
	case mode == lhv1beta2.ReplicaModeRW:
		// Fully synced read-write: the only state that genuinely means 100%.
		percentage = 100
		isConsistent = true
	case mode == lhv1beta2.ReplicaModeWO:
		// Write-only: rebuild queued or in progress.
		repStatus = types.StorageVolumeReplicaStatusRebuilding
		if hasRebuildEntry {
			// rebuildProgress is the Longhorn engine's Progress field, always 0-100.
			percentage = uint8(rebuildProgress)
		}
	case mode == lhv1beta2.ReplicaModeERR:
		repStatus = types.StorageVolumeReplicaStatusFailed
	}
	return
}

// robustnessSubstate maps (robustness, onlineReps, consistentReps) → the fine-grained
// health substate reported to the controller. All inputs come from Longhorn API data;
// the function is pure so it can be unit-tested without a live cluster.
func robustnessSubstate(robustness types.StorageVolumeRobustness, onlineReps, consistentReps int) types.StorageHealthStatus {
	switch robustness {
	case types.StorageVolumeRobustnessFaulted:
		return types.StorageHealthStatusFailed
	case types.StorageVolumeRobustnessHealthy:
		// Only report Healthy when every Running replica is confirmed RW.
		// If any Running replica is absent from ReplicaModeMap or in a non-RW
		// mode, consistentReps < onlineReps and we fall through to the Degraded
		// branch so the engine-lag window cannot produce a false Healthy signal.
		// onlineReps == 0 && consistentReps == 0 satisfies this condition and
		// returns Healthy — Longhorn never marks a volume Healthy with zero
		// running replicas, so we trust that invariant rather than guarding it.
		if consistentReps == onlineReps {
			return types.StorageHealthStatusHealthy
		}
		fallthrough
	case types.StorageVolumeRobustnessDegraded:
		// The cases below cover EVE's supported replica range (1–3). For a
		// Healthy volume that falls through (unconfirmed replicas) with ≥4
		// replicas, none of the conditions match and Unknown is returned — an
		// acceptable outcome since EVE does not configure volumes with >3 replicas.
		if onlineReps == 1 {
			return types.StorageHealthStatusDegraded1ReplicaAvailableNotReplicating
		}
		if onlineReps == 2 {
			if consistentReps == 1 {
				return types.StorageHealthStatusDegraded1ReplicaAvailableReplicating
			}
			if consistentReps == 2 {
				return types.StorageHealthStatusDegraded2ReplicaAvailableNotReplicating
			}
		}
		if onlineReps == 3 {
			if consistentReps == 1 {
				return types.StorageHealthStatusDegraded1ReplicaAvailableReplicating
			}
			if consistentReps == 2 {
				return types.StorageHealthStatusDegraded2ReplicaAvailableReplicating
			}
		}
	}
	return types.StorageHealthStatusUnknown
}

// pvcGetter is a minimal subset of the k8s PVC client used by populateKVIInner.
type pvcGetter interface {
	Get(ctx context.Context, name string, opts metav1.GetOptions) (*corev1.PersistentVolumeClaim, error)
}

// lhVolumeGetter is a minimal subset of the Longhorn volume client.
type lhVolumeGetter interface {
	Get(ctx context.Context, name string, opts metav1.GetOptions) (*lhv1beta2.Volume, error)
}

// lhReplicaLister is a minimal subset of the Longhorn replica client.
type lhReplicaLister interface {
	List(ctx context.Context, opts metav1.ListOptions) (*lhv1beta2.ReplicaList, error)
}

// lhEngineGetter is a minimal subset of the Longhorn engine client.
type lhEngineGetter interface {
	Get(ctx context.Context, name string, opts metav1.GetOptions) (*lhv1beta2.Engine, error)
}

// lhNodeGetUpdater is a minimal subset of the Longhorn node client used by
// setLonghornNodeDiskReservedInner.
type lhNodeGetUpdater interface {
	Get(ctx context.Context, name string, opts metav1.GetOptions) (*lhv1beta2.Node, error)
	Update(ctx context.Context, node *lhv1beta2.Node, opts metav1.UpdateOptions) (*lhv1beta2.Node, error)
}

// populateKVIInner is the testable core of populateKVIFromPVCName.
// All Longhorn and k8s I/O is injected through the four interface arguments so
// unit tests can supply hand-written mocks without a live cluster.
func populateKVIInner(
	ctx context.Context,
	kvi *types.KubeVolumeInfo,
	pvcs pvcGetter,
	lhVols lhVolumeGetter,
	lhReplicas lhReplicaLister,
	lhEngines lhEngineGetter,
	snapshotBytes func(context.Context, string) (int64, error),
) (*types.KubeVolumeInfo, error) {
	pvc, err := pvcs.Get(ctx, kvi.Name, metav1.GetOptions{})
	if err != nil {
		return kvi, fmt.Errorf("PopulateKVIFromPVCName can't get pvc:%s err:%v", kvi.Name, err)
	}

	kvi.CreatedAt = pvc.ObjectMeta.CreationTimestamp.Time

	storage := pvc.Spec.Resources.Requests["storage"]
	bytes, _ := storage.AsInt64()
	kvi.ProvisionedBytes = uint64(bytes)

	switch pvc.Status.Phase {
	case corev1.ClaimBound:
		kvi.PvcStatus = types.StorageVolumePvcStatusBound
	}
	lhVolName := pvc.Spec.VolumeName

	lhVol, err := lhVols.Get(ctx, lhVolName, metav1.GetOptions{})
	if err != nil {
		return kvi, fmt.Errorf("PopulateKVIFromPVCName can't get lh vol err:%v", err)
	}
	kvi.AllocatedBytes = uint64(lhVol.Status.ActualSize)
	if snapBytes, snapErr := snapshotBytes(ctx, lhVolName); snapErr == nil && snapBytes > 0 {
		kvi.AllocatedBytes += uint64(snapBytes)
	}

	switch lhVol.Status.Robustness {
	case lhv1beta2.VolumeRobustnessHealthy:
		kvi.Robustness = types.StorageVolumeRobustnessHealthy
	case lhv1beta2.VolumeRobustnessDegraded:
		kvi.Robustness = types.StorageVolumeRobustnessDegraded
	case lhv1beta2.VolumeRobustnessFaulted:
		kvi.Robustness = types.StorageVolumeRobustnessFaulted
	case lhv1beta2.VolumeRobustnessUnknown:
		kvi.Robustness = types.StorageVolumeRobustnessUnknown
	}

	switch lhVol.Status.State {
	case lhv1beta2.VolumeStateCreating:
		kvi.State = types.StorageVolumeStateCreating
	case lhv1beta2.VolumeStateAttached:
		kvi.State = types.StorageVolumeStateAttached
	case lhv1beta2.VolumeStateDetached:
		kvi.State = types.StorageVolumeStateDetached
	case lhv1beta2.VolumeStateAttaching:
		kvi.State = types.StorageVolumeStateAttaching
	case lhv1beta2.VolumeStateDetaching:
		kvi.State = types.StorageVolumeStateDetaching
	case lhv1beta2.VolumeStateDeleting:
		kvi.State = types.StorageVolumeStateDeleting
	}

	replicas, err := lhReplicas.List(ctx, metav1.ListOptions{
		LabelSelector: "longhornvolume=" + lhVolName,
	})
	if err != nil {
		return kvi, fmt.Errorf("PopulateKVIFromPVCName pv:%s can't get replicas: %v", lhVolName, err)
	}

	onlineReps := 0
	consistentReps := 0
	for _, lhReplica := range replicas.Items {
		if replicaHasNoFsBacking(lhReplica) {
			// Skip this as we have no actionable status to report to
			// an end user.
			continue
		}

		kviRep := types.KubeVolumeReplicaInfo{}
		kviRep.Name = lhReplica.ObjectMeta.Name
		kviRep.OwnerNode = lhReplica.Spec.NodeID
		kviRep.RebuildProgressPercentage = 0

		replicaEngineName := lhReplica.Spec.EngineName
		replicaEngineIP := lhReplica.Status.IP
		replicaEnginePort := lhReplica.Status.Port

		switch lhReplica.Status.CurrentState {
		case lhv1beta2.InstanceStateRunning:
			kviRep.Status = types.StorageVolumeReplicaStatusOnline

			engine, err := lhEngines.Get(ctx, replicaEngineName, metav1.GetOptions{})
			if err != nil {
				return kvi, fmt.Errorf("PopulateKVIFromPVCName can't get replica engine: %v", err)
			}

			// CurrentReplicaAddressMap values are "IP:PORT" (no tcp:// prefix).
			// RebuildStatus is keyed by "tcp://IP:PORT"
			// ReplicaModeMap is keyed by replica name.
			replicaRawAddr := net.JoinHostPort(replicaEngineIP, strconv.Itoa(replicaEnginePort))
			if addr, ok := engine.Status.CurrentReplicaAddressMap[lhReplica.Name]; ok {
				replicaRawAddr = addr
			}
			rebuildAddr := "tcp://" + replicaRawAddr

			// ReplicaModeMap is the authoritative sync oracle. RebuildStatus is
			// ephemeral: absent before transfer starts and cleared on restart —
			// only RW in ReplicaModeMap means the replica is consistent.
			replicaMode, inModeMap := engine.Status.ReplicaModeMap[lhReplica.Name]
			rebuildEntry, hasRebuildEntry := engine.Status.RebuildStatus[rebuildAddr]
			rebuildProgress := 0
			if hasRebuildEntry {
				rebuildProgress = rebuildEntry.Progress
			}
			pct, repStatus, consistent := replicaModeProgress(inModeMap, replicaMode, hasRebuildEntry, rebuildProgress)
			kviRep.RebuildProgressPercentage = pct
			kviRep.Status = repStatus
			if consistent {
				consistentReps++
			}

			onlineReps++
		case lhv1beta2.InstanceStateError:
			kviRep.Status = types.StorageVolumeReplicaStatusFailed
		case lhv1beta2.InstanceStateStopped:
			kviRep.Status = types.StorageVolumeReplicaStatusOffline
		case lhv1beta2.InstanceStateStarting:
			kviRep.Status = types.StorageVolumeReplicaStatusStarting
		case lhv1beta2.InstanceStateStopping:
			kviRep.Status = types.StorageVolumeReplicaStatusStopping
		case lhv1beta2.InstanceStateUnknown:
			kviRep.Status = types.StorageVolumeReplicaStatusUnknown
		}

		kvi.Replicas = append(kvi.Replicas, kviRep)
	}

	kvi.RobustnessSubstate = robustnessSubstate(kvi.Robustness, onlineReps, consistentReps)
	return kvi, nil
}

// populateKVIFromPVCName uses the longhorn api to retrieve volume and replica health
// to be sent out to the controller as info messages
func populateKVIFromPVCName(ctx context.Context, kvi *types.KubeVolumeInfo) (*types.KubeVolumeInfo, error) {
	config, err := GetKubeConfig()
	if err != nil {
		return kvi, fmt.Errorf("PopulateKVIFromPVCName can't get kubeconfig %v", err)
	}

	clientset, err := kubernetes.NewForConfig(config)
	if err != nil {
		return kvi, fmt.Errorf("PopulateKVIFromPVCName can't get clientset %v", err)
	}

	lhClient, err := versioned.NewForConfig(config)
	if err != nil {
		return kvi, fmt.Errorf("PopulateKVIFromPVCName can't get versioned config: %v", err)
	}

	return populateKVIInner(
		ctx,
		kvi,
		clientset.CoreV1().PersistentVolumeClaims(EVEKubeNameSpace),
		lhClient.LonghornV1beta2().Volumes(longhornNamespace),
		lhClient.LonghornV1beta2().Replicas(longhornNamespace),
		lhClient.LonghornV1beta2().Engines(longhornNamespace),
		func(ctx context.Context, lhVolName string) (int64, error) {
			return longhornVolumeSnapshotBytes(ctx, lhClient, lhVolName)
		},
	)
}

// Return transitionTime and health
func getDsServiceStatus(ctx context.Context, ds appsv1.DaemonSet) (time.Time, types.ServiceStatus) {
	latestTime := time.Time{}

	config, err := GetKubeConfig()
	if err != nil {
		return latestTime, types.ServiceStatusUnset
	}

	clientset, err := kubernetes.NewForConfig(config)
	if err != nil {
		return latestTime, types.ServiceStatusUnset
	}

	//get the matchLabel of the app
	//$ kubectl -n longhorn-system get daemonset/longhorn-manager -o json | jq .spec.selector.matchLabels.app
	//"longhorn-manager"
	matchLabel := ds.Spec.Selector.MatchLabels["app"]

	// get all the pods for that
	//kubectl -n longhorn-system get pods -l app=longhorn-manager
	pods, err := clientset.CoreV1().Pods(longhornNamespace).List(ctx, metav1.ListOptions{
		LabelSelector: "app=" + matchLabel,
	})
	if err != nil {
		return latestTime, types.ServiceStatusUnset
	}

	//get latest health time for that
	for _, pod := range pods.Items {
		for _, condition := range pod.Status.Conditions {
			if condition.Type == "Ready" && condition.Status == "True" {
				if condition.LastTransitionTime.Compare(latestTime) == 1 {
					latestTime = condition.LastTransitionTime.Time
				}
			}
		}
	}
	if ds.Status.NumberReady == ds.Status.DesiredNumberScheduled {
		return latestTime, types.ServiceStatusHealthy
	}
	if ds.Status.NumberReady == 0 {
		return latestTime, types.ServiceStatusFailed
	}
	return latestTime, types.ServiceStatusDegraded
}

// longhornStorageUnschedulable reports whether any Longhorn node has a disk
// whose "Schedulable" condition is False. Longhorn flips that condition to
// False (reason "DiskPressure") once a disk's available space falls below its
// storage-minimal-available floor - the state a too-small /persist reaches on
// EVE-k, where the longhorn-manager pods stay Ready but no replica can be
// placed. The returned string (node/disk/reason) is for logging only; it is
// not propagated in KubeStorageInfo.
func longhornStorageUnschedulable(ctx context.Context) (bool, string) {
	config, err := GetKubeConfig()
	if err != nil {
		return false, ""
	}
	lhClient, err := versioned.NewForConfig(config)
	if err != nil {
		return false, ""
	}
	nodes, err := lhClient.LonghornV1beta2().Nodes(longhornNamespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return false, ""
	}
	return unschedulableLonghornDisk(nodes.Items)
}

// unschedulableLonghornDisk is longhornStorageUnschedulable for a list of
// Longhorn nodes. A disk whose scheduling is disabled, or on a node whose
// scheduling is disabled, is skipped: no replica is meant to land there, so
// its condition says nothing about the cluster's storage. That is the
// tie-breaker, whose disk Longhorn marks unschedulable since it runs no
// longhorn-manager.
func unschedulableLonghornDisk(nodes []lhv1beta2.Node) (bool, string) {
	for _, node := range nodes {
		if !node.Spec.AllowScheduling {
			continue
		}
		for diskName, ds := range node.Status.DiskStatus {
			if ds == nil {
				continue
			}
			if disk, ok := node.Spec.Disks[diskName]; !ok || !disk.AllowScheduling {
				continue
			}
			for _, cond := range ds.Conditions {
				if cond.Type == lhv1beta2.DiskConditionTypeSchedulable &&
					cond.Status == lhv1beta2.ConditionStatusFalse {
					return true, fmt.Sprintf("node %s disk %s unschedulable: %s",
						node.ObjectMeta.Name, diskName, cond.Reason)
				}
			}
		}
	}
	return false, ""
}

// PopulateKSI retrieve cluster-wide PVC health data which
// will be sent out to the controller as info messages. All its API
// calls share ctx, so the caller bounds the whole collection.
func PopulateKSI(ctx context.Context) (types.KubeStorageInfo, error) {
	ksi := types.KubeStorageInfo{}
	apiExists, err := longhornAPIExists()
	if err != nil {
		return ksi, err
	}
	if !apiExists {
		return ksi, nil
	}

	config, err := GetKubeConfig()
	if err != nil {
		return ksi, fmt.Errorf("PopulateKSI can't get kubeconfig %v", err)
	}

	clientset, err := kubernetes.NewForConfig(config)
	if err != nil {
		return ksi, fmt.Errorf("PopulateKSI can't get clientset %v", err)
	}

	daemonsets, err := clientset.AppsV1().DaemonSets(longhornNamespace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return ksi, fmt.Errorf("PopulateKSI failed to list longhorn daemonsets: %v", err)
	}
	ksi.Health = types.ServiceStatusHealthy
	for _, ds := range daemonsets.Items {
		healthTime, dsStat := getDsServiceStatus(ctx, ds)
		ksi.Health = min(ksi.Health, dsStat)
		ksi.TransitionTime = healthTime
	}

	// The daemonset check above only sees pod readiness; an unschedulable disk
	// (too-small /persist) leaves pods Ready but no replica placeable, so fold
	// that into the reported health.
	if unschedulable, _ := longhornStorageUnschedulable(ctx); unschedulable {
		ksi.Health = min(ksi.Health, types.ServiceStatusDegraded)
	}

	pvcs, err := clientset.CoreV1().PersistentVolumeClaims(EVEKubeNameSpace).List(ctx, metav1.ListOptions{})
	if err != nil {
		return ksi, fmt.Errorf("PopulateKSI can't get pvcs err:%v", err)
	}
	for _, pvc := range pvcs.Items {
		kvi := &types.KubeVolumeInfo{Name: pvc.ObjectMeta.Name}
		kvi, err := populateKVIFromPVCName(ctx, kvi)
		if err != nil {
			return ksi, fmt.Errorf("PopulateKSI can't get kvi: %v", err)
		}
		kvi.VolumeID, _ = strings.CutSuffix(kvi.Name, "-pvc-0")

		ksi.Volumes = append(ksi.Volumes, *kvi)
	}
	return ksi, nil
}

// lhReplicaUnhealthyReason returns why a replica fails longhorn-manager's
// isHealthyAndActiveReplica, or "" if it passes.
func lhReplicaUnhealthyReason(r *lhv1beta2.Replica) string {
	switch {
	case r.Spec.HealthyAt == "":
		return "HealthyAt empty"
	case r.Spec.FailedAt != "":
		return "FailedAt set"
	case !r.Spec.Active:
		return "inactive"
	}
	return ""
}

// lhReplicaUnsafeAsLastReason returns why a replica fails longhorn-manager's
// isSafeAsLastReplica, or "" if it passes. A timestamp parse error is not safe.
func lhReplicaUnsafeAsLastReason(r *lhv1beta2.Replica) string {
	if reason := lhReplicaUnhealthyReason(r); reason != "" {
		return reason
	}
	if r.Spec.LastFailedAt == "" {
		return ""
	}
	lastHealthy, err := time.Parse(time.RFC3339, r.Spec.LastHealthyAt)
	if err != nil {
		return fmt.Sprintf("LastHealthyAt unparsable: %v", err)
	}
	lastFailed, err := time.Parse(time.RFC3339, r.Spec.LastFailedAt)
	if err != nil {
		return fmt.Sprintf("LastFailedAt unparsable: %v", err)
	}
	if !lastHealthy.After(lastFailed) {
		return "LastFailedAt after LastHealthyAt"
	}
	return ""
}

// lhVolSurvivingReplicas returns the replicas in repList which are off failedNode
// and safe to keep as the volume's last replica once failedNode's replicas are deleted.
func lhVolSurvivingReplicas(log *base.LogObject, repList *lhv1beta2.ReplicaList, failedNode string) []lhv1beta2.Replica {
	if repList == nil {
		return nil
	}
	var survivors []lhv1beta2.Replica
	for i := range repList.Items {
		r := &repList.Items[i]
		if r.Spec.NodeID == failedNode || r.Status.OwnerID == failedNode {
			continue
		}
		if reason := lhReplicaUnsafeAsLastReason(r); reason != "" {
			log.Noticef("lhVolSurvivingReplicas replica:%s nodeID:%s ownerID:%s rejected: %s",
				r.ObjectMeta.Name, r.Spec.NodeID, r.Status.OwnerID, reason)
			continue
		}
		survivors = append(survivors, *r)
	}
	return survivors
}

// LonghornReplicaList returns the replica for a given longhorn volume which is hosted on a given kubernetes node
func LonghornReplicaList(ownerNodeName string, longhornVolName string) (*lhv1beta2.ReplicaList, error) {
	apiExists, err := longhornAPIExists()
	if err != nil {
		return &lhv1beta2.ReplicaList{}, err
	}
	if !apiExists {
		return &lhv1beta2.ReplicaList{}, nil
	}

	config, err := GetKubeConfig()
	if err != nil {
		return nil, fmt.Errorf("LonghornReplicaList can't get versioned config: %v", err)
	}

	lhClient, err := versioned.NewForConfig(config)
	if err != nil {
		return nil, fmt.Errorf("LonghornReplicaList can't get versioned config: %v", err)
	}

	lhCtx, lhCancel := context.WithTimeout(context.Background(), kubeAPITimeout)
	defer lhCancel()
	return lhReplicaListInner(lhCtx, lhClient.LonghornV1beta2().Replicas(longhornNamespace), ownerNodeName, longhornVolName)
}

// lhReplicaListInner lists replicas filtered by node and volume label, either may be empty.
func lhReplicaListInner(ctx context.Context, lhReplicas lhReplicaLister,
	ownerNodeName string, longhornVolName string) (*lhv1beta2.ReplicaList, error) {
	labelSelectors := []string{}
	if ownerNodeName != "" {
		labelSelectors = append(labelSelectors, "longhornnode="+ownerNodeName)
	}
	if longhornVolName != "" {
		labelSelectors = append(labelSelectors, "longhornvolume="+longhornVolName)
	}
	replicas, err := lhReplicas.List(ctx, metav1.ListOptions{
		LabelSelector: strings.Join(labelSelectors, ","),
	})
	if err != nil {
		// No replicas or no replicas crd is not a reason to error:
		// eg. the server could not find the requested resource (get replicas.longhorn.io)
		// return empty list instead of error
		if k8serrors.IsNotFound(err) {
			return &lhv1beta2.ReplicaList{}, nil
		}
		return nil, fmt.Errorf("LonghornReplicaList labelSelector:%s can't get replicas: %v", strings.Join(labelSelectors, ","), err)
	}
	return replicas, nil
}

// longhornReplicaDelete deletes replicas for a given longhorn volume which is hosted on a given kubernetes node
func longhornReplicaDelete(lhRepName string) error {
	apiExists, err := longhornAPIExists()
	if err != nil {
		return err
	}
	if !apiExists {
		return nil
	}

	config, err := GetKubeConfig()
	if err != nil {
		return err
	}

	lhClient, err := versioned.NewForConfig(config)
	if err != nil {
		return err
	}

	gracePeriod := int64(0)
	propagationPolicy := metav1.DeletePropagationBackground
	ctx, cancel := context.WithTimeout(context.Background(), kubeAPITimeout)
	defer cancel()
	err = lhClient.LonghornV1beta2().Replicas(longhornNamespace).Delete(ctx, lhRepName, metav1.DeleteOptions{
		GracePeriodSeconds: &gracePeriod,
		PropagationPolicy:  &propagationPolicy,
	})

	return err
}

// lhSpecMergePatch returns a JSON merge patch that sets only the given
// spec fields. pillar's Longhorn types can be older than the Longhorn
// it runs against; a full-object Update would send every field those
// types lack as absent and so clear it. A patch names only the fields
// pillar means to change.
func lhSpecMergePatch(spec map[string]interface{}) ([]byte, error) {
	return json.Marshal(map[string]interface{}{"spec": spec})
}

// lhVolumeNodePatch is the patch longhornVolumeSetNode applies to a
// volume. Longhorn's webhook rejects any update that leaves a volume
// without a backup target, which volumes migrated from Longhorn
// before v1.7 have, so the default target is set along with the node.
func lhVolumeNodePatch(vol *lhv1beta2.Volume, kubeNodeName string) ([]byte, error) {
	spec := map[string]interface{}{"nodeID": kubeNodeName}
	if vol.Spec.BackupTargetName == "" {
		spec["backupTargetName"] = "default"
	}
	return lhSpecMergePatch(spec)
}

// longhornVolumeSetNode points a volume and its engines at kubeNodeName.
// Volume and engine status belong to longhorn-manager, which updates
// them through the status subresource once the spec moves.
func longhornVolumeSetNode(lhVolName string, kubeNodeName string) error {
	apiExists, err := longhornAPIExists()
	if err != nil {
		return err
	}
	if !apiExists {
		return nil
	}

	config, err := GetKubeConfig()
	if err != nil {
		return err
	}

	lhClient, err := versioned.NewForConfig(config)
	if err != nil {
		return err
	}

	volumes := lhClient.LonghornV1beta2().Volumes(longhornNamespace)
	getCtx, getCancel := context.WithTimeout(context.Background(), kubeAPITimeout)
	vol, err := volumes.Get(getCtx, lhVolName, metav1.GetOptions{})
	getCancel()
	if err != nil {
		return err
	}
	volPatch, err := lhVolumeNodePatch(vol, kubeNodeName)
	if err != nil {
		return err
	}
	patchCtx, patchCancel := context.WithTimeout(context.Background(), kubeAPITimeout)
	_, err = volumes.Patch(patchCtx, lhVolName, ktypes.MergePatchType, volPatch,
		metav1.PatchOptions{})
	patchCancel()
	if err != nil {
		return fmt.Errorf("patch volume %s: %w", lhVolName, err)
	}

	engines := lhClient.LonghornV1beta2().Engines(longhornNamespace)
	listCtx, listCancel := context.WithTimeout(context.Background(), kubeAPITimeout)
	engineList, err := engines.List(listCtx, metav1.ListOptions{})
	listCancel()
	if err != nil {
		return fmt.Errorf("list engines: %w", err)
	}
	engPatch, err := lhSpecMergePatch(map[string]interface{}{"nodeID": kubeNodeName})
	if err != nil {
		return err
	}
	for _, eng := range engineList.Items {
		if eng.Spec.VolumeName != lhVolName {
			continue
		}
		engCtx, engCancel := context.WithTimeout(context.Background(), kubeAPITimeout)
		_, err := engines.Patch(engCtx, eng.Name, ktypes.MergePatchType, engPatch,
			metav1.PatchOptions{})
		engCancel()
		if err != nil {
			return fmt.Errorf("patch engine %s: %w", eng.Name, err)
		}
	}
	return nil
}

// SetLonghornNodeDiskReserved sets StorageReserved on every disk of the named Longhorn node.
// It reads the node on every call and only issues an Update when a disk differs from
// reservedBytes, so it is cheap to call repeatedly and is meant to be driven as a standing
// reconcile rather than once per boot. Longhorn recreates the node object (with its own
// 30% default reservation) whenever the node leaves and rejoins the cluster, and only a
// standing reconcile notices that.
//
// Returns (true, nil) when an Update was issued, (false, nil) when the node already matched,
// when Longhorn is not installed yet, or when the Longhorn node object does not exist yet.
//
// This function deliberately makes no attempt to recognize tie-breaker nodes. Callers must
// skip those themselves using EdgeNodeClusterConfig.IsTieBreakerNode: a node's Longhorn
// Schedulable condition is not a usable proxy, since Longhorn sets it False for any
// Kubernetes cordon — including the boot-time cordon every node passes through.
func SetLonghornNodeDiskReserved(nodeName string, reservedBytes int64) (bool, error) {
	apiExists, err := longhornAPIExists()
	if !apiExists && err == nil {
		// Longhorn may not yet be installed on this boot yet
		return false, nil
	}
	if err != nil {
		return false, err
	}

	config, err := GetKubeConfig()
	if err != nil {
		return false, fmt.Errorf("SetLonghornNodeDiskReserved: kubeconfig: %v", err)
	}
	lhClient, err := versioned.NewForConfig(config)
	if err != nil {
		return false, fmt.Errorf("SetLonghornNodeDiskReserved: versioned client: %v", err)
	}

	lhCtx, lhCancel := context.WithTimeout(context.Background(), kubeAPITimeout)
	defer lhCancel()
	return setLonghornNodeDiskReservedInner(lhCtx, nodeName, reservedBytes,
		lhClient.LonghornV1beta2().Nodes(longhornNamespace))
}

// setLonghornNodeDiskReservedInner is the testable core of SetLonghornNodeDiskReserved.
// All Longhorn node I/O is injected through the nodes interface argument so unit tests
// can supply hand-written mocks without a live cluster. The returned bool reports
// whether an Update was issued, so a steady state costs one Get per call.
func setLonghornNodeDiskReservedInner(ctx context.Context, nodeName string,
	reservedBytes int64, nodes lhNodeGetUpdater) (bool, error) {
	node, err := nodes.Get(ctx, nodeName, metav1.GetOptions{})
	if err != nil {
		if k8serrors.IsNotFound(err) {
			return false, nil
		}
		return false, fmt.Errorf("SetLonghornNodeDiskReserved: get node %s: %v", nodeName, err)
	}

	changed := false
	for key, disk := range node.Spec.Disks {
		if disk.StorageReserved != reservedBytes {
			disk.StorageReserved = reservedBytes
			node.Spec.Disks[key] = disk
			changed = true
		}
	}
	if !changed {
		// Already in sync; nothing to write.
		return false, nil
	}

	_, err = nodes.Update(ctx, node, metav1.UpdateOptions{})
	if err != nil {
		return false, fmt.Errorf("SetLonghornNodeDiskReserved: update node %s: %v", nodeName, err)
	}
	return true, nil
}

// longhornAPIExists will check for longhorn components installed and set
// a flag in this module to gate all API access.  In some configurations
// it is possible that longhorn is not installed but this intended configuration
// is not known until runtime at some time after first boot.  In the reverse situation
// it is possible there can be a long delay at runtime until longhorn installation
// has completed.
func longhornAPIExists() (bool, error) {
	cs, err := GetClientSet()
	if err != nil {
		return false, err
	}

	lhCtx, lhCancel := context.WithTimeout(context.Background(), kubeAPITimeout)
	defer lhCancel()

	// If the longhorn-system namespace exists then we should expect the longhorn api endpoint is available.
	ns, err := cs.CoreV1().Namespaces().Get(lhCtx, longhornNamespace, metav1.GetOptions{})
	if err != nil {
		if k8serrors.IsNotFound(err) {
			return false, nil
		}
		return false, err
	}
	if ns == nil {
		return false, nil
	}
	return true, nil
}

func lhVolGet(lhVolName string) (*lhv1beta2.Volume, error) {
	apiExists, err := longhornAPIExists()
	if err != nil {
		return nil, err
	}
	if !apiExists {
		return nil, fmt.Errorf("lhVolGet: longhorn API not registered")
	}

	config, err := GetKubeConfig()
	if err != nil {
		return nil, fmt.Errorf("lhVolGet can't get kubeconfig %v", err)
	}

	lhClient, err := versioned.NewForConfig(config)
	if err != nil {
		return nil, fmt.Errorf("lhVolGet can't get versioned config: %v", err)
	}

	// Don't allow a k8s api timeout keep us waiting forever, set this one explicitly as its used in metrics path
	shortContext, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	lhVol, err := lhClient.LonghornV1beta2().Volumes(longhornNamespace).Get(shortContext, lhVolName, metav1.GetOptions{})
	if err != nil || lhVol == nil {
		return nil, fmt.Errorf("lhVolGet can't get lh vol err:%v", err)
	}

	return lhVol, nil
}

func lhEiDeployedOnNode(lhEiName string, nodeName string) (deployed bool, err error) {
	apiExists, err := longhornAPIExists()
	if err != nil {
		return false, err
	}
	if !apiExists {
		return false, fmt.Errorf("lhEiDeployedOnNode: longhorn API not registered")
	}

	config, err := GetKubeConfig()
	if err != nil {
		return false, fmt.Errorf("lhEiDeployedOnNode can't get kubeconfig %v", err)
	}

	lhClient, err := versioned.NewForConfig(config)
	if err != nil {
		return false, fmt.Errorf("lhEiDeployedOnNode can't get versioned config: %v", err)
	}

	// Don't allow a k8s api timeout keep us waiting forever, set this one explicitly as its used in metrics path
	shortContext, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	eiList, err := lhClient.LonghornV1beta2().EngineImages(longhornNamespace).List(shortContext, metav1.ListOptions{})
	if err != nil || eiList == nil {
		return false, fmt.Errorf("lhEiDeployedOnNode can't get lh ei err:%v", err)
	}

	for _, ei := range eiList.Items {
		if ei.Spec.Image != lhEiName {
			continue
		}
		ndm := ei.Status.NodeDeploymentMap
		val, exists := ndm[nodeName]
		if !exists {
			return false, fmt.Errorf("engineimage deployment map missing node:%s", nodeName)
		}
		return val, nil
	}

	return false, fmt.Errorf("no engineimage for image:%s", lhEiName)
}
