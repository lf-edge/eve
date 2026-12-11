// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package tiebreaker

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/lf-edge/eve/pkg/kube/kube-init/encconfig"
	"github.com/lf-edge/eve/pkg/pillar/types"
	uuid "github.com/satori/go.uuid"
	appsv1 "k8s.io/api/apps/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

func TestStatusIsSelf(t *testing.T) {
	cases := []struct {
		tie, self string
		want      bool
	}{
		{"abc-123", "abc-123", true},
		{"abc-123", "def-456", false},
		{"", "abc-123", false},
		{"abc-123", "", false},
	}
	for _, c := range cases {
		if got := StatusIsSelf(c.tie, c.self); got != c.want {
			t.Errorf("StatusIsSelf(%q, %q) = %v, want %v",
				c.tie, c.self, got, c.want)
		}
	}
}

func TestNodeSelectorPatch(t *testing.T) {
	got := nodeSelectorPatch("tie-breaker-node", "false")
	want := `{"spec":{"template":{"spec":{"nodeSelector":{"tie-breaker-node":"false"}}}}}`
	if got != want {
		t.Errorf("nodeSelectorPatch = %q, want %q", got, want)
	}
	// JSON round-trips clean.
	var sink map[string]interface{}
	if err := json.Unmarshal([]byte(got), &sink); err != nil {
		t.Errorf("patch is not valid JSON: %v", err)
	}
}

// TestConfigIsSetAndGet covers the ConfigIsSet/ConfigGetNodeUUID
// branches via the encconfig package's test helpers. ResetForTest
// in t.Cleanup pins isolation between cases.
func TestConfigIsSetAndGet(t *testing.T) {
	want := uuid.FromStringOrNil("11111111-2222-3333-4444-555555555555")

	cases := []struct {
		name string
		seed *types.EdgeNodeClusterConfig // nil = no delivery
		set  bool
		uuid string
		err  bool
	}{
		{
			name: "no delivery",
			set:  false,
			err:  true,
		},
		{
			name: "TieBreakerNodeID absent",
			seed: &types.EdgeNodeClusterConfig{},
			set:  false,
			err:  true,
		},
		{
			name: "TieBreakerNodeID has nil UUID",
			seed: &types.EdgeNodeClusterConfig{
				TieBreakerNodeID: types.UUIDandVersion{},
			},
			set: false,
			err: true,
		},
		{
			name: "TieBreakerNodeID set",
			seed: &types.EdgeNodeClusterConfig{
				TieBreakerNodeID: types.UUIDandVersion{UUID: want},
			},
			set:  true,
			uuid: want.String(),
			err:  false,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			encconfig.ResetForTest()
			t.Cleanup(encconfig.ResetForTest)
			if c.seed != nil {
				encconfig.SetForTest(*c.seed)
			}
			if got := ConfigIsSet(); got != c.set {
				t.Errorf("ConfigIsSet() = %v, want %v", got, c.set)
			}
			got, err := ConfigGetNodeUUID()
			if (err != nil) != c.err {
				t.Errorf("ConfigGetNodeUUID err = %v, wantErr = %v", err, c.err)
			}
			if !c.err && got != c.uuid {
				t.Errorf("ConfigGetNodeUUID = %q, want %q", got, c.uuid)
			}
		})
	}
}

// TestLonghornNodeDisksParsing covers the JSON shape we depend on
// from `kubectl get nodes.longhorn.io -o json`.
func TestLonghornNodeDisksParsing(t *testing.T) {
	body := `{
		"spec": {
			"disks": {
				"default-disk-1": {"path": "/var/lib/longhorn"},
				"ssd-disk-2":     {"path": "/mnt/ssd"}
			}
		}
	}`
	var n longhornNodeDisks
	if err := json.Unmarshal([]byte(body), &n); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(n.Spec.Disks) != 2 {
		t.Errorf("got %d disks, want 2", len(n.Spec.Disks))
	}
	if _, ok := n.Spec.Disks["default-disk-1"]; !ok {
		t.Errorf("missing default-disk-1")
	}
	if _, ok := n.Spec.Disks["ssd-disk-2"]; !ok {
		t.Errorf("missing ssd-disk-2")
	}
}

// TestPackageDocMentionsClusterNodeCount is a trivial guard — if
// someone changes clusterNodeCount they should also update the
// package doc.
func TestClusterNodeCountIsThree(t *testing.T) {
	if clusterNodeCount != 3 {
		t.Errorf("clusterNodeCount = %d, want 3 (three-node HA cluster)",
			clusterNodeCount)
	}
	// Spot-check that downstream string formatting hasn't drifted.
	if !strings.Contains(nodeSelectorPatch("a", "b"), `"a":"b"`) {
		t.Errorf("nodeSelectorPatch shape changed")
	}
}

func TestTieBreakerUnset(t *testing.T) {
	cases := []struct {
		name string
		obj  map[string]interface{}
		want bool
	}{
		{"no infra", map[string]interface{}{"spec": map[string]interface{}{}}, false},
		{"other keys only", map[string]interface{}{"spec": map[string]interface{}{
			"infra": map[string]interface{}{"nodeSelector": map[string]interface{}{
				"kubernetes.io/os": "linux"}}}}, false},
		{"tie-breaker true", map[string]interface{}{"spec": map[string]interface{}{
			"infra": map[string]interface{}{"nodeSelector": map[string]interface{}{
				tieBreakerNodeLabel: tieBreakerLabelSet}}}}, false},
		{"tie-breaker false", map[string]interface{}{"spec": map[string]interface{}{
			"infra": map[string]interface{}{"nodeSelector": map[string]interface{}{
				"kubernetes.io/os": "linux", tieBreakerNodeLabel: tieBreakerLabelUnset}}}}, true},
	}
	for _, tc := range cases {
		if got := tieBreakerUnset(tc.obj, "spec", "infra", "nodeSelector"); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestIsLonghornEngineImageDaemonSet covers which longhorn-system
// DaemonSets the re-apply after a Longhorn upgrade leaves alone.
func TestIsLonghornEngineImageDaemonSet(t *testing.T) {
	cases := []struct {
		name   string
		labels map[string]string
		want   bool
	}{
		{"longhorn-manager", map[string]string{"app": "longhorn-manager"}, false},
		{"longhorn-csi-plugin", nil, false},
		{"engine-image-ei-0b2d1ad5", nil, true},
		{"renamed", map[string]string{"longhorn.io/component": "engine-image"}, true},
		{"other", map[string]string{"longhorn.io/component": "instance-manager"}, false},
	}
	for _, c := range cases {
		ds := &appsv1.DaemonSet{ObjectMeta: metav1.ObjectMeta{
			Name: c.name, Labels: c.labels,
		}}
		if got := isLonghornEngineImageDaemonSet(ds); got != c.want {
			t.Errorf("isLonghornEngineImageDaemonSet(%s, %v) = %v, want %v",
				c.name, c.labels, got, c.want)
		}
	}
}

// lhNode builds a Longhorn node object as the API returns it.
func lhNode(sched bool, disks map[string]bool, status map[string]interface{}) map[string]interface{} {
	spec := map[string]interface{}{"allowScheduling": sched}
	specDisks := map[string]interface{}{}
	for name, diskSched := range disks {
		specDisks[name] = map[string]interface{}{"allowScheduling": diskSched}
	}
	spec["disks"] = specDisks
	obj := map[string]interface{}{"spec": spec}
	if status != nil {
		obj["status"] = status
	}
	return obj
}

func condition(typ, status string) map[string]interface{} {
	return map[string]interface{}{"type": typ, "status": status}
}

// TestLonghornNodeRepairFor covers the tie-breaker Longhorn node states:
// one whose manager left before its first sync, one kube-init recreated
// after a delete, and one synced with scheduling disabled.
func TestLonghornNodeRepairFor(t *testing.T) {
	cases := []struct {
		name        string
		obj         map[string]interface{}
		missingDisk []string
		missingMP   bool
		schedulable bool
	}{
		{
			name: "manager left before first sync",
			obj: lhNode(true, map[string]bool{"default-disk-1": true}, map[string]interface{}{
				"diskStatus": nil,
				"conditions": []interface{}{condition("Ready", "False"), condition("Schedulable", "False")},
			}),
			missingDisk: []string{"default-disk-1"},
			missingMP:   true,
			schedulable: true,
		},
		{
			name:        "recreated by kube-init",
			obj:         lhNode(true, nil, nil),
			missingMP:   true,
			schedulable: true,
		},
		{
			name: "synced, scheduling disabled",
			obj: lhNode(false, map[string]bool{"default-disk-1": false}, map[string]interface{}{
				"diskStatus": map[string]interface{}{"default-disk-1": map[string]interface{}{}},
				"conditions": []interface{}{condition("Ready", "False"), condition("MountPropagation", "True")},
			}),
		},
		{
			name: "disk still schedulable",
			obj: lhNode(false, map[string]bool{"default-disk-1": true}, map[string]interface{}{
				"diskStatus": map[string]interface{}{"default-disk-1": map[string]interface{}{}},
				"conditions": []interface{}{condition("MountPropagation", "True")},
			}),
			schedulable: true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := longhornNodeRepairFor(c.obj)
			if strings.Join(r.missingDiskStatus, ",") != strings.Join(c.missingDisk, ",") {
				t.Errorf("missingDiskStatus = %v, want %v", r.missingDiskStatus, c.missingDisk)
			}
			if r.missingMountProp != c.missingMP {
				t.Errorf("missingMountProp = %v, want %v", r.missingMountProp, c.missingMP)
			}
			if r.schedulable != c.schedulable {
				t.Errorf("schedulable = %v, want %v", r.schedulable, c.schedulable)
			}
		})
	}
}

// TestAddLonghornNodeStatus pins that recording the missing status
// leaves nothing for a second pass and keeps the existing conditions.
func TestAddLonghornNodeStatus(t *testing.T) {
	for name, obj := range map[string]map[string]interface{}{
		"manager left before first sync": lhNode(true, map[string]bool{"default-disk-1": true},
			map[string]interface{}{
				"diskStatus": nil,
				"conditions": []interface{}{condition("Ready", "False")},
			}),
		"recreated by kube-init": lhNode(true, nil, nil),
	} {
		t.Run(name, func(t *testing.T) {
			r := longhornNodeRepairFor(obj)
			if err := addLonghornNodeStatus(obj, r, time.Unix(0, 0)); err != nil {
				t.Fatalf("addLonghornNodeStatus: %v", err)
			}
			if after := longhornNodeRepairFor(obj); after.statusNeeded() {
				t.Errorf("status still needed after repair: %+v", after)
			}
			conditions, _, _ := unstructured.NestedSlice(obj, "status", "conditions")
			if len(r.missingDiskStatus) > 0 && len(conditions) != 2 {
				t.Errorf("conditions = %v, want Ready kept and MountPropagation added", conditions)
			}
		})
	}
}

// TestLonghornConfigReapplySkipsWithoutTieBreaker pins that a
// cluster with no tie-breaker configured is left untouched, without
// any API call.
func TestLonghornConfigReapplySkipsWithoutTieBreaker(t *testing.T) {
	encconfig.ResetForTest()
	t.Cleanup(encconfig.ResetForTest)
	applied, err := LonghornConfigReapply(context.Background())
	if err != nil || applied {
		t.Errorf("LonghornConfigReapply = (%v, %v), want (false, nil)", applied, err)
	}
}

// TestLonghornNodeReconcileSkipsWithoutTieBreaker pins the same for the
// per-tick Longhorn node reconcile.
func TestLonghornNodeReconcileSkipsWithoutTieBreaker(t *testing.T) {
	encconfig.ResetForTest()
	t.Cleanup(encconfig.ResetForTest)
	if err := LonghornNodeReconcile(context.Background(), "self"); err != nil {
		t.Errorf("LonghornNodeReconcile = %v, want nil", err)
	}
}
