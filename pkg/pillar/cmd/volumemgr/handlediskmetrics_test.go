// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package volumemgr

import (
	"slices"
	"sort"
	"testing"

	"github.com/lf-edge/eve/pkg/pillar/base"
	"github.com/lf-edge/eve/pkg/pillar/pubsub"
	"github.com/lf-edge/eve/pkg/pillar/types"
	"github.com/sirupsen/logrus"
)

// A listing that succeeded unpublishes what the previous listing of its
// group found and it did not. A group whose listing failed keeps its
// metrics, and the metrics in no group, a reported path or a PVC, are never
// touched.
func TestUnpublishGoneDiskMetrics(t *testing.T) {
	log = base.NewSourceLogObject(logrus.StandardLogger(), "test-volumemgr", 0)
	ps := pubsub.New(pubsub.NewMemoryDriver(), logrus.StandardLogger(), log)
	pub, err := ps.NewPublication(pubsub.PublicationOptions{
		AgentName: agentName,
		TopicType: types.DiskMetric{},
	})
	if err != nil {
		t.Fatalf("NewPublication(DiskMetric): %v", err)
	}
	ctx := &volumemgrContext{pubDiskMetric: pub}

	metrics := func(paths ...string) []*types.DiskMetric {
		list := []*types.DiskMetric{}
		for _, p := range paths {
			list = append(list, &types.DiskMetric{DiskPath: p})
		}
		return list
	}
	list := func(group diskScanGroup, paths ...string) {
		found := metrics(paths...)
		publishDiskMetrics(ctx, found...)
		unpublishGoneDiskMetrics(ctx, group, found)
	}
	expect := func(step string, want ...string) {
		t.Helper()
		var got []string
		for _, item := range pub.GetAll() {
			got = append(got, item.(types.DiskMetric).DiskPath)
		}
		sort.Strings(got)
		sort.Strings(want)
		if !slices.Equal(got, want) {
			t.Fatalf("%s: published %v, want %v", step, got, want)
		}
	}

	publishDiskMetrics(ctx, metrics(types.PersistDir, "sdb-pvc-1")...)
	list(scanBlockDevices, "sda", "sdc")
	list(scanLargeFiles, "/persist/big.img")
	expect("first scan", types.PersistDir, "sdb-pvc-1", "sda", "sdc", "/persist/big.img")

	// sdc was removed; the large-file listing failed this time.
	list(scanBlockDevices, "sda")
	expect("sdc removed", types.PersistDir, "sdb-pvc-1", "sda", "/persist/big.img")

	// The large file was deleted, and the disks' listing failed.
	list(scanLargeFiles)
	expect("file deleted", types.PersistDir, "sdb-pvc-1", "sda")
}
