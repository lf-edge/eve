// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package zedagent

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/lf-edge/eve-api/go/metrics"
	"github.com/lf-edge/eve/pkg/pillar/base"
	"github.com/lf-edge/eve/pkg/pillar/pubsub"
	"github.com/lf-edge/eve/pkg/pillar/types"
	"github.com/sirupsen/logrus"
)

// A snapshot of a running app gives a raw volume a qcow2 name, and volumemgr
// moves the disk metric to that name. The status of the app, which zedmanager
// does not refresh while the app runs, still has the raw name. The disk must
// not drop out of the metrics of the app for that.
func TestAppDiskMetricIsFoundUnderTheNameTheVolumeHasNow(t *testing.T) {
	logger = logrus.StandardLogger()
	log = base.NewSourceLogObject(logger, agentName, 0)
	ps := pubsub.New(pubsub.NewMemoryDriver(), logger, log)
	now := filepath.Join(t.TempDir(), "volume#0.qcow2")
	if err := os.WriteFile(now, nil, 0600); err != nil {
		t.Fatal(err)
	}
	before := now[:len(now)-len("qcow2")] + "raw"

	pub, err := ps.NewPublication(pubsub.PublicationOptions{
		AgentName: "volumemgr",
		TopicType: types.AppDiskMetric{},
	})
	if err != nil {
		t.Fatal(err)
	}
	metric := types.AppDiskMetric{DiskPath: now, UsedBytes: 5 << 20}
	if err := pub.Publish(metric.Key(), metric); err != nil {
		t.Fatal(err)
	}
	// Persistent makes Activate fill the subscription synchronously.
	sub, err := ps.NewSubscription(pubsub.SubscriptionOptions{
		AgentName:   "volumemgr",
		MyAgentName: agentName,
		TopicImpl:   types.AppDiskMetric{},
		Persistent:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := sub.Activate(); err != nil {
		t.Fatal(err)
	}
	ctx := &zedagentContext{subAppDiskMetric: sub}

	details := new(metrics.AppDiskMetric)
	if err := getDiskInfo(ctx, types.VolumeRefStatus{ActiveFileLocation: before}, details); err != nil {
		t.Fatal(err)
	}
	if details.Disk != now || details.Used != 5 {
		t.Errorf("getDiskInfo() = %s, %d MB, want %s, 5 MB", details.Disk, details.Used, now)
	}
}
