// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package zedagent

import (
	"testing"

	uuid "github.com/satori/go.uuid"
	"github.com/sirupsen/logrus"

	"github.com/lf-edge/eve/pkg/pillar/base"
	"github.com/lf-edge/eve/pkg/pillar/localcommand"
	"github.com/lf-edge/eve/pkg/pillar/pubsub"
	"github.com/lf-edge/eve/pkg/pillar/types"
)

// An app stopped for a device operation is marked as such in the same
// publication that stops it; an app the user had already stopped is left
// alone, so it keeps no claim on its resources.
func TestShutdownAppsMarksTheStop(t *testing.T) {
	logger = logrus.StandardLogger()
	log = base.NewSourceLogObject(logger, "zedagent", 1234)
	ps := pubsub.New(pubsub.NewMemoryDriver(), logger, log)
	pub, err := ps.NewPublication(pubsub.PublicationOptions{
		AgentName: agentName,
		TopicType: types.AppInstanceConfig{},
	})
	if err != nil {
		t.Fatal(err)
	}
	zedagentCtx := &zedagentContext{}
	getconfigCtx := &getconfigContext{
		zedagentCtx:          zedagentCtx,
		pubAppInstanceConfig: pub,
	}
	getconfigCtx.localCmdAgent = localcommand.NewLocalCmdAgent(
		localcommand.ConstructorArgs{
			Log:         log,
			Watchdog:    ps,
			ConfigAgent: zedagentCtx,
		})

	running := types.AppInstanceConfig{DisplayName: "running", Activate: true}
	running.UUIDandVersion.UUID = uuid.NewV5(uuid.NamespaceOID, "running")
	stopped := types.AppInstanceConfig{DisplayName: "stopped"}
	stopped.UUIDandVersion.UUID = uuid.NewV5(uuid.NamespaceOID, "stopped")
	for _, c := range []types.AppInstanceConfig{running, stopped} {
		if err := pub.Publish(c.Key(), c); err != nil {
			t.Fatal(err)
		}
	}

	if n := shutdownApps(getconfigCtx, false); n != 0 {
		t.Fatalf("shutdownApps deferred %d apps, want 0", n)
	}

	get := func(key string) types.AppInstanceConfig {
		c, err := pub.Get(key)
		if err != nil {
			t.Fatal(err)
		}
		return c.(types.AppInstanceConfig)
	}
	if c := get(running.Key()); c.Activate || !c.StopForDeviceOperation {
		t.Errorf("running app: Activate %v, StopForDeviceOperation %v; want false, true",
			c.Activate, c.StopForDeviceOperation)
	}
	if c := get(stopped.Key()); c.Activate || c.StopForDeviceOperation {
		t.Errorf("stopped app: Activate %v, StopForDeviceOperation %v; want false, false",
			c.Activate, c.StopForDeviceOperation)
	}
}
