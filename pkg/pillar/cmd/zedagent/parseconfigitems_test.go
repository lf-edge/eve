// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package zedagent

import (
	"testing"

	// revive:disable:dot-imports
	. "github.com/onsi/gomega"
	uuid "github.com/satori/go.uuid"

	zconfig "github.com/lf-edge/eve-api/go/config"
	"github.com/lf-edge/eve/pkg/pillar/localcommand"
	"github.com/lf-edge/eve/pkg/pillar/pubsub"
	"github.com/lf-edge/eve/pkg/pillar/types"
)

// localAccessKeys are the three config items with "two defaults": true until
// the device is onboarded, false (the controller's default) afterwards.
var localAccessKeys = []types.GlobalSettingKey{
	types.UsbAccess, types.VgaAccess, types.ConsoleAccess,
}

// setOnboarded makes parseConfigItems see the device as onboarded (or not)
// and restores the previous state when the test ends.
func setOnboarded(t *testing.T, onboarded bool) {
	t.Helper()
	saved := devUUID
	t.Cleanup(func() { devUUID = saved })
	if onboarded {
		devUUID = uuid.FromStringOrNil("6ba7b810-9dad-11d1-80b4-00c04fd430c8")
	} else {
		devUUID = nilUUID
	}
}

func configWithItems(items ...*zconfig.ConfigItem) *zconfig.EdgeDevConfig {
	return &zconfig.EdgeDevConfig{ConfigItems: items}
}

// newItemsGetConfigCtx builds the part of a getconfigContext that
// parseConfigItems reads and writes: the global config, its spec map and the
// publication of the result.
func newItemsGetConfigCtx(g *GomegaWithT) *getconfigContext {
	getconfigCtx := initGetConfigCtx(g)
	ps := pubsub.New(pubsub.NewMemoryDriver(), logger, log)
	pubGlobalConfig, err := ps.NewPublication(pubsub.PublicationOptions{
		AgentName: agentName,
		TopicType: types.ConfigItemValueMap{},
	})
	g.Expect(err).To(BeNil())
	zedagentCtx := getconfigCtx.zedagentCtx
	zedagentCtx.pubGlobalConfig = pubGlobalConfig
	zedagentCtx.globalConfig = *types.DefaultConfigItemValueMap()
	zedagentCtx.specMap = types.NewConfigItemSpecMap()
	zedagentCtx.getconfigCtx = getconfigCtx
	getconfigCtx.localCmdAgent = localcommand.NewLocalCmdAgent(
		localcommand.ConstructorArgs{
			Log:         log,
			Watchdog:    ps,
			ConfigAgent: zedagentCtx,
		})
	return getconfigCtx
}

// TestParseConfigItemsAccessDefaultFollowsOnboarding checks that, when the
// config items do not mention them, debug.enable.usb/vga/console default to
// true only while the device is not yet onboarded. Once onboarded the
// controller's default (false) applies whatever the config came from - in
// particular the checkpoint parsed at boot (civmOnly), which used to re-open
// the console on every reboot of an onboarded device.
func TestParseConfigItemsAccessDefaultFollowsOnboarding(t *testing.T) {
	sources := []configSource{fromController, fromLOC, savedConfig, fromBootstrap, civmOnly}
	for _, onboarded := range []bool{false, true} {
		for _, source := range sources {
			name := "not-onboarded/" + source.String()
			if onboarded {
				name = "onboarded/" + source.String()
			}
			t.Run(name, func(t *testing.T) {
				g := NewGomegaWithT(t)
				getconfigCtx := newItemsGetConfigCtx(g)
				setOnboarded(t, onboarded)

				parseConfigItems(getconfigCtx, configWithItems(), source)

				gc := getconfigCtx.zedagentCtx.globalConfig
				for _, key := range localAccessKeys {
					g.Expect(gc.GlobalValueBool(key)).To(Equal(!onboarded),
						"%s should default to %t", key, !onboarded)
				}
			})
		}
	}
}

// TestParseConfigItemsControllerEnablesConsole checks that the controller can
// still open the console explicitly on an onboarded device, and that doing so
// leaves the other two items at their default.
func TestParseConfigItemsControllerEnablesConsole(t *testing.T) {
	g := NewGomegaWithT(t)
	getconfigCtx := newItemsGetConfigCtx(g)
	setOnboarded(t, true)

	parseConfigItems(getconfigCtx, configWithItems(
		&zconfig.ConfigItem{Key: string(types.ConsoleAccess), Value: "true"},
	), fromController)

	gc := getconfigCtx.zedagentCtx.globalConfig
	g.Expect(gc.GlobalValueBool(types.ConsoleAccess)).To(BeTrue())
	g.Expect(gc.GlobalValueBool(types.UsbAccess)).To(BeFalse())
	g.Expect(gc.GlobalValueBool(types.VgaAccess)).To(BeFalse())
	g.Expect(getconfigCtx.zedagentCtx.globalStatus.ConfigItems).To(
		HaveKey(string(types.ConsoleAccess)))
	g.Expect(getconfigCtx.zedagentCtx.globalStatus.ConfigItems[string(types.ConsoleAccess)].Err).
		ToNot(HaveOccurred())
}

// TestParseConfigItemsReappliesDefaultsAfterOnboarding reproduces the boot
// sequence of a device whose controller never sets the access items: the
// pre-onboarding pass opens the console, and the first controller config
// carries the very same (empty) item list. The unchanged item list must not
// short-circuit the parse, otherwise the controller's default is never applied.
func TestParseConfigItemsReappliesDefaultsAfterOnboarding(t *testing.T) {
	g := NewGomegaWithT(t)
	getconfigCtx := newItemsGetConfigCtx(g)

	setOnboarded(t, false)
	parseConfigItems(getconfigCtx, configWithItems(), civmOnly)
	g.Expect(getconfigCtx.zedagentCtx.globalConfig.GlobalValueBool(types.ConsoleAccess)).
		To(BeTrue(), "console open before onboarding")

	setOnboarded(t, true)
	parseConfigItems(getconfigCtx, configWithItems(), fromController)

	gc := getconfigCtx.zedagentCtx.globalConfig
	for _, key := range localAccessKeys {
		g.Expect(gc.GlobalValueBool(key)).To(BeFalse(),
			"%s must follow the controller's default once onboarded", key)
	}
	published, err := getconfigCtx.zedagentCtx.pubGlobalConfig.Get("global")
	g.Expect(err).ToNot(HaveOccurred())
	publishedGC := published.(types.ConfigItemValueMap)
	g.Expect(publishedGC.GlobalValueBool(types.ConsoleAccess)).
		To(BeFalse(), "published GlobalConfig must carry the controller's default")
}

// TestParseConfigItemsUnchangedItemsSkipParsing pins the short-circuit for the
// common case: the same item list from the same situation is not parsed
// again. The sentinel value planted in between survives only if the second
// call returns early.
func TestParseConfigItemsUnchangedItemsSkipParsing(t *testing.T) {
	g := NewGomegaWithT(t)
	getconfigCtx := newItemsGetConfigCtx(g)
	setOnboarded(t, true)
	items := configWithItems(
		&zconfig.ConfigItem{Key: string(types.MetricInterval), Value: "30"},
	)

	parseConfigItems(getconfigCtx, items, fromController)
	g.Expect(getconfigCtx.zedagentCtx.globalConfig.GlobalValueBool(types.ConsoleAccess)).
		To(BeFalse())
	getconfigCtx.zedagentCtx.globalConfig.SetGlobalValueBool(types.ConsoleAccess, true)

	parseConfigItems(getconfigCtx, items, fromController)

	g.Expect(getconfigCtx.zedagentCtx.globalConfig.GlobalValueBool(types.ConsoleAccess)).
		To(BeTrue(), "an unchanged item list must not be parsed again")
}

// setLocalAccessDisabled makes parseConfigItems see /config/local_access_disabled
// as present (or absent) and restores the real check when the test ends.
func setLocalAccessDisabled(t *testing.T, disabled bool) {
	t.Helper()
	saved := localAccessDisabled
	t.Cleanup(func() { localAccessDisabled = saved })
	localAccessDisabled = func() bool { return disabled }
}

// TestParseConfigItemsLocalAccessDisabledFlag checks that with
// /config/local_access_disabled present USB, VGA and console access stay off
// whatever the config items say, before and after onboarding, and that an item
// which tried to enable one of them reports an error back to the controller.
func TestParseConfigItemsLocalAccessDisabledFlag(t *testing.T) {
	g := NewGomegaWithT(t)
	getconfigCtx := newItemsGetConfigCtx(g)
	setLocalAccessDisabled(t, true)

	for _, onboarded := range []bool{false, true} {
		setOnboarded(t, onboarded)
		parseConfigItems(getconfigCtx, configWithItems(
			&zconfig.ConfigItem{Key: string(types.ConsoleAccess), Value: "true"},
			&zconfig.ConfigItem{Key: string(types.UsbAccess), Value: "true"},
			&zconfig.ConfigItem{Key: string(types.MetricInterval), Value: "30"},
		), fromController)

		gc := getconfigCtx.zedagentCtx.globalConfig
		for _, key := range localAccessKeys {
			g.Expect(gc.GlobalValueBool(key)).To(BeFalse(),
				"%s must stay off with local access disabled (onboarded: %t)",
				key, onboarded)
		}
		status := getconfigCtx.zedagentCtx.globalStatus.ConfigItems
		for _, key := range []types.GlobalSettingKey{types.ConsoleAccess, types.UsbAccess} {
			g.Expect(status[string(key)].Err).To(HaveOccurred(),
				"%s=true must be reported as not applied", key)
			g.Expect(status[string(key)].Value).To(Equal("false"))
		}
		g.Expect(status[string(types.MetricInterval)].Err).ToNot(HaveOccurred())
	}
}
