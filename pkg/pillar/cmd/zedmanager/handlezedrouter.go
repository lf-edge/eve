// Copyright (c) 2017-2018 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package zedmanager

import (
	"bytes"
	"encoding/json"
	"reflect"
	"slices"

	"github.com/lf-edge/eve/pkg/pillar/types"
)

// MaybeAddAppNetworkConfig publishes the AppNetworkConfig of the app. Its
// network adapters are those of the running config, which follow the config
// until the instance starts; after that a change to them reaches zedrouter
// only with the next start, after the domain came down: zedrouter does not
// reconfigure the network underneath the running guest, nor move a VIF that
// domainmgr is tearing down. Everything else, the adapters' ACLs included,
// applies at once.
func MaybeAddAppNetworkConfig(ctx *zedmanagerContext,
	aiConfig types.AppInstanceConfig, aiStatus *types.AppInstanceStatus) {

	key := aiConfig.Key()
	log.Functionf("MaybeAddAppNetworkConfig for %s displayName %s", key,
		aiConfig.DisplayName)
	nc := types.AppNetworkConfig{
		UUIDandVersion:    aiConfig.UUIDandVersion,
		DisplayName:       aiConfig.DisplayName,
		Activate:          effectiveActivateCombined(aiConfig, ctx),
		GetStatsIPAddr:    aiConfig.CollectStatsIPAddr,
		CloudInitUserData: aiConfig.CloudInitUserData,
		CipherBlockStatus: aiConfig.CipherBlockStatus,
		MetaDataType:      aiConfig.MetaDataType,
		DeploymentType:    aiConfig.DeploymentType, // can not be dynamically changed
		AppNetAdapterList: runningAdapters(aiStatus.RunningConfig.AppNetAdapterList,
			aiConfig.AppNetAdapterList),
	}
	if m := lookupAppNetworkConfig(ctx, key); m != nil && reflect.DeepEqual(*m, nc) {
		log.Functionf("MaybeAddAppNetworkConfig done (no change) for %s", key)
		return
	}
	publishAppNetworkConfig(ctx, &nc)
	log.Functionf("MaybeAddAppNetworkConfig done for %s", key)
}

// appNetAdaptersApplied reports whether zedrouter has taken over the network
// adapters zedmanager published for the app. zedrouter copies the
// AppNetAdapterConfig it was given into AppNetworkStatus, so a mismatch means
// that the VIFs the status describes still belong to adapters published
// before.
func appNetAdaptersApplied(ctx *zedmanagerContext, key string,
	ns types.AppNetworkStatus) bool {
	nc := lookupAppNetworkConfig(ctx, key)
	if nc == nil {
		return false
	}
	return slices.EqualFunc(nc.AppNetAdapterList, ns.AppNetAdapterList,
		func(config types.AppNetAdapterConfig,
			status types.AppNetAdapterStatus) bool {
			return sameEncoding(config, status.AppNetAdapterConfig)
		})
}

// sameEncoding tells whether a and b encode to the same JSON, which is how
// they travel: a nil and an empty list compare as zedrouter would echo them.
// Lists that do not encode cannot have travelled either; that is logged.
func sameEncoding(a, b interface{}) bool {
	ja, errA := json.Marshal(a)
	jb, errB := json.Marshal(b)
	if errA != nil || errB != nil {
		log.Errorf("sameEncoding: %v; %v", errA, errB)
		return false
	}
	return bytes.Equal(ja, jb)
}

func lookupAppNetworkConfig(ctx *zedmanagerContext, key string) *types.AppNetworkConfig {

	pub := ctx.pubAppNetworkConfig
	c, _ := pub.Get(key)
	if c == nil {
		log.Tracef("lookupAppNetworkConfig(%s) not found", key)
		return nil
	}
	config := c.(types.AppNetworkConfig)
	return &config
}

// Note that this function returns the entry even if Pending* is set.
func lookupAppNetworkStatus(ctx *zedmanagerContext, key string) *types.AppNetworkStatus {
	sub := ctx.subAppNetworkStatus
	st, _ := sub.Get(key)
	if st == nil {
		log.Tracef("lookupAppNetworkStatus(%s) not found", key)
		return nil
	}
	status := st.(types.AppNetworkStatus)
	return &status
}

func publishAppNetworkConfig(ctx *zedmanagerContext,
	status *types.AppNetworkConfig) {

	key := status.Key()
	log.Functionf("publishAppNetworkConfig(%s)", key)
	pub := ctx.pubAppNetworkConfig
	pub.Publish(key, *status)
}

func unpublishAppNetworkConfig(ctx *zedmanagerContext, uuidStr string) {

	key := uuidStr
	log.Functionf("unpublishAppNetworkConfig(%s)", key)
	pub := ctx.pubAppNetworkConfig
	c, _ := pub.Get(key)
	if c == nil {
		log.Errorf("unpublishAppNetworkConfig(%s) not found", key)
		return
	}
	pub.Unpublish(key)
}

func handleAppRuntimeStatusModify(ctxArg interface{}, key string,
	statusArg interface{}, oldStatusArg interface{}) {
	handleAppRuntimeStatusImpl(ctxArg, key, statusArg)
}

func handleAppRuntimeStatusImpl(ctxArg interface{}, key string,
	statusArg interface{}) {
	ctx := ctxArg.(*zedmanagerContext)
	status := lookupAppInstanceStatus(ctx, key)
	if status == nil {
		return
	}
	if syncRuntimeErr(ctx, status) {
		publishAppInstanceStatus(ctx, status)
	}
}

// syncRuntimeErr copies the published AppRuntimeStatus, if any, into
// status.RuntimeErr.
func syncRuntimeErr(ctx *zedmanagerContext, status *types.AppInstanceStatus) bool {
	var rs *types.AppRuntimeStatus
	if item, _ := ctx.subAppRuntimeStatus.Get(status.Key()); item != nil {
		r := item.(types.AppRuntimeStatus)
		rs = &r
	}
	return applyRuntimeErr(status, rs)
}

// applyRuntimeErr sets status.RuntimeErr from rs, or clears it when rs is nil.
// It returns true if RuntimeErr changed.
func applyRuntimeErr(status *types.AppInstanceStatus, rs *types.AppRuntimeStatus) bool {
	var want types.ErrorDescription
	if rs != nil {
		want = rs.ErrorDescription
	}
	if status.RuntimeErr.Error == want.Error &&
		status.RuntimeErr.ErrorSeverity == want.ErrorSeverity &&
		status.RuntimeErr.ErrorTime.Equal(want.ErrorTime) {
		return false
	}
	if want.Error != "" {
		log.Noticef("Runtime status error for %s: %s", status.Key(), want.Error)
	}
	status.RuntimeErr = want
	return true
}

func handleAppNetworkStatusCreate(ctxArg interface{}, key string,
	statusArg interface{}) {
	handleAppNetworkStatusImpl(ctxArg, key, statusArg)
}

func handleAppNetworkStatusModify(ctxArg interface{}, key string,
	statusArg interface{}, oldStatusArg interface{}) {
	handleAppNetworkStatusImpl(ctxArg, key, statusArg)
}

func handleAppNetworkStatusImpl(ctxArg interface{}, key string,
	statusArg interface{}) {

	status := statusArg.(types.AppNetworkStatus)
	ctx := ctxArg.(*zedmanagerContext)
	log.Functionf("handleAppNetworkStatusModify: key:%s, name:%s",
		key, status.DisplayName)
	// Ignore if any Pending* flag is set
	if status.Pending() {
		log.Functionf("skipped AppNetworkConfigModify due to Pending* "+
			"(Add:%t, Modify:%t, Del:%t) for %s:%s", status.PendingAdd,
			status.PendingModify, status.PendingDelete, status.DisplayName, key)
		return
	}
	updateAIStatusUUID(ctx, status.Key())
	log.Functionf("handleAppNetworkStatusModify done for %s", key)
}

func handleAppNetworkStatusDelete(ctxArg interface{}, key string,
	statusArg interface{}) {

	log.Functionf("handleAppNetworkStatusDelete for %s", key)
	ctx := ctxArg.(*zedmanagerContext)
	removeAIStatusUUID(ctx, key)
	log.Functionf("handleAppNetworkStatusDelete done for %s", key)
}

func updateAppNetworkStatus(aiStatus *types.AppInstanceStatus,
	ns *types.AppNetworkStatus) {

	aiStatus.AppNetAdapters = ns.AppNetAdapterList
}
