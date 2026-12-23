// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

//go:build k

package zedagent

import (
	"testing"

	"github.com/lf-edge/eve/pkg/pillar/kubeapi"
	"github.com/lf-edge/eve/pkg/pillar/pubsub"
	"github.com/lf-edge/eve/pkg/pillar/types"
)

type fakeDrainStatusSub struct {
	pubsub.Subscription
	status kubeapi.DrainStatus
}

func (s fakeDrainStatusSub) GetAll() map[string]interface{} {
	return map[string]interface{}{"global": kubeapi.NodeDrainStatus{
		Status: s.status, RequestedBy: kubeapi.DEVICEOP}}
}

func TestShouldDeferForNodeDrainInProgress(t *testing.T) {
	newFuzzGetConfigCtx(t) // sets up the package logger
	tests := map[kubeapi.DrainStatus]bool{
		kubeapi.NOTSUPPORTED:  false,
		kubeapi.REQUESTED:     true,
		kubeapi.STARTING:      true,
		kubeapi.CORDONED:      true,
		kubeapi.DRAINRETRYING: true,
		kubeapi.COMPLETE:      false,
	}
	for status, want := range tests {
		ctx := &zedagentContext{subNodeDrainStatus: fakeDrainStatusSub{status: status}}
		if got := shouldDeferForNodeDrain(ctx, types.DeviceOperationReboot); got != want {
			t.Errorf("%v: shouldDeferForNodeDrain = %v, want %v", status, got, want)
		}
	}
}
