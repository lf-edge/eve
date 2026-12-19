// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package domainmgr

import (
	"fmt"

	"github.com/lf-edge/eve/pkg/pillar/types"
	uuid "github.com/satori/go.uuid"
)

// Apps that hold their resources, also across a reboot (zedmanager.md), get
// their passthrough adapters ahead of the others. zedmanager's demand set
// says which apps are holders and which adapters each is configured with. An
// adapter a holder is configured with is kept for it until it claims it, and
// until the demand set is complete no adapter goes to an app that is not a
// holder, since a holder may still be unknown. Among holders the first to
// start gets an adapter, as for any app.

// demandOf is the app's entry in the demand set.
func demandOf(ctx *domainContext, app uuid.UUID) (types.AppCPUDemand, bool) {
	for _, demand := range demandSet(ctx).Apps {
		if demand.UUID == app {
			return demand, true
		}
	}
	return types.AppCPUDemand{}, false
}

// keptFor is the holder, other than app, that is configured with the adapter
// ibp belongs to, if there is one.
func keptFor(ctx *domainContext, app uuid.UUID, ibp *types.IoBundle) (types.AppCPUDemand, bool) {
	for _, demand := range demandSet(ctx).Apps {
		if !demand.Holder || demand.UUID == app {
			continue
		}
		for _, adapter := range demand.IoAdapterList {
			for _, wanted := range ctx.assignableAdapters.LookupIoBundleAny(adapter.Name) {
				if wanted != nil && wanted.Phylabel == ibp.Phylabel {
					return demand, true
				}
			}
		}
	}
	return types.AppCPUDemand{}, false
}

// adapterKeptFor is the wait of an app that is not a holder for the adapter
// a holder is configured with and has not claimed yet.
func adapterKeptFor(adapter types.IoAdapter, holder types.AppCPUDemand) *types.ErrorDescription {
	return &types.ErrorDescription{
		Error: fmt.Sprintf("adapter %d %s kept for %s",
			adapter.Type, adapter.Name, holder.DisplayName),
		ErrorSeverity:       types.ErrorSeverityWarning,
		ErrorRetryCondition: "Will wait for the adapter to be released",
		ErrorEntities: []*types.ErrorEntity{{
			EntityID:   holder.UUID.String(),
			EntityType: types.ErrorEntityAppInstance,
		}},
	}
}

// waitingForTheDemandSet is the wait of an app that is not a holder for the
// whole demand set, before it is given any adapter.
func waitingForTheDemandSet() *types.ErrorDescription {
	return &types.ErrorDescription{
		Error:               "Waiting for the configuration of all applications before assigning adapters",
		ErrorSeverity:       types.ErrorSeverityNotice,
		ErrorRetryCondition: "Will retry when the configuration of all applications has arrived",
	}
}
