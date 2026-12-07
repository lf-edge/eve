// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package netmodels

import (
	"google.golang.org/protobuf/proto"

	"github.com/lf-edge/eve/evetest"
	api "github.com/lf-edge/eve/evetest/grpcapi/go"
)

// WithoutController returns a copy of model whose SDN firewall drops every
// packet to the controller: the device is cut off from its controller,
// and the harness still reaches it over SSH. model itself is left as it
// is, the models being package-level values that every test shares.
func WithoutController(model *api.NetworkModel) *api.NetworkModel {
	cut := proto.CloneOf(model)
	if cut.Firewall == nil {
		cut.Firewall = &api.Firewall{}
	}
	cut.Firewall.Rules = append(cut.Firewall.Rules, &api.FwRule{
		SrcSubnet: "0.0.0.0/0",
		DstSubnet: evetest.GetControllerIPv4().String() + "/32",
		Action:    api.FwAction_FW_DROP,
	})
	return cut
}
