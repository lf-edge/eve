// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package zedrouter

import (
	"net"
	"testing"

	"github.com/lf-edge/eve/pkg/pillar/types"
)

func TestIsIPAddrMismatch(t *testing.T) {
	staticIP := net.ParseIP("10.1.0.5")
	otherIP := net.ParseIP("10.1.0.9")
	seen := func(source types.AddressSource, ips ...net.IP) []types.AssignedAddr {
		var addrs []types.AssignedAddr
		for _, ip := range ips {
			addrs = append(addrs, types.AssignedAddr{Address: ip, AssignedBy: source})
		}
		return addrs
	}
	tests := []struct {
		name       string
		configured net.IP
		observed   []types.AssignedAddr
		want       bool
	}{
		{"no static IP, nothing observed", nil, nil, false},
		{"no static IP, address observed", nil,
			seen(types.AddressSourceInternalDHCP, otherIP), false},
		{"static IP, nothing observed", staticIP, nil, false},
		{"static IP leased", staticIP,
			seen(types.AddressSourceInternalDHCP, staticIP), false},
		{"static IP seen in ARP", staticIP,
			seen(types.AddressSourceStatic, staticIP), false},
		{"other address leased", staticIP,
			seen(types.AddressSourceInternalDHCP, otherIP), true},
		{"other address seen in ARP", staticIP,
			seen(types.AddressSourceStatic, otherIP), true},
		{"configured address among several", staticIP,
			seen(types.AddressSourceStatic, otherIP, staticIP), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isIPAddrMismatch(tt.configured, tt.observed); got != tt.want {
				t.Errorf("isIPAddrMismatch() = %v, want %v", got, tt.want)
			}
		})
	}
}
