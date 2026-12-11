// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package zedrouter

import (
	"net"
	"testing"

	"github.com/lf-edge/eve/pkg/pillar/types"
)

func TestAddStaticIPv4(t *testing.T) {
	staticIP := net.ParseIP("10.1.0.5")
	otherIP := net.ParseIP("10.1.0.9")
	lease := func(ip net.IP) types.AssignedAddrs {
		return types.AssignedAddrs{IPv4Addrs: []types.AssignedAddr{
			{Address: ip, AssignedBy: types.AddressSourceInternalDHCP}}}
	}
	tests := []struct {
		name         string
		addrs        types.AssignedAddrs
		staticIP     net.IP
		wantIPv4     []net.IP
		wantMismatch bool
	}{
		{"no static IP, no lease", types.AssignedAddrs{}, nil, nil, false},
		{"no static IP, lease", lease(otherIP), nil, []net.IP{otherIP}, false},
		{"static IP, no lease", types.AssignedAddrs{}, staticIP, []net.IP{staticIP}, false},
		{"static IP leased", lease(staticIP), staticIP, []net.IP{staticIP}, false},
		{"static IP, other address leased", lease(otherIP), staticIP, []net.IP{otherIP}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, mismatch := addStaticIPv4(tt.addrs, tt.staticIP)
			if mismatch != tt.wantMismatch {
				t.Errorf("mismatch = %v, want %v", mismatch, tt.wantMismatch)
			}
			if len(got.IPv4Addrs) != len(tt.wantIPv4) {
				t.Fatalf("IPv4Addrs = %v, want %v", got.IPv4Addrs, tt.wantIPv4)
			}
			for i, ip := range tt.wantIPv4 {
				if !got.IPv4Addrs[i].Address.Equal(ip) {
					t.Errorf("IPv4Addrs[%d] = %v, want %v", i, got.IPv4Addrs[i].Address, ip)
				}
			}
		})
	}
}

// The input slice is owned by the NI state collector; adding the static
// address must not write into its backing array.
func TestAddStaticIPv4DoesNotAlias(t *testing.T) {
	backing := make([]types.AssignedAddr, 1, 4)
	backing[0] = types.AssignedAddr{Address: net.ParseIP("10.1.0.7")}
	addrs := types.AssignedAddrs{IPv4Addrs: backing[:0]}
	addStaticIPv4(addrs, net.ParseIP("10.1.0.5"))
	if !backing[:1][0].Address.Equal(net.ParseIP("10.1.0.7")) {
		t.Fatal("addStaticIPv4 wrote into the caller's slice")
	}
}
