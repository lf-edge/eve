// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package nireconciler

import (
	"net"

	uuid "github.com/satori/go.uuid"

	dg "github.com/lf-edge/eve-libs/depgraph"
	generic "github.com/lf-edge/eve/pkg/pillar/nireconciler/genericitems"
	linux "github.com/lf-edge/eve/pkg/pillar/nireconciler/linuxitems"
	"github.com/lf-edge/eve/pkg/pillar/types"
	"github.com/lf-edge/eve/pkg/pillar/utils/generics"
	"github.com/lf-edge/eve/pkg/pillar/utils/netutils"
)

// srcFilterEnabled returns true if VIFs of the NI must be kept from using
// addresses that EVE assigned to another VIF of the NI or to the NI bridge.
// Only Local NIs qualify: EVE assigns every address there, whereas addresses
// on a Switch NI come from the external network and are known only by snooping.
func (r *LinuxNIReconciler) srcFilterEnabled(ni *niInfo) bool {
	return !r.allowAnySrcAddr && ni.config.Type == types.NetworkInstanceTypeLocal
}

// vifOwnAddrs returns the addresses EVE assigned to the VIF.
func vifOwnAddrs(vif vifInfo) (ips []net.IP) {
	if vif.GuestIP != nil {
		ips = append(ips, vif.GuestIP)
	}
	for _, ip := range vif.PodVIF.IPAM.IPs {
		if ip.Address != nil {
			ips = append(ips, ip.Address.IP)
		}
	}
	return ips
}

// getNIVIFs returns VIFs of all (not deleted) apps connected to the NI.
func (r *LinuxNIReconciler) getNIVIFs(niID uuid.UUID) (vifs []vifInfo) {
	for _, app := range r.apps {
		if app.deleted {
			continue
		}
		for _, vif := range app.vifs {
			if vif.NI == niID {
				vifs = append(vifs, vif)
			}
		}
	}
	return vifs
}

// getDeniedSrcAddrs returns the addresses the VIF must not use as source or
// announce with ARP: the NI bridge IP, the metadata server IP and the addresses
// EVE assigned to the other VIFs of the NI. Returns nil if source filtering is disabled for the NI.
func (r *LinuxNIReconciler) getDeniedSrcAddrs(vif vifInfo) (denied []net.IP) {
	ni := r.nis[vif.NI]
	if !r.srcFilterEnabled(ni) {
		return nil
	}
	own := vifOwnAddrs(vif)
	addDenied := func(ip net.IP) {
		if ip == nil || generics.ContainsItemFn(own, ip, netutils.EqualIPs) ||
			generics.ContainsItemFn(denied, ip, netutils.EqualIPs) {
			return
		}
		denied = append(denied, ip)
	}
	if ni.bridge.IPAddress != nil {
		addDenied(ni.bridge.IPAddress.IP)
		// The metadata server runs only on NIs with an IPv4 bridge address, and
		// only it may use its address as source.
		if ni.bridge.IPAddress.IP.To4() != nil {
			addDenied(net.ParseIP(metadataSrvIP))
		}
	}
	for _, v := range r.getNIVIFs(vif.NI) {
		if v.hostIfName == vif.hostIfName {
			continue
		}
		for _, ip := range vifOwnAddrs(v) {
			addDenied(ip)
		}
	}
	return denied
}

// getIntendedSrcAddrGuard returns SrcAddrGuard dropping IP and ARP packets from
// the VIF which use an address of another VIF of the same NI or of the NI bridge.
// Returns nil if there is nothing to deny.
func (r *LinuxNIReconciler) getIntendedSrcAddrGuard(vif vifInfo) dg.Item {
	denied := r.getDeniedSrcAddrs(vif)
	if len(denied) == 0 {
		return nil
	}
	return linux.SrcAddrGuard{
		NetIf: generic.NetworkIf{
			IfName:  vif.hostIfName,
			ItemRef: dg.Reference(linux.VIF{HostIfName: vif.hostIfName}),
		},
		DeniedIPs: denied,
	}
}
