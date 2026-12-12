// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package nireconciler

import (
	"net"

	uuid "github.com/satori/go.uuid"

	dg "github.com/lf-edge/eve-libs/depgraph"
	"github.com/lf-edge/eve/pkg/pillar/iptables"
	generic "github.com/lf-edge/eve/pkg/pillar/nireconciler/genericitems"
	linux "github.com/lf-edge/eve/pkg/pillar/nireconciler/linuxitems"
	"github.com/lf-edge/eve/pkg/pillar/types"
	"github.com/lf-edge/eve/pkg/pillar/utils/generics"
	"github.com/lf-edge/eve/pkg/pillar/utils/netutils"
	"github.com/vishvananda/netlink"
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
// announce with ARP: the NI bridge IP and the addresses EVE assigned to the other
// VIFs of the NI. Returns nil if source filtering is disabled for the NI.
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

// getIntendedSrcFilter returns the ipset with denied source addresses and the rule
// dropping packets from them, to be put first into the VIF raw PREROUTING chain.
// Returns nil items if there is nothing to deny.
func (r *LinuxNIReconciler) getIntendedSrcFilter(vif vifInfo,
	forIPv6 bool) (ipset dg.Item, rule *iptables.Rule) {
	set := linux.IPSet{
		SetName:    srcIpsetName(vif, forIPv6),
		TypeName:   "hash:net",
		AddrFamily: netlink.FAMILY_V4,
	}
	if forIPv6 {
		set.AddrFamily = netlink.FAMILY_V6
	}
	for _, ip := range r.getDeniedSrcAddrs(vif) {
		if (ip.To4() == nil) == forIPv6 {
			set.Entries = append(set.Entries, ip.String())
		}
	}
	if len(set.Entries) == 0 {
		return nil, nil
	}
	return set, &iptables.Rule{
		RuleLabel: "Drop source address of another endpoint",
		MatchOpts: []string{"-m", "set", "--match-set", set.SetName, "src"},
		Target:    "DROP",
	}
}

// getIntendedARPGuard returns ARPGuard dropping ARP packets from the VIF which
// announce an IPv4 address of another VIF of the same NI or of the NI bridge.
// Returns nil if there is nothing to deny.
func (r *LinuxNIReconciler) getIntendedARPGuard(vif vifInfo) dg.Item {
	var denied []net.IP
	for _, ip := range r.getDeniedSrcAddrs(vif) {
		if ip.To4() != nil {
			denied = append(denied, ip)
		}
	}
	if len(denied) == 0 {
		return nil
	}
	return linux.ARPGuard{
		NetIf: generic.NetworkIf{
			IfName:  vif.hostIfName,
			ItemRef: dg.Reference(linux.VIF{HostIfName: vif.hostIfName}),
		},
		DeniedSenderIPs: denied,
	}
}
