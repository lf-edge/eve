// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package linuxitems

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"sync"

	dg "github.com/lf-edge/eve-libs/depgraph"
	"github.com/lf-edge/eve/pkg/pillar/base"
	"github.com/lf-edge/eve/pkg/pillar/nireconciler/genericitems"
	"github.com/lf-edge/eve/pkg/pillar/utils/generics"
	"github.com/lf-edge/eve/pkg/pillar/utils/netutils"
)

// SrcAddrGuard : tc-filter rules on the ingress qdisc of an application VIF that
// drop IP packets sent from, and ARP packets announcing, an address belonging to
// someone else (another VIF of the same network instance, or the NI bridge).
// This stops an application from impersonating another one. The rules need no
// bridge-nf-call-iptables.
//
// Each protocol has one tc priority (1-3) holding a u32 hash table keyed on the
// last octet of the address, so the cost per packet does not grow with the number
// of denied addresses. Other ingress filters of the same interface must use higher
// priority numbers and must not be u32 filters: u32 keeps a hash table allocated
// while any u32 filter remains on the interface, which would make re-creating the
// guard fail.
type SrcAddrGuard struct {
	// NetIf : application VIF.
	NetIf genericitems.NetworkIf
	// DeniedIPs : IPv4 and IPv6 addresses the application must not use.
	DeniedIPs []net.IP
}

// Name returns unique identifier for the guard of an interface.
func (g SrcAddrGuard) Name() string {
	return "src-addr-guard/" + g.NetIf.IfName
}

// Label for the SrcAddrGuard instance.
func (g SrcAddrGuard) Label() string {
	return "Source address guard for " + g.NetIf.IfName
}

// Type of the item.
func (g SrcAddrGuard) Type() string {
	return SrcAddrGuardTypename
}

// Equal compares two SrcAddrGuard instances.
func (g SrcAddrGuard) Equal(other dg.Item) bool {
	g2, isGuard := other.(SrcAddrGuard)
	if !isGuard {
		return false
	}
	return g.NetIf == g2.NetIf &&
		generics.EqualSetsFn(g.DeniedIPs, g2.DeniedIPs, netutils.EqualIPs)
}

// External returns false.
func (g SrcAddrGuard) External() bool {
	return false
}

// String describes SrcAddrGuard.
func (g SrcAddrGuard) String() string {
	return fmt.Sprintf("Source address guard for interface %s, denied IPs: %v",
		g.NetIf.IfName, g.DeniedIPs)
}

// Dependencies returns the interface with ingress qdisc enabled as the only dependency.
func (g SrcAddrGuard) Dependencies() (deps []dg.Dependency) {
	return []dg.Dependency{
		{
			RequiredItem: dg.Reference(TCIngress{NetIf: g.NetIf}),
			Description:  "interface should exist and have tc-ingress qdisc enabled",
			Attributes: dg.DependencyAttributes{
				AutoDeletedByExternal: true,
			},
		},
	}
}

// guardProto describes how the guard filters one protocol. A tc priority holds
// filters of one protocol only, so each protocol has its own priority and hash
// table, both numbered prio.
type guardProto struct {
	name string
	prio int
	// hashMask and hashOffset select the last octet of the address.
	hashMask   string
	hashOffset string
}

var guardProtocols = []guardProto{
	// The ARP sender protocol address is at offset 14 of the ARP header
	// (Ethernet + IPv4), where u32 starts for "protocol arp".
	{name: "arp", prio: 1, hashMask: "0x00ff0000", hashOffset: "16"},
	{name: "ip", prio: 2, hashMask: "0x000000ff", hashOffset: "12"},
	{name: "ipv6", prio: 3, hashMask: "0x000000ff", hashOffset: "20"},
}

const guardBuckets = 256

// guardEntry identifies one drop filter.
type guardEntry struct {
	proto guardProto
	ip    string
}

// guardSlot is the position of a drop filter in the hash table of its protocol.
type guardSlot struct {
	bucket byte
	item   int
}

func (s guardSlot) handle(proto guardProto) string {
	return fmt.Sprintf("%x:%x:%x", proto.prio, s.bucket, s.item)
}

// SrcAddrGuardConfigurator implements Configurator interface (libs/reconciler)
// for SrcAddrGuard.
type SrcAddrGuardConfigurator struct {
	Log *base.LogObject

	mu sync.Mutex
	// installed records, per interface, the drop filters present in the kernel.
	installed map[string]map[guardEntry]guardSlot
}

// Create adds tc-filter rules dropping packets which use a denied address.
func (c *SrcAddrGuardConfigurator) Create(ctx context.Context, item dg.Item) error {
	guard, isGuard := item.(SrcAddrGuard)
	if !isGuard {
		return fmt.Errorf("invalid item type %T, expected SrcAddrGuard", item)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.create(guard)
}

// Modify adds the filters for newly denied addresses, then removes those for
// addresses no longer denied. A filter which stays is never touched, and a
// failure leaves the interface guarded.
func (c *SrcAddrGuardConfigurator) Modify(ctx context.Context, oldItem, newItem dg.Item) error {
	guard, isGuard := newItem.(SrcAddrGuard)
	if !isGuard {
		return fmt.Errorf("invalid item type %T, expected SrcAddrGuard", newItem)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, known := c.installed[guard.NetIf.IfName]; !known {
		return c.create(guard)
	}
	return c.sync(guard)
}

// Delete removes all guard rules of the interface.
func (c *SrcAddrGuardConfigurator) Delete(ctx context.Context, item dg.Item) error {
	guard, isGuard := item.(SrcAddrGuard)
	if !isGuard {
		return fmt.Errorf("invalid item type %T, expected SrcAddrGuard", item)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.delRules(guard.NetIf.IfName)
}

// NeedsRecreate returns true only if the interface changes.
func (c *SrcAddrGuardConfigurator) NeedsRecreate(oldItem, newItem dg.Item) bool {
	oldGuard, isGuard := oldItem.(SrcAddrGuard)
	if !isGuard {
		return true
	}
	newGuard, isGuard := newItem.(SrcAddrGuard)
	if !isGuard {
		return true
	}
	return oldGuard.NetIf != newGuard.NetIf
}

// guardMatches returns, for every filter needed to deny ip, the protocol and
// the u32 match.
func guardMatches(ip net.IP) map[string][]string {
	ip4 := ip.To4()
	if ip4 == nil {
		return map[string][]string{
			"ipv6": {"match", "ip6", "src", ip.String() + "/128"},
		}
	}
	// u32 matches must be aligned to their size, hence the ARP address is
	// matched as two 16-bit halves.
	return map[string][]string{
		"arp": {"match", "u16", fmt.Sprintf("0x%04x", binary.BigEndian.Uint16(ip4[:2])),
			"0xffff", "at", "14",
			"match", "u16", fmt.Sprintf("0x%04x", binary.BigEndian.Uint16(ip4[2:])),
			"0xffff", "at", "16"},
		"ip": {"match", "ip", "src", ip4.String() + "/32"},
	}
}

// create replaces whatever guard rules the interface has.
func (c *SrcAddrGuardConfigurator) create(guard SrcAddrGuard) error {
	ifName := guard.NetIf.IfName
	if err := c.delRules(ifName); err != nil {
		return err
	}
	for _, proto := range guardProtocols {
		table := fmt.Sprintf("%x:", proto.prio)
		err := c.tc("add", ifName, proto, "handle", table,
			"u32", "divisor", strconv.Itoa(guardBuckets))
		if err == nil {
			err = c.tc("add", ifName, proto, "u32", "link", table,
				"hashkey", "mask", proto.hashMask, "at", proto.hashOffset,
				"match", "u32", "0", "0")
		}
		if err != nil {
			if delErr := c.delRules(ifName); delErr != nil {
				c.Log.Error(delErr)
			}
			return err
		}
	}
	if c.installed == nil {
		c.installed = make(map[string]map[guardEntry]guardSlot)
	}
	c.installed[ifName] = make(map[guardEntry]guardSlot)
	return c.sync(guard)
}

// sync brings the drop filters of the interface in line with the denied addresses.
func (c *SrcAddrGuardConfigurator) sync(guard SrcAddrGuard) error {
	ifName := guard.NetIf.IfName
	installed := c.installed[ifName]
	wanted := make(map[guardEntry]bool)
	for _, ip := range guard.DeniedIPs {
		matches := guardMatches(ip)
		for _, proto := range guardProtocols {
			match, needed := matches[proto.name]
			if !needed {
				continue
			}
			entry := guardEntry{proto: proto, ip: ip.String()}
			wanted[entry] = true
			if _, present := installed[entry]; present {
				continue
			}
			slot := freeSlot(installed, proto, ip[len(ip)-1])
			args := []string{"handle", slot.handle(proto), "u32",
				"ht", fmt.Sprintf("%x:%x:", proto.prio, slot.bucket)}
			args = append(args, match...)
			args = append(args, "action", "drop")
			if err := c.tc("add", ifName, proto, args...); err != nil {
				return err
			}
			installed[entry] = slot
		}
	}
	for entry, slot := range installed {
		if wanted[entry] {
			continue
		}
		err := c.tc("delete", ifName, entry.proto, "handle", slot.handle(entry.proto), "u32")
		if err != nil {
			return err
		}
		delete(installed, entry)
	}
	return nil
}

// freeSlot returns the lowest unused item number of a bucket.
func freeSlot(installed map[guardEntry]guardSlot, proto guardProto, bucket byte) guardSlot {
	used := make(map[int]bool)
	for entry, slot := range installed {
		if entry.proto == proto && slot.bucket == bucket {
			used[slot.item] = true
		}
	}
	item := 1
	for used[item] {
		item++
	}
	return guardSlot{bucket: bucket, item: item}
}

func (c *SrcAddrGuardConfigurator) tc(op, ifName string, proto guardProto, spec ...string) error {
	args := []string{"filter", op, "dev", ifName, "parent", "ffff:",
		"protocol", proto.name, "prio", strconv.Itoa(proto.prio)}
	args = append(args, spec...)
	output, err := exec.Command("tc", args...).CombinedOutput()
	if err != nil {
		err = fmt.Errorf("tc %s failed: %s (%w)", strings.Join(args, " "), output, err)
		c.Log.Error(err)
		return err
	}
	return nil
}

// delRules removes the priorities of the guard together with their hash tables.
func (c *SrcAddrGuardConfigurator) delRules(ifName string) error {
	delete(c.installed, ifName)
	for _, proto := range guardProtocols {
		args := []string{"filter", "delete", "dev", ifName, "parent", "ffff:",
			"protocol", proto.name, "prio", strconv.Itoa(proto.prio)}
		output, err := exec.Command("tc", args...).CombinedOutput()
		if err == nil {
			continue
		}
		out := string(output)
		if strings.Contains(out, fmt.Sprintf("Cannot find device \"%s\"", ifName)) ||
			strings.Contains(out, "Parent Qdisc doesn't exists") ||
			strings.Contains(out, "Filter with specified priority/protocol not found") ||
			strings.Contains(out, "Cannot find specified filter chain") {
			continue
		}
		err = fmt.Errorf("failed to delete %s guard rules from %s: %s (%w)",
			proto.name, ifName, output, err)
		c.Log.Error(err)
		return err
	}
	return nil
}
