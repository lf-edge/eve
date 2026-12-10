// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package linuxitems

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os/exec"
	"slices"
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
// Rules occupy tc priorities 1-3 or 4-6 (alternating on every Modify, so that the
// new rules are in place before the old ones are removed). Other ingress filters
// of the same interface must use higher priority numbers.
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

// Protocols filtered by the guard. A tc priority holds filters of one protocol
// only, so each generation of rules takes one priority per protocol.
var guardProtocols = []string{"arp", "ip", "ipv6"}

// The two generations of guard rules, identified by their first tc priority.
const (
	guardGenA = 1
	guardGenB = 4
)

func guardPrio(gen int, protocol string) int {
	return gen + slices.Index(guardProtocols, protocol)
}

// SrcAddrGuardConfigurator implements Configurator interface (libs/reconciler)
// for SrcAddrGuard.
type SrcAddrGuardConfigurator struct {
	Log *base.LogObject

	mu sync.Mutex
	// liveGen remembers, per interface, the generation holding the current rules.
	// After a failed removal of the previous rules both generations are populated,
	// and only this record tells which of them is current.
	liveGen map[string]int
}

// Create adds tc-filter rules dropping packets which use a denied address.
func (c *SrcAddrGuardConfigurator) Create(ctx context.Context, item dg.Item) error {
	guard, isGuard := item.(SrcAddrGuard)
	if !isGuard {
		return fmt.Errorf("invalid item type %T, expected SrcAddrGuard", item)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.addRules(guard, guardGenA); err != nil {
		return err
	}
	c.setLiveGen(guard.NetIf.IfName, guardGenA)
	return nil
}

// Modify installs the new set of rules in the idle generation, then removes the
// previously used one. The rules in use are never removed before their
// replacement is in place, so a failure leaves the interface guarded.
func (c *SrcAddrGuardConfigurator) Modify(ctx context.Context, oldItem, newItem dg.Item) error {
	guard, isGuard := newItem.(SrcAddrGuard)
	if !isGuard {
		return fmt.Errorf("invalid item type %T, expected SrcAddrGuard", newItem)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	ifName := guard.NetIf.IfName
	oldGen, err := c.currentGen(ifName)
	if err != nil {
		return err
	}
	newGen := guardGenA
	if oldGen == guardGenA {
		newGen = guardGenB
	}
	// The idle generation may hold outdated rules left by a failed removal.
	if err = c.delRules(ifName, newGen); err != nil {
		return err
	}
	if err = c.addRules(guard, newGen); err != nil {
		return err
	}
	c.setLiveGen(ifName, newGen)
	if oldGen != 0 {
		return c.delRules(ifName, oldGen)
	}
	return nil
}

// Delete removes all guard rules of the interface.
func (c *SrcAddrGuardConfigurator) Delete(ctx context.Context, item dg.Item) error {
	guard, isGuard := item.(SrcAddrGuard)
	if !isGuard {
		return fmt.Errorf("invalid item type %T, expected SrcAddrGuard", item)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, gen := range []int{guardGenA, guardGenB} {
		if err := c.delRules(guard.NetIf.IfName, gen); err != nil {
			return err
		}
	}
	delete(c.liveGen, guard.NetIf.IfName)
	return nil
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
	// The ARP sender protocol address is at offset 14 of the ARP header
	// (Ethernet + IPv4), where u32 starts for "protocol arp". u32 matches
	// must be aligned to their size, hence two 16-bit halves.
	return map[string][]string{
		"arp": {"match", "u16", fmt.Sprintf("0x%04x", binary.BigEndian.Uint16(ip4[:2])),
			"0xffff", "at", "14",
			"match", "u16", fmt.Sprintf("0x%04x", binary.BigEndian.Uint16(ip4[2:])),
			"0xffff", "at", "16"},
		"ip": {"match", "ip", "src", ip4.String() + "/32"},
	}
}

func (c *SrcAddrGuardConfigurator) addRules(guard SrcAddrGuard, gen int) error {
	ifName := guard.NetIf.IfName
	for _, ip := range guard.DeniedIPs {
		matches := guardMatches(ip)
		for _, protocol := range guardProtocols {
			match, needed := matches[protocol]
			if !needed {
				continue
			}
			args := []string{"filter", "add", "dev", ifName, "parent", "ffff:",
				"protocol", protocol, "prio", strconv.Itoa(guardPrio(gen, protocol)), "u32"}
			args = append(args, match...)
			args = append(args, "action", "drop")
			output, err := exec.Command("tc", args...).CombinedOutput()
			if err != nil {
				err = fmt.Errorf("failed to add %s guard rule for %s on %s: %s (%w)",
					protocol, ip, ifName, output, err)
				c.Log.Error(err)
				if delErr := c.delRules(ifName, gen); delErr != nil {
					c.Log.Error(delErr)
				}
				return err
			}
		}
	}
	return nil
}

func (c *SrcAddrGuardConfigurator) delRules(ifName string, gen int) error {
	for _, protocol := range guardProtocols {
		prio := guardPrio(gen, protocol)
		args := []string{"filter", "delete", "dev", ifName, "parent", "ffff:",
			"protocol", protocol, "prio", strconv.Itoa(prio)}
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
		err = fmt.Errorf("failed to delete %s guard rules (prio %d) from %s: %s (%w)",
			protocol, prio, ifName, output, err)
		c.Log.Error(err)
		return err
	}
	return nil
}

func (c *SrcAddrGuardConfigurator) setLiveGen(ifName string, gen int) {
	if c.liveGen == nil {
		c.liveGen = make(map[string]int)
	}
	c.liveGen[ifName] = gen
}

// currentGen returns the generation holding the current rules of the interface,
// or 0 if there are none.
func (c *SrcAddrGuardConfigurator) currentGen(ifName string) (int, error) {
	if gen, ok := c.liveGen[ifName]; ok {
		return gen, nil
	}
	return c.usedGen(ifName)
}

// usedGen returns the generation under which guard rules of the interface are
// currently installed, or 0 if there are none.
func (c *SrcAddrGuardConfigurator) usedGen(ifName string) (int, error) {
	// tc reports a missing qdisc on stderr with exit status 0.
	output, err := exec.Command("tc", "filter", "show", "dev", ifName,
		"parent", "ffff:").Output()
	if err != nil {
		err = fmt.Errorf("failed to list guard rules of %s: %w", ifName, err)
		c.Log.Error(err)
		return 0, err
	}
	fields := strings.Fields(string(output))
	for _, gen := range []int{guardGenA, guardGenB} {
		for i := 0; i+1 < len(fields); i++ {
			if fields[i] != "pref" {
				continue
			}
			prio, err := strconv.Atoi(fields[i+1])
			if err == nil && prio >= gen && prio < gen+len(guardProtocols) {
				return gen, nil
			}
		}
	}
	return 0, nil
}
