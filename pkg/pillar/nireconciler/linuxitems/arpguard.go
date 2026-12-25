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

	dg "github.com/lf-edge/eve-libs/depgraph"
	"github.com/lf-edge/eve/pkg/pillar/base"
	"github.com/lf-edge/eve/pkg/pillar/nireconciler/genericitems"
	"github.com/lf-edge/eve/pkg/pillar/utils/generics"
	"github.com/lf-edge/eve/pkg/pillar/utils/netutils"
)

// ARPGuard : tc-filter rules on the ingress qdisc of an application VIF that drop
// ARP packets whose sender IP address belongs to someone else (another VIF of the
// same network instance, or the NI bridge). This stops an application from
// poisoning the neighbor tables of EVE and of other applications.
//
// Rules occupy tc priority 1 or 2 (alternating on every Modify, so that the new
// rules are in place before the old ones are removed). Other ingress filters of
// the same interface must use higher priority numbers.
type ARPGuard struct {
	// NetIf : application VIF.
	NetIf genericitems.NetworkIf
	// DeniedSenderIPs : IPv4 addresses the application must not announce as its own.
	DeniedSenderIPs []net.IP
}

// ARPGuard rules use one of these two tc priorities.
const (
	arpGuardPrioA = 1
	arpGuardPrioB = 2
)

// Name returns unique identifier for the ARP guard of an interface.
func (g ARPGuard) Name() string {
	return "arp-guard/" + g.NetIf.IfName
}

// Label for the ARPGuard instance.
func (g ARPGuard) Label() string {
	return "ARP guard for " + g.NetIf.IfName
}

// Type of the item.
func (g ARPGuard) Type() string {
	return ARPGuardTypename
}

// Equal compares two ARPGuard instances.
func (g ARPGuard) Equal(other dg.Item) bool {
	g2, isARPGuard := other.(ARPGuard)
	if !isARPGuard {
		return false
	}
	return g.NetIf == g2.NetIf &&
		generics.EqualSetsFn(g.DeniedSenderIPs, g2.DeniedSenderIPs, netutils.EqualIPs)
}

// External returns false.
func (g ARPGuard) External() bool {
	return false
}

// String describes ARPGuard.
func (g ARPGuard) String() string {
	return fmt.Sprintf("ARP guard for interface %s, denied sender IPs: %v",
		g.NetIf.IfName, g.DeniedSenderIPs)
}

// Dependencies returns the interface with ingress qdisc enabled as the only dependency.
func (g ARPGuard) Dependencies() (deps []dg.Dependency) {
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

// ARPGuardConfigurator implements Configurator interface (libs/reconciler)
// for ARPGuard.
type ARPGuardConfigurator struct {
	Log *base.LogObject
}

// Create adds tc-filter rules dropping ARP packets with a denied sender IP.
func (c *ARPGuardConfigurator) Create(ctx context.Context, item dg.Item) error {
	guard, isARPGuard := item.(ARPGuard)
	if !isARPGuard {
		return fmt.Errorf("invalid item type %T, expected ARPGuard", item)
	}
	return c.addRules(guard, arpGuardPrioA)
}

// Modify installs the new set of rules under the unused priority, then removes
// the rules under the previously used one.
func (c *ARPGuardConfigurator) Modify(ctx context.Context, oldItem, newItem dg.Item) error {
	guard, isARPGuard := newItem.(ARPGuard)
	if !isARPGuard {
		return fmt.Errorf("invalid item type %T, expected ARPGuard", newItem)
	}
	ifName := guard.NetIf.IfName
	oldPrio, err := c.usedPrio(ifName)
	if err != nil {
		return err
	}
	newPrio := arpGuardPrioA
	if oldPrio == arpGuardPrioA {
		newPrio = arpGuardPrioB
	}
	if err = c.addRules(guard, newPrio); err != nil {
		return err
	}
	if oldPrio != 0 {
		return c.delRules(ifName, oldPrio)
	}
	return nil
}

// Delete removes all ARP guard rules of the interface.
func (c *ARPGuardConfigurator) Delete(ctx context.Context, item dg.Item) error {
	guard, isARPGuard := item.(ARPGuard)
	if !isARPGuard {
		return fmt.Errorf("invalid item type %T, expected ARPGuard", item)
	}
	for _, prio := range []int{arpGuardPrioA, arpGuardPrioB} {
		if err := c.delRules(guard.NetIf.IfName, prio); err != nil {
			return err
		}
	}
	return nil
}

// NeedsRecreate returns true only if the interface changes.
func (c *ARPGuardConfigurator) NeedsRecreate(oldItem, newItem dg.Item) bool {
	oldGuard, isARPGuard := oldItem.(ARPGuard)
	if !isARPGuard {
		return true
	}
	newGuard, isARPGuard := newItem.(ARPGuard)
	if !isARPGuard {
		return true
	}
	return oldGuard.NetIf != newGuard.NetIf
}

func (c *ARPGuardConfigurator) addRules(guard ARPGuard, prio int) error {
	ifName := guard.NetIf.IfName
	for _, ip := range guard.DeniedSenderIPs {
		ip4 := ip.To4()
		if ip4 == nil {
			continue
		}
		// The ARP sender protocol address is at offset 14 of the ARP header
		// (Ethernet + IPv4), where u32 starts for "protocol arp". u32 matches
		// must be aligned to their size, hence two 16-bit halves.
		args := []string{"filter", "add", "dev", ifName, "parent", "ffff:",
			"protocol", "arp", "prio", strconv.Itoa(prio), "u32",
			"match", "u16", fmt.Sprintf("0x%04x", binary.BigEndian.Uint16(ip4[:2])),
			"0xffff", "at", "14",
			"match", "u16", fmt.Sprintf("0x%04x", binary.BigEndian.Uint16(ip4[2:])),
			"0xffff", "at", "16",
			"action", "drop"}
		output, err := exec.Command("tc", args...).CombinedOutput()
		if err != nil {
			err = fmt.Errorf("failed to add ARP guard rule for %s on %s: %s (%w)",
				ip4, ifName, output, err)
			c.Log.Error(err)
			if delErr := c.delRules(ifName, prio); delErr != nil {
				c.Log.Error(delErr)
			}
			return err
		}
	}
	return nil
}

func (c *ARPGuardConfigurator) delRules(ifName string, prio int) error {
	args := []string{"filter", "delete", "dev", ifName, "parent", "ffff:",
		"protocol", "arp", "prio", strconv.Itoa(prio)}
	output, err := exec.Command("tc", args...).CombinedOutput()
	if err != nil {
		out := string(output)
		if strings.Contains(out, fmt.Sprintf("Cannot find device \"%s\"", ifName)) ||
			strings.Contains(out, "Parent Qdisc doesn't exists") ||
			strings.Contains(out, "Filter with specified priority/protocol not found") ||
			strings.Contains(out, "Cannot find specified filter chain") {
			return nil
		}
		err = fmt.Errorf("failed to delete ARP guard rules (prio %d) from %s: %s (%w)",
			prio, ifName, output, err)
		c.Log.Error(err)
		return err
	}
	return nil
}

// usedPrio returns the priority under which ARP guard rules of the interface
// are currently installed, or 0 if there are none.
func (c *ARPGuardConfigurator) usedPrio(ifName string) (int, error) {
	for _, prio := range []int{arpGuardPrioA, arpGuardPrioB} {
		args := []string{"filter", "show", "dev", ifName, "parent", "ffff:",
			"protocol", "arp", "prio", strconv.Itoa(prio)}
		// tc reports a missing qdisc on stderr with exit status 0.
		output, err := exec.Command("tc", args...).Output()
		if err != nil {
			err = fmt.Errorf("failed to list ARP guard rules of %s: %w", ifName, err)
			c.Log.Error(err)
			return 0, err
		}
		if len(strings.TrimSpace(string(output))) > 0 {
			return prio, nil
		}
	}
	return 0, nil
}
