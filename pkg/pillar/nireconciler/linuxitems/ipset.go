// Copyright (c) 2023 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package linuxitems

import (
	"context"
	"fmt"
	"strings"

	dg "github.com/lf-edge/eve-libs/depgraph"
	"github.com/lf-edge/eve/pkg/pillar/base"
	generic "github.com/lf-edge/eve/pkg/pillar/nireconciler/genericitems"
	"github.com/lf-edge/eve/pkg/pillar/utils/generics"
	"github.com/vishvananda/netlink"
)

// IPSet : Linux ipset (https://ipset.netfilter.org/index.html).
type IPSet struct {
	// SetName : name of the IPSet.
	// See "SETNAME" in https://ipset.netfilter.org/ipset.man.html.
	SetName string
	// TypeName : type of the IPSet.
	// See "TYPENAME" in https://ipset.netfilter.org/ipset.man.html.
	// See "SET TYPES" on that website for the summary of available types.
	TypeName string
	// AddrFamily should be either AF_INET or AF_INET6.
	AddrFamily int
	// Entries : set of entries added to the IPSet.
	// Entry syntax depends on the type, for example "192.168.1.1,udp:53"
	// would be valid for typename "hash:ip,port".
	Entries []string
}

// Name returns the IPSet name.
func (s IPSet) Name() string {
	return s.SetName
}

// Label is not provided.
func (s IPSet) Label() string {
	return ""
}

// Type of the item.
func (s IPSet) Type() string {
	return generic.IPSetTypename
}

// Equal compares two IPSet instances.
func (s IPSet) Equal(other dg.Item) bool {
	s2, isIPSet := other.(IPSet)
	if !isIPSet {
		return false
	}
	return s.SetName == s2.SetName &&
		s.TypeName == s2.TypeName &&
		generics.EqualSets(s.Entries, s2.Entries)
}

// External returns false.
func (s IPSet) External() bool {
	return false
}

// String describes IPSet.
func (s IPSet) String() string {
	return fmt.Sprintf("IPSet: {setName: %s, typeName: %s, "+
		"addrFamily: %d, entries: %v}", s.SetName, s.TypeName,
		s.AddrFamily, s.Entries)
}

// Dependencies returns no dependencies.
func (s IPSet) Dependencies() (deps []dg.Dependency) {
	return nil
}

// IPSetConfigurator implements Configurator interface (libs/reconciler)
// for Linux ipset (from netfilter).
type IPSetConfigurator struct {
	Log *base.LogObject
}

const ipsetCmd = "ipset"

// Create adds new ipset.
func (c *IPSetConfigurator) Create(ctx context.Context, item dg.Item) error {
	ipset, isIPSet := item.(IPSet)
	if !isIPSet {
		return fmt.Errorf("invalid item type %T, expected IPSet", item)
	}
	var family string
	switch ipset.AddrFamily {
	case netlink.FAMILY_V4:
		family = "inet"
	case netlink.FAMILY_V6:
		family = "inet6"
	default:
		return fmt.Errorf("unsupported ipset address type: %d", ipset.AddrFamily)
	}
	args := []string{"create", ipset.SetName, ipset.TypeName, "family", family}
	if output, err := base.Exec(c.Log, ipsetCmd, args...).CombinedOutput(); err != nil {
		outputStr := strings.TrimSpace(string(output))
		err = fmt.Errorf("failed to create ipset %+v: %s (err: %w)",
			ipset, outputStr, err)
		c.Log.Error(err)
		return err
	}
	for _, entry := range ipset.Entries {
		args = []string{"add", ipset.SetName, entry}
		if output, err := base.Exec(c.Log, ipsetCmd, args...).CombinedOutput(); err != nil {
			outputStr := strings.TrimSpace(string(output))
			err = fmt.Errorf("failed to add entry %s into ipset %s: %s (err: %w)",
				entry, ipset.SetName, outputStr, err)
			c.Log.Error(err)
			return err
		}
	}
	return nil
}

// Modify adds and removes entries to match the new item.
// Entries added at runtime by other processes (e.g. dnsmasq) are left untouched.
func (c *IPSetConfigurator) Modify(ctx context.Context, oldItem, newItem dg.Item) (err error) {
	oldSet, isIPSet := oldItem.(IPSet)
	if !isIPSet {
		return fmt.Errorf("invalid item type %T, expected IPSet", oldItem)
	}
	newSet, isIPSet := newItem.(IPSet)
	if !isIPSet {
		return fmt.Errorf("invalid item type %T, expected IPSet", newItem)
	}
	for _, entry := range newSet.Entries {
		if generics.ContainsItem(oldSet.Entries, entry) {
			continue
		}
		args := []string{"-exist", "add", newSet.SetName, entry}
		if output, err := base.Exec(c.Log, ipsetCmd, args...).CombinedOutput(); err != nil {
			err = fmt.Errorf("failed to add entry %s into ipset %s: %s (err: %w)",
				entry, newSet.SetName, strings.TrimSpace(string(output)), err)
			c.Log.Error(err)
			return err
		}
	}
	for _, entry := range oldSet.Entries {
		if generics.ContainsItem(newSet.Entries, entry) {
			continue
		}
		args := []string{"-exist", "del", newSet.SetName, entry}
		if output, err := base.Exec(c.Log, ipsetCmd, args...).CombinedOutput(); err != nil {
			err = fmt.Errorf("failed to remove entry %s from ipset %s: %s (err: %w)",
				entry, newSet.SetName, strings.TrimSpace(string(output)), err)
			c.Log.Error(err)
			return err
		}
	}
	return nil
}

// Delete removes ipset.
func (c *IPSetConfigurator) Delete(ctx context.Context, item dg.Item) error {
	ipset, isIPSet := item.(IPSet)
	if !isIPSet {
		return fmt.Errorf("invalid item type %T, expected IPSet", item)
	}
	args := []string{"destroy", ipset.SetName}
	if _, err := base.Exec(c.Log, ipsetCmd, args...).CombinedOutput(); err != nil {
		err = fmt.Errorf("failed to remove ipset %+v: %w", ipset, err)
		c.Log.Error(err)
		return err
	}
	return nil
}

// NeedsRecreate returns true if anything other than the entries changes.
func (c *IPSetConfigurator) NeedsRecreate(oldItem, newItem dg.Item) (recreate bool) {
	oldSet, isIPSet := oldItem.(IPSet)
	if !isIPSet {
		return true
	}
	newSet, isIPSet := newItem.(IPSet)
	if !isIPSet {
		return true
	}
	return oldSet.SetName != newSet.SetName ||
		oldSet.TypeName != newSet.TypeName ||
		oldSet.AddrFamily != newSet.AddrFamily
}
