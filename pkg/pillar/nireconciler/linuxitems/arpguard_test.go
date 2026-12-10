// Copyright (c) 2026 Zededa, Inc.
// SPDX-License-Identifier: Apache-2.0

package linuxitems

import (
	"context"
	"net"
	"os/exec"
	"strings"
	"testing"

	"github.com/lf-edge/eve/pkg/pillar/base"
	"github.com/lf-edge/eve/pkg/pillar/nireconciler/genericitems"
	"github.com/sirupsen/logrus"
)

func arpFilters(t *testing.T, ifName, prio string) string {
	out, err := exec.Command("tc", "filter", "show", "dev", ifName, "parent", "ffff:",
		"protocol", "arp", "prio", prio).Output()
	if err != nil {
		t.Fatalf("tc filter show: %v", err)
	}
	return string(out)
}

// Run with CAP_NET_ADMIN, e.g. unshare -rn go test -run TestARPGuardConfigurator.
func TestARPGuardConfigurator(t *testing.T) {
	const ifName = "arpguard0"
	if _, err := exec.LookPath("tc"); err != nil {
		t.Skip("tc is not installed")
	}
	if err := exec.Command("ip", "link", "add", ifName, "type", "dummy").Run(); err != nil {
		t.Skipf("cannot create a dummy interface (needs CAP_NET_ADMIN): %v", err)
	}
	defer exec.Command("ip", "link", "del", ifName).Run()
	if out, err := exec.Command("tc", "qdisc", "add", "dev", ifName,
		"ingress").CombinedOutput(); err != nil {
		t.Fatalf("tc qdisc add: %s %v", out, err)
	}
	logger := logrus.StandardLogger()
	c := &ARPGuardConfigurator{Log: base.NewSourceLogObject(logger, "test", 1)}
	ctx := context.Background()
	netIf := genericitems.NetworkIf{IfName: ifName}
	guard1 := ARPGuard{NetIf: netIf,
		DeniedSenderIPs: []net.IP{net.ParseIP("10.10.10.1"), net.ParseIP("10.10.10.3")}}
	guard2 := ARPGuard{NetIf: netIf,
		DeniedSenderIPs: []net.IP{net.ParseIP("192.168.1.254")}}

	if err := c.Create(ctx, guard1); err != nil {
		t.Fatal(err)
	}
	prio1 := arpFilters(t, ifName, "1")
	for _, match := range []string{"0a0a/0000ffff at 12", "0a010000/ffff0000 at 16",
		"0a030000/ffff0000 at 16", "gact action drop"} {
		if !strings.Contains(prio1, match) {
			t.Errorf("prio 1 filters lack %q:\n%s", match, prio1)
		}
	}

	if err := c.Modify(ctx, guard1, guard2); err != nil {
		t.Fatal(err)
	}
	if out := arpFilters(t, ifName, "1"); strings.TrimSpace(out) != "" {
		t.Errorf("prio 1 filters not removed:\n%s", out)
	}
	prio2 := arpFilters(t, ifName, "2")
	if !strings.Contains(prio2, "c0a8/0000ffff at 12") ||
		!strings.Contains(prio2, "01fe0000/ffff0000 at 16") {
		t.Errorf("unexpected prio 2 filters:\n%s", prio2)
	}

	if err := c.Modify(ctx, guard2, guard1); err != nil {
		t.Fatal(err)
	}
	if out := arpFilters(t, ifName, "2"); strings.TrimSpace(out) != "" {
		t.Errorf("prio 2 filters not removed:\n%s", out)
	}
	if out := arpFilters(t, ifName, "1"); !strings.Contains(out, "0a030000/ffff0000 at 16") {
		t.Errorf("prio 1 filters not installed:\n%s", out)
	}

	if err := c.Delete(ctx, guard1); err != nil {
		t.Fatal(err)
	}
	for _, prio := range []string{"1", "2"} {
		if out := arpFilters(t, ifName, prio); strings.TrimSpace(out) != "" {
			t.Errorf("prio %s filters not removed:\n%s", prio, out)
		}
	}
	// Deleting again, or without the qdisc, is not an error.
	if err := c.Delete(ctx, guard1); err != nil {
		t.Error(err)
	}
	exec.Command("tc", "qdisc", "del", "dev", ifName, "ingress").Run()
	if err := c.Delete(ctx, guard1); err != nil {
		t.Error(err)
	}
}
