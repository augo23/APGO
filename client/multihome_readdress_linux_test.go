//go:build linux

package main

import (
	"net"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
)

// A policy-routed client that is re-addressed live keeps exactly one source
// rule, for its NEW address, and a /32. Needs root and its own network
// namespace (run in a throwaway container with APGO_NETLINK_TEST=1).
func TestPolicyRoutedReaddressLeavesNoStaleRule(t *testing.T) {
	if os.Getenv("APGO_NETLINK_TEST") != "1" || os.Geteuid() != 0 {
		t.Skip("needs root in a disposable network namespace (APGO_NETLINK_TEST=1)")
	}
	oldTun, oldNet := tunName, overlayNet
	t.Cleanup(func() { tunName, overlayNet = oldTun, oldNet })
	tunName = "ovltest0"
	_, overlayNet, _ = net.ParseCIDR("10.99.0.0/24")

	link := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: tunName}}
	if err := netlink.LinkAdd(link); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = netlink.LinkDel(link) })
	if err := netlink.LinkSetUp(link); err != nil {
		t.Fatal(err)
	}

	table, err := enableOverlayPolicyRouting("10.99.0.7/24", overlayNet)
	if err != nil {
		t.Fatal(err)
	}
	rulesFor := func() []string {
		rules, err := netlink.RuleList(netlink.FAMILY_V4)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, r := range rules {
			if r.Table == table && r.Src != nil {
				out = append(out, r.Src.String())
			}
		}
		return out
	}
	if got := rulesFor(); len(got) != 1 || got[0] != "10.99.0.7/32" {
		t.Fatalf("after setup: rules %v", got)
	}

	if err := reAddressTUN("10.99.0.7", "10.99.0.9/24"); err != nil {
		t.Fatal(err)
	}
	if got := rulesFor(); len(got) != 1 || got[0] != "10.99.0.9/32" {
		t.Fatalf("after re-address: rules %v (the old address must not keep routing via this tunnel)", got)
	}
	l, _ := netlink.LinkByName(tunName)
	addrs, _ := netlink.AddrList(l, netlink.FAMILY_V4)
	if len(addrs) != 1 || addrs[0].IPNet.String() != "10.99.0.9/32" {
		t.Fatalf("after re-address: addresses %v, want only 10.99.0.9/32", addrs)
	}
}

// With a SIBLING client on the host owning the overlay /24, a reply carrying
// this client's mark (traffic this node forwarded as an exit) must route via
// THIS client's tunnel, never the sibling's; and the kernel must not forward
// between the two tunnels.
func TestPolicyReturnPathAndSiblingIsolation(t *testing.T) {
	if os.Getenv("APGO_NETLINK_TEST") != "1" || os.Geteuid() != 0 {
		t.Skip("needs root in a disposable network namespace (APGO_NETLINK_TEST=1)")
	}
	ipt, err := linuxIptables()
	if err != nil {
		t.Skip("no iptables in this environment: ", err)
	}
	oldTun, oldNet := tunName, overlayNet
	t.Cleanup(func() { tunName, overlayNet = oldTun, oldNet })
	_, overlayNet, _ = net.ParseCIDR("10.98.0.0/24")

	mk := func(name, cidr string) netlink.Link {
		l := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}
		if err := netlink.LinkAdd(l); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = netlink.LinkDel(l) })
		_ = netlink.LinkSetUp(l)
		if cidr != "" {
			a, _ := netlink.ParseAddr(cidr)
			if err := netlink.AddrAdd(l, a); err != nil {
				t.Fatal(err)
			}
		}
		got, _ := netlink.LinkByName(name)
		return got
	}
	sibling := mk("ovlsib0", "10.98.0.1/24") // the first client: connected /24
	tunName = "ovlsib1"
	mine := mk(tunName, "")

	if setupOverlayCoexistence("10.98.0.7/24"); overlayPolicyTable() == 0 {
		t.Fatal("policy routing not enabled next to a sibling")
	}
	table := overlayPolicyTable()
	via := func(mark uint32) string {
		routes, err := netlink.RouteGetWithOptions(net.ParseIP("10.98.0.50"), &netlink.RouteGetOptions{Mark: mark})
		if err != nil || len(routes) == 0 {
			t.Fatalf("route get (mark %#x): %v", mark, err)
		}
		switch routes[0].LinkIndex {
		case mine.Attrs().Index:
			return "mine"
		case sibling.Attrs().Index:
			return "sibling"
		}
		return "other"
	}
	if got := via(uint32(policyMark(table))); got != "mine" {
		t.Fatalf("a marked reply routes via %s's tunnel, want this client's", got)
	}
	if got := via(0); got != "sibling" {
		t.Fatalf("unmarked host traffic routes via %s, want the sibling (unchanged)", got)
	}
	out, _ := exec.Command(ipt, "-S", "FORWARD").CombinedOutput()
	for _, want := range []string{"-i ovlsib1 -o ovlsib+ -j DROP", "-i ovlsib+ -o ovlsib1 -j DROP", "-i ovlsib1 -o ovlsib1 -j ACCEPT"} {
		if !strings.Contains(string(out), want) {
			t.Fatalf("missing FORWARD rule %q in:\n%s", want, out)
		}
	}
	// Re-running (a restart, a re-address) does not stack rules.
	if _, err := enableOverlayPolicyRouting("10.98.0.8/24", overlayNet); err != nil {
		t.Fatal(err)
	}
	out, _ = exec.Command(ipt, "-S", "FORWARD").CombinedOutput()
	if n := strings.Count(string(out), "-i ovlsib1 -o ovlsib+ -j DROP"); n != 1 {
		t.Fatalf("FORWARD drop rule present %d times after a re-run", n)
	}
}
