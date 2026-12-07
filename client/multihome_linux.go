//go:build linux

package main

// multihome_linux.go lets TWO overlay clients share one network namespace.
//
// THE PROBLEM (and why a different interface name does not solve it)
//
// The TUN name is already allocated dynamically — ovl0, ovl1, … — so two
// clients never fight over the device itself. The collision is in the ROUTING
// TABLE. Each client normally assigns its address as a /24, which installs a
// CONNECTED route for the whole overlay subnet:
//
//	ovl7  10.22.22.7/24   -> connected route 10.22.22.0/24 dev ovl7
//	ovl8  10.22.22.22/24  -> connected route 10.22.22.0/24 dev ovl8   <-- same!
//
// Two identical routes, and the kernel picks between them by metric/order —
// effectively arbitrarily. Replies to an overlay peer then leave through the
// WRONG tunnel, under the wrong node identity, and the far end sees packets
// from an address it associates with a different key. Observed symptoms:
// heavy ping loss, "message authentication failed", "replayed or expired
// nonce", constant re-handshakes.
//
// THE FIX: /32 + SOURCE-BASED POLICY ROUTING
//
// The second (and later) client on a host:
//
//	1. assigns its overlay address as a /32, so it adds NO connected /24 and
//	   cannot compete with the existing one; and
//	2. installs its own routing table containing the overlay /24 via its own
//	   TUN, selected by an `ip rule` matching FROM its own address.
//
// Result: traffic sourced from THIS client's overlay address always leaves
// through THIS client's tunnel, while everything else on the host keeps using
// the first client exactly as before. This is the standard multi-homing
// pattern (`ip rule from <addr> lookup <table>`), and it is what makes
// hostNetwork viable on a node that already runs another overlay client.
//
// Everything here is best-effort and self-healing: if the rules cannot be
// installed we log precisely why and continue in the previous (single-client)
// behaviour rather than failing to start.

import (
	"fmt"
	"log"
	"net"
	"os/exec"
	"sync"

	"github.com/vishvananda/netlink"
)

// policyState is this client's policy-routing table, 0 while it is the only
// overlay client on the host (no policy routing).
var policyState struct {
	sync.Mutex
	table int
}

func overlayPolicyTable() int {
	policyState.Lock()
	defer policyState.Unlock()
	return policyState.table
}

// policyTableBase is where per-client routing tables start. Well above the
// reserved IDs (main=254, default=253, local=255) and clear of the ranges
// systemd-networkd and Kubernetes CNIs typically use.
const policyTableBase = 7100

// overlaySiblingOnHost reports an EXISTING interface (not ours) that already
// carries a connected route for the overlay subnet, or "" if none. That is the
// precise condition under which a second client must switch to policy routing.
func overlaySiblingOnHost(myLink string, overlay *net.IPNet) string {
	if overlay == nil {
		return ""
	}
	routes, err := netlink.RouteList(nil, netlink.FAMILY_V4)
	if err != nil {
		return ""
	}
	ones, _ := overlay.Mask.Size()
	for _, r := range routes {
		if r.Dst == nil || r.Gw != nil { // connected routes only
			continue
		}
		rOnes, _ := r.Dst.Mask.Size()
		if rOnes != ones || !r.Dst.IP.Equal(overlay.IP) {
			continue
		}
		link, err := netlink.LinkByIndex(r.LinkIndex)
		if err != nil || link.Attrs().Name == myLink {
			continue
		}
		return link.Attrs().Name
	}
	return ""
}

// enableOverlayPolicyRouting makes this client coexist with an existing
// overlay client in the same namespace. addrCIDR is our overlay address (e.g.
// "10.22.22.22/24"); it is re-applied as a /32. Returns the table id used.
func enableOverlayPolicyRouting(addrCIDR string, overlay *net.IPNet) (int, error) {
	ip, _, err := net.ParseCIDR(addrCIDR)
	if err != nil {
		return 0, fmt.Errorf("parse overlay address %q: %w", addrCIDR, err)
	}
	link, err := netlink.LinkByName(tunName)
	if err != nil {
		return 0, fmt.Errorf("find %s: %w", tunName, err)
	}

	// 1. Replace the /24 with a /32 so no connected subnet route is created.
	if addrs, err := netlink.AddrList(link, netlink.FAMILY_V4); err == nil {
		for i := range addrs {
			_ = netlink.AddrDel(link, &addrs[i])
		}
	}
	host32 := &netlink.Addr{IPNet: &net.IPNet{IP: ip, Mask: net.CIDRMask(32, 32)}}
	if err := netlink.AddrAdd(link, host32); err != nil && err.Error() != "file exists" {
		return 0, fmt.Errorf("add %s/32: %w", ip, err)
	}

	// 2. A private table holding the overlay subnet via our own TUN. The id is
	// derived from the interface index so two clients never pick the same one.
	table := policyTableBase + link.Attrs().Index
	route := &netlink.Route{
		LinkIndex: link.Attrs().Index,
		Dst:       overlay,
		Table:     table,
		Scope:     netlink.SCOPE_LINK,
	}
	if err := netlink.RouteReplace(route); err != nil {
		return 0, fmt.Errorf("route %s dev %s table %d: %w", overlay, tunName, table, err)
	}

	// 3. Select that table for anything sourced from our own overlay address.
	rule := netlink.NewRule()
	rule.Src = &net.IPNet{IP: ip, Mask: net.CIDRMask(32, 32)}
	rule.Table = table
	rule.Priority = table
	_ = netlink.RuleDel(rule) // idempotent across restarts
	if err := netlink.RuleAdd(rule); err != nil {
		return 0, fmt.Errorf("ip rule from %s lookup %d: %w", ip, table, err)
	}
	removeStalePolicyRules(table, ip)
	policyState.Lock()
	policyState.table = table
	policyState.Unlock()
	if err := installPolicyReturnPath(table); err != nil {
		log.Printf("[multihome] WARNING: %v. Replies to traffic this node forwards (exit mode) may be "+
			"delivered through the OTHER overlay client's tunnel, and the kernel may forward between the "+
			"two tunnels. Run this client in its own network namespace to be safe.", err)
	}
	return table, nil
}

// THE RETURN PATH, AND KEEPING SIBLINGS APART
//
// The source rule above covers traffic FROM this node's overlay address. It
// does not cover traffic this node FORWARDS: an overlay peer using this node
// as its exit. Replies to that traffic come back from the internet, conntrack
// rewrites their destination to the peer's overlay address, and the main table
// routes that address via the sibling client's connected /24. The reply is
// then handed to the OTHER client, which may belong to a different network,
// and may even deliver it to a device there that happens to hold the same
// overlay address.
//
// So connections that enter through this client's tunnel carry a connection
// mark, replies get the mark back on their packets, and a fwmark rule routes
// them through this client's table. Only the low byte of the mark is used
// (policyMarkMask), and it is set and matched under that mask, so marks other
// software keeps (kube-proxy, Calico, Cilium) are left alone.
//
// The kernel must also never forward between this client's tunnel and a
// sibling's: the exit rules accept anything to or from the overlay subnet,
// which on a shared host would bridge two separate overlays.

const policyMarkMask = 0xff

// policyMark is this client's mark value, 1..254, derived from its table.
func policyMark(table int) int { return table%254 + 1 }

func installPolicyReturnPath(table int) error {
	dev := tunName
	if dev == "" {
		return fmt.Errorf("no tunnel device")
	}
	ipt, err := linuxIptables()
	if err != nil {
		return fmt.Errorf("cannot install the return path: %w", err)
	}
	prefix, _ := splitTunName(dev)
	mark := fmt.Sprintf("0x%x/0x%x", policyMark(table), policyMarkMask)
	mask := fmt.Sprintf("0x%x", policyMarkMask)
	// Each rule: delete any earlier copy, then add, so restarts never stack them.
	type rule struct {
		table, chain string
		insert       bool // -I at the top of the chain instead of -A
		spec         []string
	}
	rules := []rule{
		{"mangle", "PREROUTING", false, []string{"-i", dev, "-j", "CONNMARK", "--set-xmark", mark}},
		{"mangle", "PREROUTING", false, []string{"!", "-i", dev, "-m", "connmark", "--mark", mark,
			"-j", "CONNMARK", "--restore-mark", "--nfmask", mask, "--ctmask", mask}},
		// Inserted in this order, so the ACCEPT for dev->dev ends up above
		// the two DROPs that would otherwise match it.
		{"filter", "FORWARD", true, []string{"-i", dev, "-o", prefix + "+", "-j", "DROP"}},
		{"filter", "FORWARD", true, []string{"-i", prefix + "+", "-o", dev, "-j", "DROP"}},
		{"filter", "FORWARD", true, []string{"-i", dev, "-o", dev, "-j", "ACCEPT"}},
	}
	for _, r := range rules {
		del := append([]string{"-t", r.table, "-D", r.chain}, r.spec...)
		for exec.Command(ipt, del...).Run() == nil {
		}
		op := "-A"
		if r.insert {
			op = "-I"
		}
		add := append([]string{"-t", r.table, op, r.chain}, r.spec...)
		if out, err := exec.Command(ipt, add...).CombinedOutput(); err != nil {
			return fmt.Errorf("%s %v: %v (%s)", ipt, add, err, out)
		}
	}
	fw := netlink.NewRule()
	fw.Mark = uint32(policyMark(table))
	fw.Mask = new(uint32)
	*fw.Mask = policyMarkMask
	fw.Table = table
	fw.Priority = table
	_ = netlink.RuleDel(fw)
	if err := netlink.RuleAdd(fw); err != nil {
		return fmt.Errorf("ip rule fwmark %s lookup %d: %w", mark, table, err)
	}
	log.Printf("[multihome] return path: connections entering %s are marked %s and their replies routed via table %d; "+
		"forwarding between %s and other %s* tunnels is dropped", dev, mark, table, dev, prefix)
	return nil
}

// removeStalePolicyRules deletes every rule that sends traffic to OUR table
// from any address other than ip. After a live re-address the rule for the
// old address would otherwise stay: once a sibling client on this host is
// given that address, its traffic would match the stale rule and leave
// through THIS client's tunnel, under this node's identity.
func removeStalePolicyRules(table int, ip net.IP) {
	rules, err := netlink.RuleList(netlink.FAMILY_V4)
	if err != nil {
		log.Printf("[multihome] could not list policy rules to clear stale ones: %v", err)
		return
	}
	for i := range rules {
		r := rules[i]
		if r.Table != table || r.Src == nil {
			continue
		}
		if ones, _ := r.Src.Mask.Size(); ones == 32 && r.Src.IP.Equal(ip) {
			continue
		}
		if err := netlink.RuleDel(&r); err != nil {
			log.Printf("[multihome] could not remove stale rule 'from %s lookup %d': %v", r.Src, table, err)
			continue
		}
		log.Printf("[multihome] removed stale rule 'from %s lookup %d' (this node no longer holds that address)", r.Src, table)
	}
}

// reAddressOverlayPolicy re-addresses a policy-routed client: /32 address,
// rule for the new address, stale rules gone. ok is false when the client is
// not policy-routed and the plain re-address applies.
func reAddressOverlayPolicy(newCIDR string) (ok bool, err error) {
	if overlayPolicyTable() == 0 || overlayNet == nil {
		return false, nil
	}
	_, err = enableOverlayPolicyRouting(newCIDR, overlayNet)
	return true, err
}

// setupOverlayCoexistence is called after the TUN is up. It detects a sibling
// overlay client on this host and, if present, switches to /32 + policy
// routing. No-op (and no behaviour change) when this is the only client.
func setupOverlayCoexistence(addrCIDR string) {
	if addrCIDR == "" || overlayNet == nil || tunName == "" {
		return
	}
	sibling := overlaySiblingOnHost(tunName, overlayNet)
	if sibling == "" {
		return // sole overlay client on this host — nothing to do
	}
	log.Printf("[multihome] another overlay client is already on this host (%s carries %s). "+
		"Switching %s to /32 + source-based policy routing so both can coexist.",
		sibling, overlayNet, tunName)
	table, err := enableOverlayPolicyRouting(addrCIDR, overlayNet)
	if err != nil {
		log.Printf("[multihome] could NOT install policy routing (%v). This host now has two "+
			"connected routes for %s and the kernel will choose between them arbitrarily — expect "+
			"packet loss and repeated re-handshakes. Run this client in its own network namespace "+
			"(a non-hostNetwork pod/container) instead.", err, overlayNet)
		return
	}
	log.Printf("[multihome] ready: %s holds %s/32, table %d routes %s via %s, "+
		"rule 'from %s lookup %d'. Traffic from this node's overlay address now always uses %s.",
		tunName, stripMask(addrCIDR), table, overlayNet, tunName, stripMask(addrCIDR), table, tunName)
}
