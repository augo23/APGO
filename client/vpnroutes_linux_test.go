//go:build linux

package main

import (
	"net"
	"os"
	"runtime"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// Which way the kernel sends what, with full VPN on. In a network namespace of
// its own, so it needs root; elsewhere it is skipped.
func TestFullVPNRoutes(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root")
	}
	runtime.LockOSThread() // never unlocked: the thread keeps the namespace and ends with the test
	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		t.Skip("no network namespace:", err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	add := func(name string, addrs ...string) netlink.Link {
		l := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: name}}
		must(netlink.LinkAdd(l))
		must(netlink.LinkSetUp(l))
		for _, a := range addrs {
			addr, err := netlink.ParseAddr(a)
			must(err)
			addr.Flags = unix.IFA_F_NODAD
			must(netlink.AddrAdd(l, addr))
		}
		return l
	}
	eth := add("eth0", "192.168.1.20/24", "2001:db8::20/64")
	tun := add("ovl0", "10.22.55.7/24")
	add("docker0", "172.17.0.1/16")
	for _, gw := range []string{"192.168.1.1", "2001:db8::1"} {
		must(netlink.RouteAdd(&netlink.Route{LinkIndex: eth.Attrs().Index, Gw: net.ParseIP(gw)}))
	}
	names := map[int]string{}
	links, err := netlink.LinkList()
	must(err)
	for _, l := range links {
		names[l.Attrs().Index] = l.Attrs().Name
	}
	way := func(to, from string, mark uint32) string {
		o := &netlink.RouteGetOptions{Mark: mark, SrcAddr: net.ParseIP(from)}
		r, err := netlink.RouteGetWithOptions(net.ParseIP(to), o)
		if err != nil || len(r) == 0 {
			return "none"
		}
		return names[r[0].LinkIndex]
	}

	was, wasActive := tunName, fullTunnelActive
	tunName = "ovl0"
	defer func() { tunName, fullTunnelActive = was, wasActive }()
	check := func(when, vpn string, own string) {
		t.Helper()
		for _, c := range []struct {
			what, to, from string
			mark           uint32
			want           string
		}{
			{"a new connection", "203.0.113.9", "", 0, vpn},
			{"the same with its source chosen", "203.0.113.9", own, 0, vpn},
			{"a reply to someone outside", "203.0.113.9", "192.168.1.20", 0, "eth0"},
			{"APGO's own packets", "203.0.113.9", "", vpnMark, "eth0"},
			{"the local network", "192.168.1.5", "", 0, "eth0"},
			{"a container on this machine", "172.17.0.5", "", 0, "docker0"},
			{"the overlay", "10.22.55.9", "", 0, "ovl0"},
			{"a new IPv6 connection", "2001:db8:1::9", "", 0, vpn},
			{"an IPv6 reply", "2001:db8:1::9", "2001:db8::20", 0, "eth0"},
			{"APGO's own IPv6 packets", "2001:db8:1::9", "", vpnMark, "eth0"},
			{"the local network over IPv6", "2001:db8::5", "", 0, "eth0"},
		} {
			if got := way(c.to, c.from, c.mark); got != c.want {
				t.Errorf("%s, %s: leaves through %s, want %s", when, c.what, got, c.want)
			}
		}
	}
	rules := func() (n int) {
		for _, f := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
			l, err := netlink.RuleList(f)
			must(err)
			n += len(l)
		}
		return n
	}
	before := rules()
	must(enableFullTunnelRoutes())
	check("on", "ovl0", "10.22.55.7")
	on := rules()
	must(enableFullTunnelRoutes())
	if rules() != on {
		t.Errorf("switching it on twice stacks rules: %d, then %d", on, rules())
	}

	// A new overlay address.
	fullTunnelActive = true
	must(reAddressTUN("10.22.55.7", "10.22.55.8/24"))
	check("re-addressed", "ovl0", "10.22.55.8")
	fullTunnelActive = false

	// Another network of this node cannot take over, or clear the rules.
	add("apg1", "10.22.56.7/24")
	tunName = "apg1"
	if err := enableFullTunnelRoutes(); err == nil {
		t.Error("two networks carry the internet traffic")
	}
	must(disableFullTunnelRoutes())
	clearStaleFullTunnel()
	check("with another network", "ovl0", "10.22.55.8")
	tunName = "ovl0"

	must(disableFullTunnelRoutes())
	check("off", "eth0", "10.22.55.8")
	if rules() != before {
		t.Errorf("off leaves rules behind: %d, had %d", rules(), before)
	}

	// Killed: the interface goes, the rules stay until the next start.
	must(enableFullTunnelRoutes())
	must(netlink.LinkDel(tun))
	if got := way("203.0.113.9", "", 0); got != "eth0" {
		t.Errorf("after a crash the machine has no internet: %s", got)
	}
	if got := way("2001:db8:1::9", "", 0); got != "eth0" {
		t.Errorf("after a crash the machine has no IPv6: %s", got)
	}
	clearStaleFullTunnel()
	if rules() != before {
		t.Errorf("the next start leaves old rules: %d, had %d", rules(), before)
	}
}
