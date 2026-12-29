//go:build linux

package main

// Full VPN (use_exit) on Linux: sending this machine's own internet traffic into
// the overlay interface. Off unless vpn_routes is on, because Linux nodes are
// mostly servers, and because an operator may steer chosen traffic by hand.
//
// Routes alone (the two halves used on macOS and Windows) would cut a server off
// from whoever reaches it from outside: its replies would leave through the exit.
// So policy rules pick only what this machine starts by itself. The kernel looks
// a route up before it has chosen a source address for a new connection, so:
//
//	32700  APGO's own sockets (marked)       -> main table, never the tunnel
//	32701  no source address yet             -> main table, but not its default route
//	32702  from this node's overlay address  -> the same: local networks stay local
//	32703  no source address yet             -> table 16720: everything via the tunnel
//	32704  from this node's overlay address  -> the same, once the source is chosen
//
// Replies to connections from outside carry the address they came in on, and
// forwarded traffic (containers, a router's clients, peers using this node as
// their exit) carries its sender's. None of the rules match those.
//
// The overlay carries IPv4. IPv6 follows the same plan into the tunnel, where it
// is refused (rejectIPv6), so that programs fall back to IPv4 at once instead of
// going around the exit.
//
// The rules stand directly before the main table's own (32766): whatever other
// software has set up comes first. The table's routes belong to the interface and
// go when this process does; the rules left behind then match nothing.

import (
	"fmt"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	vpnTable = 16720
	vpnPref  = 32700 // to vpnPref+vpnPrefs-1
	vpnPrefs = 8
	// The mark on APGO's own sockets. One bit nobody else uses: the low byte is
	// multihome_linux.go's, 0x0f00 Cilium's, 0x2000 the container port mapper's,
	// 0x4000 and 0x8000 kube-proxy's, the upper half Calico's and Tailscale's.
	vpnMark = 0x1000
)

func steersInternet() bool { return vpnRoutes.Load() }

func enableFullTunnelRoutes() error {
	link, err := netlink.LinkByName(tunName)
	if err != nil {
		return fmt.Errorf("find %s: %w", tunName, err)
	}
	if other := vpnTableOwner(); other != "" && other != tunName {
		return fmt.Errorf("another APGO network on this machine (%s) already carries its internet traffic", other)
	}
	addrs, err := netlink.AddrList(link, netlink.FAMILY_V4)
	if err != nil || len(addrs) == 0 {
		return fmt.Errorf("%s has no address (%v)", tunName, err)
	}
	own := &net.IPNet{IP: addrs[0].IP, Mask: net.CIDRMask(32, 32)}
	none := &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(32, 32)}

	clearVPNRules()
	if err := netlink.RouteReplace(&netlink.Route{
		LinkIndex: link.Attrs().Index, Table: vpnTable, Scope: netlink.SCOPE_LINK,
		Dst: &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)}, Src: own.IP,
	}); err != nil {
		return fmt.Errorf("route everything via %s in table %d: %w", tunName, vpnTable, err)
	}
	err = addVPNRules(netlink.FAMILY_V4, []vpnRule{
		{marked: true, table: unix.RT_TABLE_MAIN},
		{from: none, table: unix.RT_TABLE_MAIN, noDefault: true},
		{from: own, table: unix.RT_TABLE_MAIN, noDefault: true},
		{from: none, table: vpnTable},
		{from: own, table: vpnTable},
	})
	if err != nil {
		clearVPNRules()
		return err
	}
	if err := captureIPv6(link); err != nil {
		log.Printf("[exit] WARNING: IPv6 is not held back (%v): programs that use it still reach the internet directly", err)
	}
	log.Printf("[exit] this machine's own internet traffic now goes into %s (table %d). Connections from outside, "+
		"local networks and forwarded traffic keep their routes", tunName, vpnTable)
	return nil
}

// captureIPv6 leads new IPv6 connections into the tunnel, where they are refused.
// A rule cannot match "no source address yet" for IPv6, but it can match every
// address that is set: those are the replies and forwarded traffic to leave alone.
func captureIPv6(link netlink.Link) error {
	routes, err := netlink.RouteList(nil, netlink.FAMILY_V6)
	if err != nil {
		return nil // no IPv6 on this machine
	}
	online := false
	for _, r := range routes {
		if r.Dst == nil || r.Dst.IP.IsUnspecified() {
			online = true
		}
	}
	if !online {
		return nil
	}
	if err := netlink.RouteReplace(&netlink.Route{
		LinkIndex: link.Attrs().Index, Table: vpnTable,
		Dst: &net.IPNet{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)},
	}); err != nil {
		return err
	}
	return addVPNRules(netlink.FAMILY_V6, []vpnRule{
		{marked: true, table: unix.RT_TABLE_MAIN},
		{from: &net.IPNet{IP: net.ParseIP("2000::"), Mask: net.CIDRMask(3, 128)}, table: unix.RT_TABLE_MAIN},
		{from: &net.IPNet{IP: net.ParseIP("fc00::"), Mask: net.CIDRMask(7, 128)}, table: unix.RT_TABLE_MAIN},
		{table: unix.RT_TABLE_MAIN, noDefault: true},
		{table: vpnTable},
	})
}

type vpnRule struct {
	marked    bool
	from      *net.IPNet
	table     int
	noDefault bool // ignore the table's default route
}

func addVPNRules(family int, rules []vpnRule) error {
	for i, v := range rules {
		r := netlink.NewRule()
		r.Family, r.Priority, r.Table, r.Src = family, vpnPref+i, v.table, v.from
		if v.marked {
			mask := uint32(vpnMark)
			r.Mark, r.Mask = vpnMark, &mask
		}
		if v.noDefault {
			r.SuppressPrefixlen = 0
		}
		if err := netlink.RuleAdd(r); err != nil {
			return fmt.Errorf("add rule %d (table %d): %w", r.Priority, r.Table, err)
		}
	}
	return nil
}

// vpnTableOwner is the interface that the table leads into, "" for none.
func vpnTableOwner() string {
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Table: vpnTable}, netlink.RT_FILTER_TABLE)
	if err != nil || len(routes) == 0 {
		return ""
	}
	link, err := netlink.LinkByIndex(routes[0].LinkIndex)
	if err != nil {
		return ""
	}
	return link.Attrs().Name
}

// clearVPNRules removes our rules and routes, also those of an earlier run.
func clearVPNRules() {
	for _, family := range []int{netlink.FAMILY_V4, netlink.FAMILY_V6} {
		rules, err := netlink.RuleList(family)
		if err != nil {
			continue
		}
		for _, r := range rules {
			if r.Priority < vpnPref || r.Priority >= vpnPref+vpnPrefs ||
				(r.Table != vpnTable && r.Table != unix.RT_TABLE_MAIN) {
				continue
			}
			del := netlink.NewRule()
			del.Family, del.Priority, del.Table = family, r.Priority, r.Table
			if err := netlink.RuleDel(del); err != nil {
				log.Printf("[exit] could not remove the rule %d: %v", r.Priority, err)
			}
		}
		routes, _ := netlink.RouteListFiltered(family, &netlink.Route{Table: vpnTable}, netlink.RT_FILTER_TABLE)
		for i := range routes {
			_ = netlink.RouteDel(&routes[i])
		}
	}
}

func disableFullTunnelRoutes() error {
	if other := vpnTableOwner(); other != "" && other != tunName {
		return nil // another network's
	}
	clearVPNRules()
	return nil
}

// prepareFullTunnel runs at every start, before anything is steered.
func prepareFullTunnel() {
	clearStaleFullTunnel()
	ownMarkMu.Lock()
	defer ownMarkMu.Unlock()
	if isNetChild() {
		_ = setOwnMark()
	}
}

// clearStaleFullTunnel removes what a client that was killed left behind. Rules
// of one that is running stay.
func clearStaleFullTunnel() {
	fullTunnelMu.Lock()
	defer fullTunnelMu.Unlock()
	if !fullTunnelActive && vpnTableOwner() == "" {
		clearVPNRules()
	}
}

// refreshFullTunnelRoutes sets the rules again after this node got another
// overlay address, which they name.
func refreshFullTunnelRoutes() {
	fullTunnelMu.Lock()
	defer fullTunnelMu.Unlock()
	if !fullTunnelActive {
		return
	}
	if err := enableFullTunnelRoutes(); err != nil {
		log.Printf("[exit] could not move the full-VPN rules to the new address: %v", err)
	}
}

// --- APGO's own sockets ------------------------------------------------------

var (
	ownMarkMu    sync.Mutex
	ownMarkSelf  bool // this process steers
	ownMarkChild bool // one of the networks it runs does
	ownMark      atomic.Bool
)

func init() {
	// The client's own name lookups. Other programs do theirs themselves.
	net.DefaultResolver.Dial = (&net.Dialer{Control: markOwnDial}).DialContext
}

func setOwnMark() error {
	// A process for another network cannot know who steers, so it always marks.
	// Without the rules above, the mark means nothing.
	on := ownMarkSelf || ownMarkChild || isNetChild()
	ownMark.Store(on)
	if GlobalConn == nil {
		return nil
	}
	return markUDP(GlobalConn, on)
}

// noteChildSteers says whether another network of this node carries the internet
// traffic. This network's own packets must then stay out of that tunnel.
func noteChildSteers(on bool) {
	ownMarkMu.Lock()
	defer ownMarkMu.Unlock()
	if ownMarkChild == on {
		return
	}
	ownMarkChild = on
	if !on {
		// Its process was stopped without warning and may have left its rules.
		time.AfterFunc(2*time.Second, clearStaleFullTunnel)
	}
	if err := setOwnMark(); err != nil {
		log.Printf("[exit] could not keep this network's own packets out of the tunnel: %v", err)
	}
}

func pinTransportToPhysicalInterface(conn *net.UDPConn) error {
	ownMarkMu.Lock()
	defer ownMarkMu.Unlock()
	if err := markUDP(conn, true); err != nil {
		return err
	}
	ownMarkSelf = true
	return setOwnMark()
}

func unpinTransport(*net.UDPConn) {
	ownMarkMu.Lock()
	defer ownMarkMu.Unlock()
	ownMarkSelf = false
	_ = setOwnMark()
}

func pinAuxUDPSocket(conn *net.UDPConn) { markOwnUDP(conn) }

// markOwnUDP keeps a helper socket of the client out of the tunnel.
func markOwnUDP(conn *net.UDPConn) {
	if conn != nil && ownMark.Load() {
		_ = markUDP(conn, true)
	}
}

// markOwnDial is markOwnUDP for a net.Dialer.
func markOwnDial(_, _ string, c syscall.RawConn) error {
	if ownMark.Load() {
		_ = markRaw(c, true)
	}
	return nil
}

func markUDP(conn *net.UDPConn, on bool) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return err
	}
	return markRaw(raw, on)
}

func markRaw(raw syscall.RawConn, on bool) error {
	mark := 0
	if on {
		mark = vpnMark
	}
	var serr error
	if err := raw.Control(func(fd uintptr) {
		serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, mark)
	}); err != nil {
		return err
	}
	return serr
}
