package main

// vpnroutes.go — shared helper for full-VPN (use_exit) mode.
//
// When use_exit is on, the OS must steer ALL internet-bound traffic into the
// overlay TUN (where the client forwards it to the selected exit node). The
// per-OS half is in vpnroutes_darwin.go and vpnroutes_windows.go, described
// here, and in vpnroutes_linux.go, which works with policy rules instead:
//
//   enableFullTunnelRoutes           — install 0.0.0.0/1 + 128.0.0.0/1 via the
//                                      TUN (more specific than the real default
//                                      route, so it wins without touching it)
//   pinTransportToPhysicalInterface  — bind the UDP transport socket to the
//                                      physical default interface so the
//                                      client's own encrypted packets to peers
//                                      NEVER match those routes (no loop)
//
// The routes are interface-scoped, so they disappear automatically when the
// TUN goes away (client exit/crash) — no cleanup pass needed.

import (
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"sync/atomic"
)

// physIfIndex caches the physical default interface's index, captured by
// pinTransportToPhysicalInterface BEFORE the full-tunnel routes go in (a
// route lookup done afterward would resolve to the TUN itself). Auxiliary
// short-lived sockets (tracker announces) reuse it via pinAuxUDPSocket.
var physIfIndex int

// physicalDefaultInterface returns the interface currently carrying the
// system's default route. Uses a connected-UDP route lookup (no packet is
// sent) and must therefore run BEFORE the full-tunnel routes are installed.
func physicalDefaultInterface() (*net.Interface, error) {
	c, err := net.Dial("udp4", "8.8.8.8:53")
	if err != nil {
		return nil, err
	}
	local := c.LocalAddr().(*net.UDPAddr).IP
	_ = c.Close()

	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	for i := range ifs {
		addrs, err := ifs[i].Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP.Equal(local) {
				return &ifs[i], nil
			}
		}
	}
	return nil, errors.New("could not match the default-route source address to an interface")
}

// vpnRoutes is vpn_routes: on Linux, use_exit then covers this machine's own
// internet traffic by itself. Without it, the exit gets what the operator routes
// into the overlay interface.
var vpnRoutes atomic.Bool

// internetUsesTunnel reports whether internet traffic of this machine really
// enters the overlay interface: the operating system's own answer, whoever set
// the routes. Without vpn_routes, "Full VPN active" would be a false promise.
func internetUsesTunnel() bool {
	ifi, err := physicalDefaultInterface()
	return err == nil && tunName != "" && ifi.Name == tunName
}

// rejectIPv6 is the answer to an IPv6 packet that full VPN has led into the
// tunnel: "no route" (ICMPv6). The program that sent it then uses IPv4, which the
// overlay carries, instead of waiting for a timeout. nil if no answer is due.
func rejectIPv6(pkt []byte) []byte {
	const head = 40
	if len(pkt) < head || pkt[0]>>4 != 6 {
		return nil
	}
	src, dst := net.IP(pkt[8:24]), net.IP(pkt[24:40])
	if src.IsUnspecified() || src.IsMulticast() || dst.IsMulticast() || dst.IsLinkLocalUnicast() {
		return nil
	}
	if pkt[6] == 58 && (len(pkt) == head || pkt[head] < 128) {
		return nil // never an error about an error
	}
	quoted := pkt[:min(len(pkt), 1280-head-8)]
	out := make([]byte, head+8+len(quoted))
	out[0] = 0x60
	binary.BigEndian.PutUint16(out[4:], uint16(8+len(quoted)))
	out[6], out[7] = 58, 64
	copy(out[8:], dst)
	copy(out[24:], src)
	out[head] = 1 // destination unreachable, code 0: no route
	copy(out[head+8:], quoted)
	sum := uint32(8+len(quoted)) + 58 // the pseudo header's length and protocol
	for i := 8; i < len(out); i += 2 {
		w := uint32(out[i]) << 8
		if i+1 < len(out) {
			w |= uint32(out[i+1])
		}
		sum += w
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	binary.BigEndian.PutUint16(out[head+2:], ^uint16(sum))
	return out
}

// parseDefaultRoute picks the unscoped default route (no "I" flag) on a
// non-tunnel interface from `netstat -rn` output, falling back to a scoped one.
func parseDefaultRoute(out string) (gw, ifname string) {
	var scopedGW, scopedIf string
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 || f[0] != "default" {
			continue
		}
		g, flags, nif := f[1], f[2], f[3]
		if strings.HasPrefix(nif, "utun") || strings.HasPrefix(nif, "ipsec") || !strings.Contains(flags, "G") {
			continue
		}
		host := g
		if i := strings.IndexByte(host, '%'); i >= 0 {
			host = host[:i]
		}
		if net.ParseIP(host) == nil {
			continue // "link#N" and the like
		}
		if strings.Contains(flags, "I") {
			if scopedGW == "" {
				scopedGW, scopedIf = g, nif
			}
			continue
		}
		return g, nif
	}
	return scopedGW, scopedIf
}
