package overlaymobile

// forwarder.go refuses paths that run through a machine nobody asked for.
// Shared verbatim by the desktop client and the mobile core.
//
// THE PROBLEM
//
// Some machines on the BitTorrent DHT are not what they seem: a packet sent to
// them is passed on to another node, under an address of THEIRS that stands in
// for the sender from then on. Our DHT announcement passes through one, and the
// node behind it stores what it sees, as the protocol demands: the stand-in,
// as an address of this network. Other devices look the network up, get the
// stand-in, dial it, and reach the real device, because the machine forwards
// that too. The handshake succeeds, since both ends are genuine.
//
// The machine is no member and cannot read anything. But it sees which
// addresses talk to each other, when and how much, it can cut them off, and it
// is slow (190 ms between two computers in one house, in the case that led to
// this file). Peer exchange then keeps its addresses alive for weeks.
//
// THE CHECK
//
// Only the two ends together can tell. Inside the encrypted session each says
// which address it sees the other at, and which public addresses it has itself
// (STUN). On a direct path at least one of the two recognises itself. When
// NEITHER does, something in between rewrites both, and the path is dropped.
// Asking for both keeps NATs with several public addresses, and routers with two
// internet connections, out of it: they change one end only.
//
// Two phones that leave the same Wi-Fi together both know only their old address
// for a moment. So the mismatch has to last (pathConfirm), and learning a new
// address of our own takes back every earlier verdict.
//
// Private addresses are exempt, and so are static_peers: a forwarder somebody
// set up on purpose.

import (
	"encoding/json"
	"log"
	"net"
	"net/netip"
	"sort"
	"sync"
	"time"
)

const (
	pathFrame = 'O' // "I see you at ..., and I am ..."

	// ownAddrMemory keeps an address of ours valid for this long after STUN
	// last reported it: a peer may still see the previous one after a roam.
	ownAddrMemory = time.Hour
	// forwardedFor is how long a stand-in is neither dialled nor answered.
	forwardedFor = 6 * time.Hour
	forwardedMax = 1024
	pathOwnMax   = 16
)

// pathConfirm is how long both ends must look wrong before a path is dropped.
var pathConfirm = 3 * time.Minute

// pathReport is the body of a path frame.
type pathReport struct {
	Seen string   `json:"s"`           // the endpoint the receiver appears at, seen from here
	Own  []string `json:"o,omitempty"` // the sender's own public addresses
	Keep bool     `json:"k,omitempty"` // the sender dials this address on purpose
	Bad  bool     `json:"b,omitempty"` // the sender has just dropped this path
}

// suspectPath is a path that looks forwarded and is not confirmed yet.
type suspectPath struct {
	peer [32]byte
	last pathReport
}

var pathState = struct {
	sync.Mutex
	suspects  map[netip.AddrPort]*suspectPath
	own       map[netip.Addr]time.Time
	wanted    map[netip.AddrPort]bool // static peers
	forwarded map[netip.AddrPort]time.Time
	said      map[netip.Addr]time.Time
}{
	suspects:  map[netip.AddrPort]*suspectPath{},
	own:       map[netip.Addr]time.Time{},
	wanted:    map[netip.AddrPort]bool{},
	forwarded: map[netip.AddrPort]time.Time{},
	said:      map[netip.Addr]time.Time{},
}

func addrPortOf(a *net.UDPAddr) netip.AddrPort {
	if a == nil {
		return netip.AddrPort{}
	}
	ap := a.AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap().WithZone(""), ap.Port())
}

var sharedAddrSpace = netip.MustParsePrefix("100.64.0.0/10") // a carrier's inner network

// pathCheckable: a public internet address, not a LAN, a tunnel or one of our
// relay circuits (240.0.0.0/4).
func pathCheckable(ip netip.Addr) bool {
	return ip.IsValid() && ip.IsGlobalUnicast() && !ip.IsPrivate() && !sharedAddrSpace.Contains(ip) &&
		!(ip.Is4() && ip.As4()[0] >= 240)
}

// noteOwnPublicEndpoint records what STUN or our router says we are.
func noteOwnPublicEndpoint(ep string) {
	ap, err := netip.ParseAddrPort(ep)
	if err != nil {
		return
	}
	if ip := ap.Addr().Unmap(); pathCheckable(ip) {
		pathState.Lock()
		if _, known := pathState.own[ip]; !known {
			clear(pathState.forwarded) // judged without knowing this
		}
		pathState.own[ip] = time.Now()
		pathState.Unlock()
	}
}

// wantPath exempts a configured peer address, which may be a host name.
func wantPath(ep string) {
	if a, err := net.ResolveUDPAddr("udp", ep); err == nil {
		pathState.Lock()
		pathState.wanted[addrPortOf(a)] = true
		pathState.Unlock()
	}
}

// ownPublicAddrs lists our public addresses, in a fixed order so that an
// unchanged report is recognised as one already sent (recordsync.go).
func ownPublicAddrs() []netip.Addr {
	noteOwnPublicEndpoint(currentPublicEndpoint())
	for _, ep := range globalIPv6Endpoints(1) {
		noteOwnPublicEndpoint(ep)
	}
	pathState.Lock()
	defer pathState.Unlock()
	var out []netip.Addr
	for ip, t := range pathState.own {
		if time.Since(t) > ownAddrMemory {
			delete(pathState.own, ip)
			continue
		}
		out = append(out, ip)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out[:min(len(out), pathOwnMax)]
}

// strangeAddr reports whether ip is nowhere near any of own: a carrier may hand
// out several addresses, but from one block. Unknown, and so false, when own
// has none of the same kind.
func strangeAddr(ip netip.Addr, own []netip.Addr) bool {
	known := false
	for _, o := range own {
		if o.Is4() != ip.Is4() {
			continue
		}
		known = true
		bits := 16
		if !ip.Is4() {
			bits = 32
		}
		if p, err := o.Prefix(bits); err == nil && p.Contains(ip) {
			return false
		}
	}
	return known
}

// buildPathReport is the frame for the peer at raddr, or nil if there is
// nothing to check on that path.
func buildPathReport(raddr *net.UDPAddr) []byte {
	ap := addrPortOf(raddr)
	if !pathCheckable(ap.Addr()) {
		return nil
	}
	r := pathReport{Seen: ap.String()}
	for _, ip := range ownPublicAddrs() {
		r.Own = append(r.Own, ip.String())
	}
	pathState.Lock()
	r.Keep = pathState.wanted[ap]
	pathState.Unlock()
	return pathReportFrame(r)
}

func pathReportFrame(r pathReport) []byte {
	b, err := json.Marshal(r)
	if err != nil {
		return nil
	}
	return append(append(append([]byte(nil), ctlMagic...), pathFrame), b...)
}

// handlePathReport compares the peer's view of this path with ours.
func handlePathReport(raddr *net.UDPAddr, body []byte) {
	var r pathReport
	if len(body) > 2048 || json.Unmarshal(body, &r) != nil || len(r.Own) > pathOwnMax {
		return
	}
	s := GlobalSessions.GetByAddr(raddr)
	if s == nil {
		return
	}
	ap := addrPortOf(raddr)
	me, forwarded := pathForwarded(ap, r)
	pathState.Lock()
	sus := pathState.suspects[ap]
	switch {
	case !forwarded:
		delete(pathState.suspects, ap)
	case r.Bad:
		delete(pathState.suspects, ap)
		pathState.Unlock()
		dropForwardedPath(raddr, me, false) // the peer has confirmed it
		return
	case sus != nil && sus.peer == s.peerStatic:
		sus.last = r
	case len(pathState.suspects) < forwardedMax:
		sus = &suspectPath{peer: s.peerStatic, last: r}
		pathState.suspects[ap] = sus
		time.AfterFunc(pathConfirm, func() { confirmForwarded(raddr, sus) })
	}
	pathState.Unlock()
}

// confirmForwarded judges a suspect again by the peer's latest report and by
// what we know of ourselves now.
func confirmForwarded(raddr *net.UDPAddr, sus *suspectPath) {
	ap := addrPortOf(raddr)
	pathState.Lock()
	if pathState.suspects[ap] != sus {
		pathState.Unlock()
		return // cleared, or somebody else is there now
	}
	delete(pathState.suspects, ap)
	r := sus.last
	pathState.Unlock()
	if s := GlobalSessions.GetByAddr(raddr); s == nil || s.peerStatic != sus.peer {
		return
	}
	if me, forwarded := pathForwarded(ap, r); forwarded {
		dropForwardedPath(raddr, me, true)
	}
}

// pathForwarded reports whether, by this report, neither end of the path to ap
// recognises its own address, and where the peer sees us.
func pathForwarded(ap netip.AddrPort, r pathReport) (me netip.AddrPort, forwarded bool) {
	pathState.Lock()
	wanted := pathState.wanted[ap]
	pathState.Unlock()
	seen, err := netip.ParseAddrPort(r.Seen)
	if err != nil || wanted || r.Keep || !pathCheckable(ap.Addr()) {
		return me, false
	}
	var theirs []netip.Addr
	for _, s := range r.Own {
		if ip, err := netip.ParseAddr(s); err == nil {
			theirs = append(theirs, ip.Unmap())
		}
	}
	me = netip.AddrPortFrom(seen.Addr().Unmap(), seen.Port())
	if !pathCheckable(me.Addr()) || !strangeAddr(ap.Addr(), theirs) {
		return me, false // the peer knows the address we reach it at
	}
	own := ownPublicAddrs()
	// The peer's word is enough only where we do not know our own address.
	return me, strangeAddr(me.Addr(), own) || r.Bad && len(own) == 0
}

// dropForwardedPath closes the session at raddr and stops using that address, and
// me, which stands in for ourselves: dialling it would reach us.
func dropForwardedPath(raddr *net.UDPAddr, me netip.AddrPort, tell bool) {
	s := GlobalSessions.GetByAddr(raddr)
	if s == nil {
		return
	}
	ap, now := addrPortOf(raddr), time.Now()
	pathState.Lock()
	if len(pathState.forwarded) >= forwardedMax {
		clear(pathState.forwarded)
	}
	pathState.forwarded[ap] = now.Add(forwardedFor)
	pathState.forwarded[me] = now.Add(forwardedFor)
	said := now.Sub(pathState.said[ap.Addr()]) < forwardedFor
	if !said {
		if len(pathState.said) >= forwardedMax {
			clear(pathState.said)
		}
		pathState.said[ap.Addr()] = now
	}
	pathState.Unlock()
	if !said {
		log.Printf("[path] %s is not %s's own address, and it sees us at %s, which is not ours: a machine we don't know "+
			"passes our packets on. It can't read them. Not using it any more",
			raddr, peerLabelByPub(s.peerStatic), me.Addr())
	}
	if tell && GlobalConn != nil {
		r := pathReport{Seen: ap.String(), Bad: true}
		for _, ip := range ownPublicAddrs() {
			r.Own = append(r.Own, ip.String())
		}
		_ = sendPacket(GlobalConn, raddr, s, pathReportFrame(r))
	}
	knownPeersMu.Lock()
	delete(knownPeers, raddr.String())
	delete(knownPeers, me.String())
	knownPeersMu.Unlock()
	GlobalSessions.Evict(raddr)
	ipLearning.ForgetAddr(raddr)
}

// isForwardedPath reports whether addr was found to be a stand-in recently.
func isForwardedPath(addr *net.UDPAddr) bool {
	pathState.Lock()
	defer pathState.Unlock()
	if len(pathState.forwarded) == 0 {
		return false
	}
	ap := addrPortOf(addr)
	t, ok := pathState.forwarded[ap]
	if ok && time.Now().After(t) {
		delete(pathState.forwarded, ap)
		return false
	}
	return ok
}

// dhtReplyForwarded reports whether a DHT reply shows that the node behind it
// sees us at an address that is not ours: "ip" is where our query came from
// (BEP 42). An announcement to such a node would publish the stand-in.
func dhtReplyForwarded(ip string) bool {
	if len(ip) != 6 {
		return false // not said, or IPv6
	}
	a, _ := netip.AddrFromSlice([]byte(ip[:4]))
	return pathCheckable(a) && strangeAddr(a, ownPublicAddrs())
}
