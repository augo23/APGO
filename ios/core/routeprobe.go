package overlaymobile

// routeprobe.go sends a peer's traffic over its FASTEST route when it can be
// reached at several addresses.
//
// A peer is often reachable at several addresses at once: its LAN address,
// its public endpoint, an IPv6 address. Any of them can complete a handshake,
// and SessionTable.set used to hand the route to whichever finished LAST. That
// is wrong whenever one address leads somewhere slow. An endpoint learned from
// a tracker or PEX can be a forwarder far away that passes the (still
// end-to-end encrypted) packets on to the peer. Observed: a peer 45 ms away
// routed through a host in another country at 300+ ms, because that path
// happened to hand shake a few seconds after the direct one.
//
// The fix is to measure. Every peer with more than one established route gets
// the existing exit latency ping ('e', echoed as 'r') on EACH of its routes;
// every node already answers it, on the address it arrived from. The echoed
// timestamp carries routeProbeFlag so the reply is recorded against that one
// address and kept out of exit and replica selection, which rank peers rather
// than addresses.
//
// Choosing between routes:
//   - A better route class always wins (LAN, then IPv6, then NAT'd IPv4; see
//     routeClass), as ip_learning already does. Latency never pulls traffic
//     off a LAN onto the internet.
//   - Within a class, the faster route wins, with hysteresis: it has to be
//     clearly faster (routeSwitchMargin), so two similar paths do not
//     flip-flop.
//   - A switch needs BOTH routes to have answered the latest probe round.
//     A route that has just died still holds its last good RTT, and reverting
//     to it would blackhole the peer. Dead routes are left to the existing
//     liveness rules (RouteIsLive, the stale sweep), which already fail over.

import (
	"encoding/binary"
	"log"
	"net"
	"sync"
	"time"
)

const (
	routeProbeEvery = 15 * time.Second
	// routeProbeFlag marks a route probe's timestamp. UnixNano stays below
	// 2^63 until the year 2262, so the top bit is free; peers echo all eight
	// bytes unchanged.
	routeProbeFlag = uint64(1) << 63
	// routeSwitchMinGain is the smallest RTT improvement worth a switch.
	routeSwitchMinGain = 5 * time.Millisecond
)

var (
	routeProbeMu sync.Mutex
	// routeProbeRound is when the latest probe round was sent to each peer
	// (UnixNano). A measurement older than that predates the round.
	routeProbeRound = map[[32]byte]int64{}
)

// routeSwitchMargin is how much faster a route must be to take over from the
// incumbent: a fifth of the incumbent's RTT, and at least routeSwitchMinGain.
func routeSwitchMargin(cur time.Duration) time.Duration {
	if m := cur / 5; m > routeSwitchMinGain {
		return m
	}
	return routeSwitchMinGain
}

// routeProbeLoop measures every multi-route peer's routes on a fixed cadence.
// It ends when the session table it adopted is replaced: the mobile core
// builds a new table on every Start and starts a new loop with it.
func routeProbeLoop() {
	t := time.NewTicker(routeProbeEvery)
	defer t.Stop()
	var table *SessionTable
	for range t.C {
		pauseWhileDormant(nil)
		cur := GlobalSessions
		if table == nil {
			table = cur
		}
		if cur == nil {
			continue
		}
		if cur != table {
			return
		}
		if quietSelf.Load() > 0 {
			continue // this phone is asleep (quietpeer.go)
		}
		for pub := range cur.multiRoutePeers() {
			routeProbePeer(pub)
		}
	}
}

// routeProbePeer pings every established route of pub once.
func routeProbePeer(pub [32]byte) {
	if GlobalSessions == nil || GlobalConn == nil || pub == ([32]byte{}) {
		return
	}
	addrs := GlobalSessions.routesFor(pub)
	if len(addrs) < 2 {
		return
	}
	now := time.Now().UnixNano()
	routeProbeMu.Lock()
	routeProbeRound[pub] = now
	routeProbeMu.Unlock()
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(now)|routeProbeFlag)
	ping := append(append(append([]byte(nil), ctlMagic...), 'e'), ts[:]...)
	for _, a := range addrs {
		if s := GlobalSessions.GetByAddr(a); s != nil && s.Established() {
			_ = sendPacket(GlobalConn, a, s, ping)
		}
	}
}

// noteRouteRTT records the round trip of a ping sent at sentNs over raddr,
// then re-evaluates which of the peer's routes should carry its traffic.
func noteRouteRTT(s *session, raddr *net.UDPAddr, sentNs int64) {
	now := time.Now().UnixNano()
	rtt := now - sentNs
	if rtt <= 0 || rtt > int64(10*time.Second) {
		return // clock step, or an echo that is not ours
	}
	s.rttNs.Store(rtt)
	s.rttAt.Store(now)
	routePrefer(s.peerStatic)
}

// routePrefer moves pub's traffic onto its best route if that is clearly
// better than the one carrying it now.
func routePrefer(pub [32]byte) {
	if GlobalSessions == nil || pub == ([32]byte{}) {
		return
	}
	addrs := GlobalSessions.routesFor(pub)
	if len(addrs) < 2 {
		return
	}
	routeProbeMu.Lock()
	round := routeProbeRound[pub]
	routeProbeMu.Unlock()

	type route struct {
		addr  *net.UDPAddr
		class int
		rtt   time.Duration
		fresh bool // answered the latest probe round
	}
	routes := make([]route, 0, len(addrs))
	for _, a := range addrs {
		s := GlobalSessions.GetByAddr(a)
		if s == nil || !routeProbeLive(a) {
			continue
		}
		at := s.rttAt.Load()
		routes = append(routes, route{addr: a, class: routeClass(a),
			rtt: time.Duration(s.rttNs.Load()), fresh: round != 0 && at >= round})
	}
	var best *route
	for i := range routes {
		r := &routes[i]
		if !r.fresh {
			continue
		}
		if best == nil || r.class > best.class || (r.class == best.class && r.rtt < best.rtt) {
			best = r
		}
	}
	if best == nil {
		return
	}
	for i := range routes {
		cur := &routes[i]
		if cur.addr == best.addr || !ipLearning.RoutesVia(cur.addr) {
			continue
		}
		switch {
		case cur.class > best.class:
			continue // never trade a better route class for latency
		case cur.class < best.class:
			// Better class: take it (ip_learning would on the next packet).
		case !cur.fresh:
			continue // no current measurement: leave it to the liveness rules
		case best.rtt+routeSwitchMargin(cur.rtt) > cur.rtt:
			continue // not clearly faster
		}
		ipLearning.RemapAddr(cur.addr, best.addr)
		log.Printf("[route] %s: traffic moved from %s (%s) to %s (%s), the faster route",
			peerLabelByPub(pub), cur.addr, fmtRouteRTT(cur.rtt, cur.fresh), best.addr, fmtRouteRTT(best.rtt, true))
	}
}

func fmtRouteRTT(d time.Duration, fresh bool) string {
	if !fresh || d <= 0 {
		return "rtt unknown"
	}
	return d.Round(time.Millisecond).String()
}

// peerLabelByPub names a peer for the log: its friendly name if known, else
// its key fingerprint.
func peerLabelByPub(pub [32]byte) string {
	if n := resolvePeerName(pub); n != "" {
		return n
	}
	return peerKeyFingerprint(pub[:])
}

// routesFor lists the established, directly reachable addresses of pub. A
// public-relay circuit address is excluded: it is never a routable next hop
// (see IPLearning.Learn).
func (t *SessionTable) routesFor(pub [32]byte) []*net.UDPAddr {
	t.mu.RLock()
	defer t.mu.RUnlock()
	var out []*net.UDPAddr
	for _, s := range t.byAddr {
		if s.established && s.peerStatic == pub && s.addr != nil && !isSyntheticRelayAddr(s.addr) {
			out = append(out, s.addr)
		}
	}
	return out
}

// multiRoutePeers is the set of peers with more than one established route.
func (t *SessionTable) multiRoutePeers() map[[32]byte]bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	n := map[[32]byte]int{}
	for _, s := range t.byAddr {
		if s.established && s.peerStatic != ([32]byte{}) && s.addr != nil && !isSyntheticRelayAddr(s.addr) {
			if s.quietEvery() > 0 {
				continue // asleep: measuring its routes would wake it (quietpeer.go)
			}
			n[s.peerStatic]++
		}
	}
	out := map[[32]byte]bool{}
	for k, c := range n {
		if c > 1 {
			out[k] = true
		}
	}
	return out
}

// routeRTTFor is the last measured RTT over addr, or 0 when unknown.
func (t *SessionTable) routeRTTFor(addr *net.UDPAddr) time.Duration {
	s := t.GetByAddr(addr)
	if s == nil || s.rttAt.Load() == 0 {
		return 0
	}
	return time.Duration(s.rttNs.Load())
}
