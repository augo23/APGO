package overlaymobile

import (
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/flynn/noise"
)

// A peer reachable directly (45 ms) and through a far-away forwarder (300 ms)
// that handshakes LAST must end up routed over the direct path once both
// routes are measured, and must not flip back and forth after that.
func TestRoutePreferFastestRoute(t *testing.T) {
	oldS, oldL, oldConn := GlobalSessions, ipLearning, GlobalConn
	t.Cleanup(func() { GlobalSessions, ipLearning, GlobalConn = oldS, oldL, oldConn })
	GlobalSessions = NewSessionTable(nil)
	ipLearning = NewIPLearningTable()
	GlobalConn = nil // probes are not sent; the test feeds the echoes itself

	var pub [32]byte
	pub[0] = 7
	const ip = "10.22.55.7"
	direct := &net.UDPAddr{IP: net.ParseIP("192.0.2.77"), Port: 52232}
	fwd := &net.UDPAddr{IP: net.ParseIP("198.51.100.18"), Port: 3564}
	lan := &net.UDPAddr{IP: net.ParseIP("192.168.20.207"), Port: 32555}
	add := func(a *net.UDPAddr) *session {
		GlobalSessions.set(a, &session{addr: a, send: &noise.CipherState{}, recv: &noise.CipherState{},
			established: true, lastSeen: time.Now(), peerStatic: pub, createdAt: time.Now()})
		return GlobalSessions.GetByAddr(a)
	}
	round := func() int64 {
		now := time.Now().UnixNano()
		routeProbeMu.Lock()
		routeProbeRound[pub] = now
		routeProbeMu.Unlock()
		return now
	}
	echo := func(s *session, a *net.UDPAddr, sent int64, rtt time.Duration) {
		noteRouteRTT(s, a, sent-int64(rtt)) // as if sent rtt earlier
	}
	routed := func() string { return ipLearning.Lookup(ip).String() }

	sd := add(direct)
	ipLearning.Learn(ip, direct)
	sf := add(fwd) // the newer handshake takes the route, as before
	if routed() != fwd.String() {
		t.Fatalf("precondition: newest handshake should hold the route, got %s", routed())
	}

	// Round 1: the forwarder answers first. The direct route has not answered
	// this round yet, so nothing moves on stale information.
	r1 := round()
	echo(sf, fwd, r1+int64(time.Millisecond), 300*time.Millisecond)
	if routed() != fwd.String() {
		t.Fatalf("moved before the direct route was measured: %s", routed())
	}
	// The direct route answers: clearly faster, so it takes over.
	echo(sd, direct, r1+int64(2*time.Millisecond), 45*time.Millisecond)
	if routed() != direct.String() {
		t.Fatalf("faster direct route did not take over: %s", routed())
	}

	// Round 2: the forwarder is now marginally faster. Not enough to switch.
	r2 := round()
	echo(sd, direct, r2+int64(time.Millisecond), 45*time.Millisecond)
	echo(sf, fwd, r2+int64(2*time.Millisecond), 40*time.Millisecond)
	if routed() != direct.String() {
		t.Fatalf("flipped on a 5ms difference: %s", routed())
	}

	// Round 3: the direct route stops answering (its last RTT is still the
	// best on record). The incumbent is direct, so nothing changes; and a
	// route that did not answer is never chosen.
	r3 := round()
	echo(sf, fwd, r3+int64(time.Millisecond), 300*time.Millisecond)
	if routed() != direct.String() {
		t.Fatalf("moved to a slower route while the incumbent was merely unmeasured: %s", routed())
	}

	// A LAN route beats both WAN routes even when it measures slower.
	sl := add(lan)
	ipLearning.Learn(ip, lan)
	if routed() != lan.String() {
		t.Fatalf("precondition: LAN should hold the route, got %s", routed())
	}
	r4 := round()
	echo(sl, lan, r4+int64(time.Millisecond), 60*time.Millisecond)
	echo(sd, direct, r4+int64(2*time.Millisecond), 20*time.Millisecond)
	if routed() != lan.String() {
		t.Fatalf("latency pulled traffic off the LAN: %s", routed())
	}

	// A tagged echo through the real pong handler lands on the route.
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(time.Now().Add(-30*time.Millisecond).UnixNano())|routeProbeFlag)
	before := sf.rttAt.Load()
	handleExitPong(fwd, ts[:])
	if sf.rttAt.Load() == before || sf.rttNs.Load() < int64(30*time.Millisecond) {
		t.Fatalf("tagged echo not recorded on its route (rtt %v)", time.Duration(sf.rttNs.Load()))
	}

	// Probe echoes never reach exit selection.
	exitMu.Lock()
	_, isExit := exitCandidates[pub]
	exitMu.Unlock()
	if isExit {
		t.Fatal("a route probe created an exit candidate")
	}
}
