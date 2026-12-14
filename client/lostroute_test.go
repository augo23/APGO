package main

import (
	"net"
	"testing"
	"time"
)

// withLostRouteState gives a test its own session table and known-peer map.
func withLostRouteState(t *testing.T) *SessionTable {
	t.Helper()
	knownPeersMu.Lock()
	savedPeers := knownPeers
	knownPeers = map[string]time.Time{}
	knownPeersMu.Unlock()
	savedSessions := GlobalSessions
	tbl := NewSessionTable(nil)
	GlobalSessions = tbl
	t.Cleanup(func() {
		tbl.Close()
		GlobalSessions = savedSessions
		knownPeersMu.Lock()
		knownPeers = savedPeers
		knownPeersMu.Unlock()
	})
	return tbl
}

// estab puts an established session for peer at addr into tbl.
func estab(tbl *SessionTable, addr *net.UDPAddr, peer [32]byte) {
	tbl.mu.Lock()
	tbl.byAddr[addr.String()] = &session{addr: addr, established: true, peerStatic: peer, lastSeen: time.Now()}
	tbl.mu.Unlock()
}

// A route that was established and then went silent must stay on the retry
// list, even when no discovery source re-advertises it: otherwise nothing on
// this side dials it again and the link waits for the far side to call back.
func TestRememberLostRouteKeepsRedialling(t *testing.T) {
	tbl := withLostRouteState(t)
	lost := &net.UDPAddr{IP: net.ParseIP("203.0.113.7"), Port: 52232}
	tbl.MarkRouteLost(lost, [32]byte{1})
	rememberLostRoute(lost)
	rememberLostRoute(nil)
	rememberLostRoute(&net.UDPAddr{IP: net.ParseIP("203.0.113.8")}) // no port

	list := knownPeerList()
	if len(list) != 1 || list[0] != "203.0.113.7:52232" {
		t.Fatalf("knownPeerList() = %v, want only the lost route 203.0.113.7:52232", list)
	}
	if tbl.ShouldSkip(lost) {
		t.Fatal("a just-lost route must be dialable immediately")
	}
}

// The session-lost callback also fires when a peer is REVOKED. Those routes
// were never marked lost by liveness and must not be queued for re-dialling.
func TestRememberLostRouteIgnoresRevocations(t *testing.T) {
	withLostRouteState(t)
	rememberLostRoute(&net.UDPAddr{IP: net.ParseIP("203.0.113.7"), Port: 52232})
	if list := knownPeerList(); len(list) != 0 {
		t.Fatalf("knownPeerList() = %v, want nothing for a route that was not lost to liveness", list)
	}
}

// The silence eviction marks the route lost, so the callback queues it.
func TestEvictStaleMarksRouteLost(t *testing.T) {
	tbl := withLostRouteState(t)
	lost := &net.UDPAddr{IP: net.ParseIP("203.0.113.7"), Port: 52232}
	estab(tbl, lost, [32]byte{1})
	tbl.mu.Lock()
	tbl.byAddr[lost.String()].lastSeen = time.Now().Add(-2 * sessionStaleTimeout)
	tbl.mu.Unlock()
	done := make(chan struct{})
	tbl.SetSessionLostCallback(func(a *net.UDPAddr) { rememberLostRoute(a); close(done) })

	tbl.evictStale()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("session-lost callback did not run")
	}
	if !tbl.RouteJustLost(lost) {
		t.Fatal("evictStale did not mark the silent route as lost")
	}
	if list := knownPeerList(); len(list) != 1 {
		t.Fatalf("knownPeerList() = %v, want the evicted route queued", list)
	}
}

// After a route is lost, failed re-punches stay on the short interval so both
// ends' attempts overlap; an ordinary known-good endpoint still climbs to 60s.
func TestLostRouteRetriesStayFast(t *testing.T) {
	tbl := withLostRouteState(t)
	lost := &net.UDPAddr{IP: net.ParseIP("203.0.113.7"), Port: 52232}
	other := &net.UDPAddr{IP: net.ParseIP("203.0.113.9"), Port: 4000}

	tbl.MarkRouteLost(lost, [32]byte{1})
	tbl.RecordSuccess(other)
	for i := 0; i < 8; i++ {
		tbl.RecordFailure(lost)
		tbl.RecordFailure(other)
	}
	tbl.mu.RLock()
	lostWait := time.Until(tbl.peerBackoff[lost.String()].until)
	otherWait := time.Until(tbl.peerBackoff[other.String()].until)
	tbl.mu.RUnlock()
	if lostWait > lostRouteRetryEvery {
		t.Errorf("lost route backs off %v after 8 failures, want <= %v", lostWait, lostRouteRetryEvery)
	}
	if otherWait < 50*time.Second {
		t.Errorf("ordinary known-good endpoint backs off %v, want the 60s cap", otherWait)
	}

	// Once the fast window is over, the lost route reverts to the normal cap.
	tbl.mu.Lock()
	tbl.peerBackoff[lost.String()].fastUntil = time.Now().Add(-time.Second)
	tbl.mu.Unlock()
	tbl.RecordFailure(lost)
	tbl.mu.RLock()
	lostWait = time.Until(tbl.peerBackoff[lost.String()].until)
	tbl.mu.RUnlock()
	if lostWait < 50*time.Second {
		t.Errorf("after the fast window the lost route backs off %v, want the 60s cap", lostWait)
	}

	// A successful handshake ends the lost-route state.
	tbl.MarkRouteLost(lost, [32]byte{1})
	tbl.RecordSuccess(lost)
	if tbl.RouteJustLost(lost) {
		t.Error("route still marked lost after a successful handshake")
	}
}

// A lost backup route is not re-punched while its peer is reachable over
// another address: each fresh session would briefly take over as primary.
func TestLostRouteCoveredByOtherRoute(t *testing.T) {
	tbl := withLostRouteState(t)
	peer := [32]byte{7}
	lost := &net.UDPAddr{IP: net.ParseIP("203.0.113.7"), Port: 3564}
	primary := &net.UDPAddr{IP: net.ParseIP("198.51.100.4"), Port: 52232}

	tbl.MarkRouteLost(lost, peer)
	if tbl.LostRouteCovered(lost) {
		t.Fatal("peer has no other route yet, the lost route must be re-punched")
	}
	estab(tbl, primary, peer)
	if !tbl.LostRouteCovered(lost) {
		t.Fatal("peer is connected on another address, the lost route should not be re-punched")
	}
	if tbl.LostRouteCovered(primary) {
		t.Fatal("an endpoint that was never lost must not be reported as covered")
	}
}

// Relay circuits' synthetic addresses are not dialable and must not be queued.
func TestRememberLostRouteSkipsRelayCircuits(t *testing.T) {
	tbl := withLostRouteState(t)
	synth := &net.UDPAddr{IP: net.ParseIP("240.0.0.5"), Port: 1}
	tbl.MarkRouteLost(synth, [32]byte{1})
	rememberLostRoute(synth)
	if list := knownPeerList(); len(list) != 0 {
		t.Fatalf("knownPeerList() = %v, want no synthetic relay address", list)
	}
}

// The re-added entry still ages out: a peer that is really gone is retried for
// knownPeerExpiry and then dropped, not dialled forever.
func TestRememberLostRouteExpires(t *testing.T) {
	tbl := withLostRouteState(t)
	lost := &net.UDPAddr{IP: net.ParseIP("203.0.113.7"), Port: 52232}
	tbl.MarkRouteLost(lost, [32]byte{1})
	rememberLostRoute(lost)
	knownPeersMu.Lock()
	knownPeers["203.0.113.7:52232"] = time.Now().Add(-knownPeerExpiry - time.Second)
	knownPeersMu.Unlock()

	if list := knownPeerList(); len(list) != 0 {
		t.Fatalf("knownPeerList() = %v, want the expired lost route dropped", list)
	}
}
