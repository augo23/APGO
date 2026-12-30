package main

import (
	"net"
	"testing"
	"time"
)

// A phone that went silent is not called every few seconds: it calls when it is
// back, and each of our calls would keep its radio up.
func TestSilentPhoneIsLeftAlone(t *testing.T) {
	tbl := withLostRouteState(t)
	phone := &net.UDPAddr{IP: net.ParseIP("203.0.113.7"), Port: 52232}
	estab(tbl, phone, [32]byte{1})
	tbl.mu.Lock()
	s := tbl.byAddr[phone.String()]
	s.lastSeen = time.Now().Add(-2 * sessionStaleTimeout)
	tbl.mu.Unlock()
	s.quiet.phone.Store(true)
	tbl.evictStale()

	if tbl.GetByAddr(phone) != nil {
		t.Fatal("the session is still there")
	}
	if tbl.RouteJustLost(phone) || !tbl.ShouldSkip(phone) {
		t.Fatal("treated like a computer that lost its connection")
	}
	wait := func() time.Duration {
		tbl.mu.RLock()
		defer tbl.mu.RUnlock()
		return time.Until(tbl.peerBackoff[phone.String()].until).Round(time.Second)
	}
	if wait() != phoneRetryEvery {
		t.Fatalf("called again after %v, want %v", wait(), phoneRetryEvery)
	}
	tbl.RecordFailure(phone)
	if wait() != phoneRetryEvery {
		t.Fatalf("after a failed call the next one is in %v, want %v", wait(), phoneRetryEvery)
	}
	tbl.RecordSuccess(phone)
	if tbl.ShouldSkip(phone) {
		t.Fatal("still skipped after it called")
	}
}

// A node looks for others on its network quickly after a start or a change of
// network, and hardly at all once it is connected.
func TestLANPace(t *testing.T) {
	tbl := withLostRouteState(t)
	var p lanPace
	now := time.Now()
	if p.beacon(now) != lanBeaconFast || p.sweep(now) != lanSweepFast {
		t.Fatal("slow at the start")
	}
	p.since = now.Add(-lanFastFor)
	later := now.Add(time.Second)
	if p.beacon(later) != lanBeaconFast || p.sweep(later) != lanSweepAlone {
		t.Fatal("a node without peers has to go on looking")
	}
	estab(tbl, &net.UDPAddr{IP: net.ParseIP("203.0.113.7"), Port: 4000}, [32]byte{1})
	if p.beacon(later) != lanBeaconSlow || p.sweep(later) != lanSweepSettled {
		t.Fatal("still looking although connected")
	}
	if after := later.Add(time.Hour); p.beacon(after) != lanBeaconFast {
		t.Fatal("slow after waking up")
	}
	p.since, p.seen = now.Add(-lanFastFor), later
	p.nets = "203.0.113.0/24"
	if p.beacon(later) != lanBeaconFast || p.sweep(later) != lanSweepFast {
		t.Fatal("slow on a new network")
	}
}
