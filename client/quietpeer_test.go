package main

import (
	"net"
	"testing"
	"time"
)

// The desktop's half: a sleeping phone's ask is answered, its session is left
// out of everything periodic, and the agreement ends by itself.
func TestQuietPeerAskAgreeAndRelease(t *testing.T) {
	tbl := withLostRouteState(t)
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	sink, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	oldConn, oldKP, oldPQ := GlobalConn, gKP, pqEnabled
	GlobalConn, gKP, pqEnabled = conn, testKeypair(t), false
	t.Cleanup(func() {
		conn.Close()
		sink.Close()
		GlobalConn, gKP, pqEnabled = oldConn, oldKP, oldPQ
	})
	phone := sink.LocalAddr().(*net.UDPAddr)
	s := testPeerSession(t, gKP, testKeypair(t), phone)
	s.addr = phone
	tbl.set(phone, s)
	pc := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}
	estab(tbl, pc, [32]byte{7})

	ask := func(every time.Duration) {
		handleQuietFrame(buildQuietFrame(quietAsk, every)[len(ctlMagic)+1:], phone)
	}
	ask(5 * time.Second)
	ask(10 * time.Minute)
	if s.quietEvery() != 0 {
		t.Fatal("agreed to an interval outside the bounds")
	}
	ask(25 * time.Second)
	if s.quietEvery() != 25*time.Second || s.staleAfter() != 90*time.Second {
		t.Fatalf("interval %v, liveness window %v", s.quietEvery(), s.staleAfter())
	}
	sink.SetReadDeadline(time.Now().Add(2 * time.Second))
	for i := 0; i < 2; i++ { // the agreement and our keepalive
		if _, _, err := sink.ReadFromUDP(make([]byte, 2048)); err != nil {
			t.Fatalf("answer %d: %v", i+1, err)
		}
	}
	if got := signalTargets(); len(got) != 1 || got[0].String() != pc.String() {
		t.Fatalf("signalling went to %v, want only the awake peer", got)
	}
	if n := len(refreshTargets()); n != 2 {
		t.Fatalf("first refresh reached %d peers, want 2", n)
	}
	if n := len(refreshTargets()); n != 1 {
		t.Fatalf("a refresh a moment later reached %d peers, want the awake one", n)
	}

	// The phone vanished: the agreement lapses and the normal sweep applies.
	s.quiet.askedAt.Store(time.Now().Add(-2 * time.Minute).UnixNano())
	if s.quietEvery() != 0 || s.staleAfter() != sessionStaleTimeout {
		t.Fatal("an agreement nobody renews still holds")
	}
	ask(25 * time.Second)
	ask(0)
	if s.quietEvery() != 0 {
		t.Fatal("still quiet after the phone woke up")
	}
	s.quiet.timerMu.Lock()
	defer s.quiet.timerMu.Unlock()
	if s.quiet.timer != nil {
		t.Fatal("timer left running")
	}
}
