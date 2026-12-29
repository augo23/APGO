package main

import (
	"bytes"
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
		recordJobs.Wait()
		conn.Close()
		sink.Close()
		GlobalConn, gKP, pqEnabled = oldConn, oldKP, oldPQ
	})
	phone := sink.LocalAddr().(*net.UDPAddr)
	s := testPeerSession(t, gKP, testKeypair(t), phone)
	s.addr = phone
	tbl.set(phone, s)
	pc := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}
	awake := testPeerSession(t, gKP, testKeypair(t), pc)
	tbl.set(pc, awake)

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
	// Its records come when it asks, not with the periodic refresh.
	if got := refreshTargets(); len(got) != 1 || got[0].String() != pc.String() {
		t.Fatalf("the refresh goes to %v, want only the awake peer", got)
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

// quietNet is a node with one phone, reached over nRoutes addresses. got returns
// the frames that arrived at a route.
func quietNet(t *testing.T, nRoutes int) (tbl *SessionTable, ss []*session, got func(i int) [][]byte) {
	t.Helper()
	tbl = withLostRouteState(t)
	listen := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	oldConn, oldKP, oldPQ := GlobalConn, gKP, pqEnabled
	GlobalConn, gKP, pqEnabled = listen(), testKeypair(t), false
	t.Cleanup(func() {
		recordJobs.Wait()
		GlobalConn, gKP, pqEnabled = oldConn, oldKP, oldPQ
	})
	phone := testKeypair(t)
	var sinks []*net.UDPConn
	var far []*session
	for i := 0; i < nRoutes; i++ {
		c := listen()
		addr := c.LocalAddr().(*net.UDPAddr)
		s, p := testSessionPair(t, gKP, phone, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}, addr)
		s.addr = addr
		tbl.mu.Lock() // not set(): it would start measuring the routes
		tbl.byAddr[addr.String()] = s
		tbl.mu.Unlock()
		sinks, far, ss = append(sinks, c), append(far, p), append(ss, s)
	}
	return tbl, ss, func(i int) (out [][]byte) {
		buf := make([]byte, 65536)
		for {
			sinks[i].SetReadDeadline(time.Now().Add(60 * time.Millisecond))
			n, _, err := sinks[i].ReadFromUDP(buf)
			if err != nil {
				return out
			}
			pt, err := recvPacket(far[i], buf[1:n])
			if err != nil {
				t.Fatal(err)
			}
			if u, err := decompressAndUnframe(pt); err == nil {
				pt = u
			}
			out = append(out, append([]byte(nil), pt...))
		}
	}
}

func quietOp(s *session, op byte, d time.Duration) {
	f := buildQuietFrame(op, d)
	if op == quietHold {
		f = buildHoldFrame(op, d)
	}
	handleQuietFrame(f[len(ctlMagic)+1:], s.addr)
}

// A session on hold is kept for as long as was asked, gets nothing but a user's
// own packets, and comes back with one ask.
func TestSessionOnHold(t *testing.T) {
	tbl, ss, got := quietNet(t, 1)
	s := ss[0]
	quietOp(s, quietAsk, 25*time.Second)
	got(0)
	quietOp(s, quietHold, holdMax+time.Hour)
	if s.held() || len(got(0)) != 0 {
		t.Fatal("agreed to a hold that is too long")
	}
	quietOp(s, quietHold, 12*time.Hour)
	if f := got(0); !s.held() || len(f) != 1 || !bytes.Equal(f[0], buildHoldFrame(quietHeld, 12*time.Hour)) {
		t.Fatalf("held=%v, answered %x", s.held(), f)
	}
	s.quiet.timerMu.Lock()
	if s.quiet.timer != nil {
		t.Fatal("the timer that speaks up still runs")
	}
	s.quiet.timerMu.Unlock()

	// An hour of silence is fine, twelve and a bit are not.
	s.lastSeen = time.Now().Add(-time.Hour)
	if d := s.staleAfter(); time.Since(s.lastSeen) > d {
		t.Fatalf("dropped after %v", d)
	}
	if awakeSessions() != 0 || len(signalTargets()) != 0 || len(refreshTargets()) != 0 {
		t.Fatal("something would still be sent on it")
	}
	setPeerOverlayIP(s.peerStatic, "10.22.55.53")
	if len(floodTargets("10.22.55.53")) != 1 || len(floodTargets("10.22.55.54")) != 0 {
		t.Fatal("a held session gets the packets sent to it, and only those")
	}
	s.quiet.askedAt.Store(time.Now().Add(-13 * time.Hour).UnixNano())
	s.quiet.holdUntil.Store(time.Now().Add(-time.Second).UnixNano())
	if s.held() || s.staleAfter() != sessionStaleTimeout {
		t.Fatal("a hold that ran out still protects the session")
	}

	quietOp(s, quietHold, 12*time.Hour)
	got(0)
	quietOp(s, quietAsk, 25*time.Second)
	if s.held() || s.quietEvery() != 25*time.Second || tbl.GetByAddr(s.addr) != s {
		t.Fatal("the ask did not end the hold")
	}
	if len(got(0)) < 2 {
		t.Fatal("the ask was not answered")
	}
}

// The phone came back on one route: the others stop being held, so a dead one is
// dropped like any other.
func TestComingBackEndsAllHolds(t *testing.T) {
	_, ss, _ := quietNet(t, 2)
	for _, s := range ss {
		quietOp(s, quietHold, time.Hour)
	}
	if !ss[0].held() || !ss[1].held() {
		t.Fatal("not held")
	}
	quietOp(ss[1], quietAsk, 0)
	if ss[0].held() || ss[1].held() {
		t.Fatal("a route is still held although the phone is back")
	}
}
