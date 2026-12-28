package overlaymobile

import (
	"net"
	"testing"
	"time"
)

// powerNode gives a test a session table, a UDP socket and nPeers sessions, all
// addressed to one local listener whose packets are counted.
func powerNode(t *testing.T, nPeers int) (got func() int, ss []*session) {
	t.Helper()
	oldKP, oldSess, oldConn, oldPQ, oldRelay := gKP, GlobalSessions, GlobalConn, pqEnabled, gRelayClient
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	gKP, pqEnabled, gRelayClient, GlobalConn = testKeypair(t), false, nil, conn
	GlobalSessions = NewSessionTable(nil)
	resetPower()
	var sinks []*net.UDPConn
	for i := 0; i < nPeers; i++ {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		sinks = append(sinks, c)
		s := rotSession(t, gKP, testKeypair(t))
		s.addr = c.LocalAddr().(*net.UDPAddr)
		GlobalSessions.set(s.addr, s)
		ss = append(ss, s)
	}
	t.Cleanup(func() {
		resetPower()
		GlobalSessions.Close()
		conn.Close()
		for _, c := range sinks {
			c.Close()
		}
		gKP, GlobalSessions, GlobalConn, pqEnabled, gRelayClient = oldKP, oldSess, oldConn, oldPQ, oldRelay
	})
	return func() (n int) {
		buf := make([]byte, 2048)
		for _, c := range sinks {
			c.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
			for {
				if _, _, err := c.ReadFromUDP(buf); err != nil {
					break
				}
				n++
			}
		}
		return n
	}, ss
}

// agree is the peer's answer to our ask.
func agree(s *session, every time.Duration) {
	handleQuietFrame(buildQuietFrame(quietAgree, every)[len(ctlMagic)+1:], s.addr)
}

// Asleep, peers that agreed get one round every 25s, and one that never
// answers (an older build) keeps the normal cadence, or it would drop us.
func TestQuietRoundCadence(t *testing.T) {
	got, ss := powerNode(t, 2)
	deviceSleep()
	if next := quietRound(); next != gKeepaliveInterval {
		t.Fatalf("next round in %v before anyone agreed, want the normal %v", next, gKeepaliveInterval)
	}
	if n := got(); n != 4 {
		t.Fatalf("first round sent %d packets, want a keepalive and an ask to each of 2 peers", n)
	}
	agree(ss[0], quietRoundEvery)
	if ss[0].staleAfter() != quietStale(quietRoundEvery) || ss[1].staleAfter() != sessionStaleTimeout {
		t.Fatalf("liveness windows: agreed %v, old peer %v", ss[0].staleAfter(), ss[1].staleAfter())
	}
	// 10s later: only the peer that did not agree is due.
	for _, s := range ss {
		s.quiet.sentAt.Store(time.Now().Add(-gKeepaliveInterval).UnixNano())
	}
	quietRound()
	if n := got(); n != 2 {
		t.Fatalf("second round sent %d packets, want 2 (the old peer only)", n)
	}
	agree(ss[1], quietRoundEvery)
	for _, s := range ss {
		s.quiet.sentAt.Store(time.Now().Add(-quietRoundEvery).UnixNano())
	}
	if next := quietRound(); next != quietRoundEvery {
		t.Fatalf("next round in %v once everyone agreed, want %v", next, quietRoundEvery)
	}
	if n := got(); n != 4 {
		t.Fatalf("third round sent %d packets, want 4", n)
	}
}

// A packet that wakes a suspended phone runs the overdue round; one that
// arrives between rounds does not cause extra traffic.
func TestInboundPacketRunsOverdueRound(t *testing.T) {
	powerNode(t, 0)
	kicked := func() bool {
		select {
		case <-beatKick:
			return true
		default:
			return false
		}
	}
	quietInbound()
	if kicked() {
		t.Fatal("a packet while awake started a round")
	}
	deviceSleep()
	kicked()
	quietLast.Store(time.Now().UnixNano())
	quietInbound()
	if kicked() {
		t.Fatal("a packet right after a round started another")
	}
	quietLast.Store(time.Now().Add(-quietRoundEvery).UnixNano())
	quietInbound()
	if !kicked() {
		t.Fatal("an overdue round was not started")
	}
}

// Waking up returns every session to the normal clock and tests the sessions
// only after a sleep long enough to have broken one.
func TestDeviceWake(t *testing.T) {
	_, ss := powerNode(t, 1)
	deviceSleep()
	agree(ss[0], quietRoundEvery)
	deviceWake()
	if deviceAsleep() || releases.Load() != quietReleases {
		t.Fatal("still asleep after waking")
	}
	select {
	case <-wakeKick:
		t.Fatal("sessions tested after a moment's sleep")
	default:
	}
	quietRelease(ss[0].addr, ss[0])
	if ss[0].beatInterval() != gKeepaliveInterval {
		t.Fatal("session still on the sleeping interval")
	}
	agree(ss[0], quietRoundEvery) // a late answer
	if ss[0].quietAgreed() != 0 {
		t.Fatal("a late agreement slowed an awake session down")
	}
	deviceSleep()
	powerMu.Lock()
	sleptAt = time.Now().Add(-time.Hour)
	powerMu.Unlock()
	deviceWake()
	select {
	case <-wakeKick:
	default:
		t.Fatal("sessions not tested after an hour's sleep")
	}
}

// After a suspension only the sessions that do not answer are dropped.
func TestVerifySessionsDropsOnlySilentOnes(t *testing.T) {
	_, ss := powerNode(t, 2)
	go func() {
		time.Sleep(60 * time.Millisecond)
		GlobalSessions.TouchLastSeen(ss[0].addr) // what an answer does
	}()
	alive, dead := verifySessions(600 * time.Millisecond)
	if alive != 1 || len(dead) != 1 || dead[0].String() != ss[1].addr.String() {
		t.Fatalf("alive=%d dead=%v, want only %v dropped", alive, dead, ss[1].addr)
	}
}

func TestPQFastOffersAreBounded(t *testing.T) {
	peer := testKeypair(t).pub
	n := 0
	for pqMayOfferFast(peer) {
		if n++; n > pqFastOffers {
			t.Fatal("a silent peer is offered to forever")
		}
	}
	if n != pqFastOffers {
		t.Fatalf("%d fast offers, want %d", n, pqFastOffers)
	}
	pqForget(peer)
	if !pqMayOfferFast(peer) {
		t.Fatal("a reconnected peer gets no fast offers")
	}
	pqOfferStartOver(peer)
}
