package overlaymobile

import (
	"net"
	"sync"
	"testing"
	"time"
)

// redialled lists the peers a test's node called again.
var (
	redialledMu sync.Mutex
	redialled   []string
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
	oldRedial := redialPeer
	redialled = nil
	redialPeer = func(a *net.UDPAddr) {
		redialledMu.Lock()
		redialled = append(redialled, a.String())
		redialledMu.Unlock()
	}
	t.Cleanup(func() {
		resuming.Wait()
		redialPeer = oldRedial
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

// quietNow puts the node into the resting mode, as an idle phone is.
func quietNow() {
	powerMu.Lock()
	startedAt = time.Now().Add(-time.Hour)
	powerMu.Unlock()
	unused(10 * time.Minute)
	powerStep()
}

// unused makes the overlay look unused for d.
func unused(d time.Duration) {
	lastUse.Store(time.Now().Add(-d).UnixNano())
	useStart.Store(lastUse.Load())
}

func kicked(c chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}

func currentMode() powerMode {
	powerMu.Lock()
	defer powerMu.Unlock()
	return mode
}

// confirmHold is the peer's answer to our hold.
func confirmHold(s *session) {
	handleQuietFrame(buildHoldFrame(quietHeld, holdFor)[len(ctlMagic)+1:], s.addr)
}

// goDormant takes a node with cooperative peers to the dormant mode.
func goDormant(t *testing.T, ss []*session) {
	t.Helper()
	go func() {
		for !dormant.Load() {
			time.Sleep(time.Millisecond)
		}
		for _, s := range ss {
			confirmHold(s)
		}
	}()
	quietNow()
	deviceSleep()
	if !dormant.Load() {
		t.Fatalf("mode %d after an unused phone went to sleep, want dormant", currentMode())
	}
}

// The mode follows how the overlay is used, not only what the system says.
func TestWantMode(t *testing.T) {
	powerNode(t, 0)
	t.Cleanup(func() { keepReachable.Store(false) })
	now := time.Now()
	for _, c := range []struct {
		name          string
		running, idle time.Duration
		used          time.Duration // length of the last run of use
		asleep, open  bool
		reachable     bool
		want          powerMode
		every         time.Duration
	}{
		{"just started", time.Minute, time.Hour, 0, false, false, false, modeActive, 0},
		{"in use", time.Hour, 5 * time.Second, time.Minute, false, false, false, modeActive, 0},
		{"one short request", time.Hour, 5 * time.Second, 0, false, false, false, modeResting, quietRoundEvery},
		{"used a while ago", time.Hour, 2 * time.Minute, time.Minute, false, false, false, modeResting, quietRoundEvery},
		{"unused", time.Hour, time.Hour, time.Minute, false, false, false, modeResting, quietRoundSlow},
		{"app open", time.Hour, time.Hour, 0, false, true, false, modeActive, 0},
		{"asleep, in use", time.Hour, time.Second, time.Minute, true, false, false, modeResting, quietRoundEvery},
		{"asleep, unused", time.Hour, dormantAfter, 0, true, false, false, modeDormant, 0},
		{"asleep, unused, stay reachable", time.Hour, time.Hour, 0, true, false, true, modeResting, quietRoundEvery},
	} {
		startedAt, asleep = now.Add(-c.running), c.asleep
		lastUse.Store(now.Add(-c.idle).UnixNano())
		useStart.Store(lastUse.Load() - int64(c.used))
		lastOpen.Store(0)
		if c.open {
			lastOpen.Store(now.UnixNano())
		}
		keepReachable.Store(c.reachable)
		if got, every := wantMode(now); got != c.want || every != c.every {
			t.Errorf("%s: mode %d every %v, want %d every %v", c.name, got, every, c.want, c.every)
		}
	}
	asleep = false
}

// Resting, peers that agreed get one slow round, and one that never answers (an
// older build) keeps the normal cadence, or it would drop us.
func TestQuietRoundCadence(t *testing.T) {
	got, ss := powerNode(t, 2)
	quietNow()
	got()
	for _, s := range ss {
		s.quiet.sentAt.Store(0)
	}
	if next := quietRound(); next != gKeepaliveInterval {
		t.Fatalf("next round in %v before anyone agreed, want the normal %v", next, gKeepaliveInterval)
	}
	if n := got(); n != 4 {
		t.Fatalf("first round sent %d packets, want a keepalive and an ask to each of 2 peers", n)
	}
	agree(ss[0], quietRoundSlow)
	if ss[0].staleAfter() != quietStale(quietRoundSlow) || ss[1].staleAfter() != sessionStaleTimeout {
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
	agree(ss[1], quietRoundSlow)
	for _, s := range ss {
		s.quiet.sentAt.Store(time.Now().Add(-quietRoundSlow).UnixNano())
	}
	if next := quietRound(); next != quietRoundSlow {
		t.Fatalf("next round in %v once everyone agreed, want %v", next, quietRoundSlow)
	}
	if n := got(); n != 4 {
		t.Fatalf("third round sent %d packets, want 4", n)
	}
}

// A slower round is announced at once: the peers would speak up on the old beat.
func TestNewIntervalIsAnnounced(t *testing.T) {
	got, ss := powerNode(t, 1)
	quietNow()
	agree(ss[0], quietRoundSlow)
	got()
	powerStep()
	if n := got(); n != 0 {
		t.Fatalf("%d packets sent although no round is due", n)
	}
	unused(2 * time.Minute)
	powerStep()
	if n := got(); n != 2 || time.Duration(quietSelf.Load()) != quietRoundEvery {
		t.Fatalf("%d packets sent when the interval changed, want a keepalive and an ask", n)
	}
}

// A packet that wakes a suspended phone runs the overdue round; one that
// arrives between rounds, or while dormant, does not cause extra traffic.
func TestInboundPacketRunsOverdueRound(t *testing.T) {
	_, ss := powerNode(t, 1)
	quietInbound()
	if kicked(beatKick) {
		t.Fatal("a packet while active started a round")
	}
	quietNow()
	kicked(beatKick)
	quietLast.Store(time.Now().UnixNano())
	quietInbound()
	if kicked(beatKick) {
		t.Fatal("a packet right after a round started another")
	}
	quietLast.Store(time.Now().Add(-quietRoundSlow).UnixNano())
	quietInbound()
	if !kicked(beatKick) {
		t.Fatal("an overdue round was not started")
	}
	goDormant(t, ss)
	kicked(beatKick)
	quietLast.Store(0)
	quietInbound()
	if kicked(beatKick) {
		t.Fatal("a packet started a round while dormant")
	}
}

// Dormant: the sessions survive, nothing is sent, and the first packet a user
// sends brings every session back without a new handshake.
func TestDormantAndBack(t *testing.T) {
	got, ss := powerNode(t, 2)
	goDormant(t, ss)
	got()
	for _, s := range ss {
		if !s.held() || s.staleAfter() < holdFor {
			t.Fatal("a session is not on hold")
		}
		s.lastSeen = time.Now().Add(-time.Hour)
	}
	if next := powerStep(); next != dormantTick {
		t.Fatalf("dormant tick %v, want %v", next, dormantTick)
	}
	if awakeSessions() != 0 || len(floodTargets("10.22.55.9")) != 0 || len(refreshTargets()) != 0 {
		t.Fatal("something would still be sent to a held session")
	}
	if n := got(); n != 0 {
		t.Fatalf("%d packets sent while dormant", n)
	}
	noteUse()
	if dormant.Load() || currentMode() != modeResting {
		t.Fatal("still dormant after a user's packet")
	}
	for _, s := range ss {
		if s.held() || GlobalSessions.GetByAddr(s.addr) != s {
			t.Fatal("the session did not survive")
		}
		GlobalSessions.TouchLastSeen(s.addr)
	}
	if n := got(); n < 4 {
		t.Fatalf("%d packets after resuming, want a keepalive and an ask to each of 2 peers", n)
	}
}

// A peer that does not know "hold" must not keep waking the phone, with its
// keepalives or attempts to reconnect, and is redialled when the phone is back.
func TestDormantWithAnOldPeer(t *testing.T) {
	_, ss := powerNode(t, 2)
	goDormant(t, ss[:1])
	if ignoreWhileDormant(ss[0].addr) || !ignoreWhileDormant(ss[1].addr) {
		t.Fatal("only the peer that did not confirm is to be ignored")
	}
	if muteWhileDormant(ss[0].addr, []byte("e12345678")) || !muteWhileDormant(ss[1].addr, []byte("e12345678")) {
		t.Fatal("want the pings of the old peer left unanswered, and only those")
	}
	if muteWhileDormant(ss[1].addr, []byte("Zsealed")) || muteWhileDormant(ss[1].addr, []byte{quietFrame, quietHeld, 0, 0}) {
		t.Fatal("a user's packet or a late answer to the hold is ignored")
	}
	powerMu.Lock()
	dormantAt = dormantAt.Add(-time.Hour)
	powerMu.Unlock()
	GlobalSessions.mu.Lock()
	ss[1].lastSeen = time.Now().Add(-time.Hour)
	GlobalSessions.mu.Unlock()
	noteAppOpen()
	if dormant.Load() || ignoreWhileDormant(ss[1].addr) {
		t.Fatal("still dormant with the app open")
	}
	if powerStep(); currentMode() != modeActive {
		t.Fatal("not active with the app open, because the system did not say the phone is awake")
	}
	GlobalSessions.TouchLastSeen(ss[0].addr)
	resuming.Wait()
	if GlobalSessions.GetByAddr(ss[0].addr) != ss[0] || GlobalSessions.GetByAddr(ss[1].addr) != nil {
		t.Fatal("want the held session kept and the other one dropped")
	}
	if len(redialled) != 1 || redialled[0] != ss[1].addr.String() {
		t.Fatalf("redialled %v, want only the peer that dropped us", redialled)
	}
}

// After a short rest an old peer still has the session: shaking hands again
// would cost it, and us, up to 25s.
func TestShortRestKeepsOldPeersSession(t *testing.T) {
	_, ss := powerNode(t, 1)
	goDormant(t, nil)
	if !ignoreWhileDormant(ss[0].addr) {
		t.Fatal("not an old peer")
	}
	confirmHold(ss[0])
	if ignoreWhileDormant(ss[0].addr) || !ss[0].held() {
		t.Fatal("a late answer to the hold does not count")
	}
	ss[0].quiet.holdUntil.Store(0)
	noteUse()
	GlobalSessions.TouchLastSeen(ss[0].addr)
	resuming.Wait()
	if GlobalSessions.GetByAddr(ss[0].addr) != ss[0] || len(redialled) != 0 {
		t.Fatalf("session dropped, redialled %v", redialled)
	}
}

// The short wake-ups of a night (a push message) leave a dormant phone alone.
func TestDeviceWake(t *testing.T) {
	_, ss := powerNode(t, 1)
	goDormant(t, ss)
	deviceWake()
	if !dormant.Load() {
		t.Fatal("resumed at once")
	}
	deviceSleep() // before wakeSettle
	powerMu.Lock()
	pending := settle != nil
	powerMu.Unlock()
	if pending || !dormant.Load() {
		t.Fatal("a short wake-up ended the dormant mode")
	}
	noteUse()

	// Not dormant: the sessions are tested only after a sleep long enough to
	// have broken one.
	kicked(wakeKick)
	deviceWake()
	if kicked(wakeKick) {
		t.Fatal("sessions tested after a moment's sleep")
	}
	keepReachable.Store(true)
	t.Cleanup(func() { keepReachable.Store(false) })
	deviceSleep()
	lastRx.Store(time.Now().Add(-time.Hour).UnixNano())
	deviceWake()
	if !kicked(wakeKick) {
		t.Fatal("sessions not tested after an hour's sleep")
	}
}

// Becoming active tells the peers, and a late agreement does not slow the
// session down again.
func TestActiveReleasesThePeers(t *testing.T) {
	_, ss := powerNode(t, 1)
	quietNow()
	agree(ss[0], quietRoundSlow)
	if ss[0].beatInterval() != quietRoundSlow {
		t.Fatal("no agreement to end")
	}
	noteAppOpen()
	if powerStep() != 0 || releases.Load() != quietReleases {
		t.Fatal("not active with the app open")
	}
	quietRelease(ss[0].addr, ss[0])
	agree(ss[0], quietRoundSlow)
	if ss[0].quietAgreed() != 0 || ss[0].beatInterval() != gKeepaliveInterval {
		t.Fatal("session still on the quiet interval")
	}
}

// Leaving a Wi-Fi drops the routes that only work inside it, at once, and
// nothing else.
func TestLeavingANetworkDropsItsRoutes(t *testing.T) {
	_, ss := powerNode(t, 2)
	old := ss[0].addr
	ss[0].addr = &net.UDPAddr{IP: net.IPv4(192, 168, 77, 9), Port: 4000}
	GlobalSessions.mu.Lock()
	delete(GlobalSessions.byAddr, old.String())
	GlobalSessions.byAddr[ss[0].addr.String()] = ss[0]
	GlobalSessions.mu.Unlock()
	localNetMu.Lock()
	localNetKey = "192.168.77.0/24"
	localNetMu.Unlock()
	t.Cleanup(func() {
		localNetMu.Lock()
		localNetKey, localNetLeft = "", nil
		localNetMu.Unlock()
	})
	if len(localIPv4Nets()) == 0 {
		t.Skip("this machine has no network")
	}
	if !noteLocalNetwork() {
		t.Fatal("the change was not noticed")
	}
	if GlobalSessions.GetByAddr(ss[0].addr) != nil || GlobalSessions.GetByAddr(ss[1].addr) == nil {
		t.Fatal("want only the route of the network we left dropped")
	}
	if !leftBehind(ss[0].addr) || noteLocalNetwork() {
		t.Fatal("the network we left is not remembered, or left twice")
	}
}

// With peers connected, an address that never answers is tried less and less;
// a sign of life or losing every peer ends that.
func TestLongBackoff(t *testing.T) {
	_, ss := powerNode(t, 1)
	a := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 7), Port: 4000}
	state := func() backoffState {
		GlobalSessions.mu.RLock()
		defer GlobalSessions.mu.RUnlock()
		return *GlobalSessions.peerBackoff[a.String()]
	}
	wait := func() time.Duration { b := state(); return b.until.Sub(b.last) }
	for i := 0; i < 5; i++ {
		GlobalSessions.RecordFailure(a)
	}
	if wait() != time.Minute {
		t.Fatalf("5th failure waits %v, want a minute", wait())
	}
	for _, want := range []time.Duration{10 * time.Minute, time.Hour, 6 * time.Hour, 6 * time.Hour} {
		if GlobalSessions.RecordFailure(a); wait() != want {
			t.Fatalf("waits %v, want %v", wait(), want)
		}
	}
	ago := func(d time.Duration) {
		GlobalSessions.mu.Lock()
		b := GlobalSessions.peerBackoff[a.String()]
		b.last, b.until = b.last.Add(-d), b.until.Add(-d)
		GlobalSessions.mu.Unlock()
	}
	ago(2 * time.Minute)
	if !GlobalSessions.ShouldSkip(a) {
		t.Fatal("tried again after two minutes with a peer connected")
	}
	GlobalSessions.Evict(ss[0].addr)
	if GlobalSessions.ShouldSkip(a) {
		t.Fatal("not tried again although we have no peer")
	}
	GlobalSessions.set(ss[0].addr, ss[0])
	GlobalSessions.HeardOf(a.String())
	if GlobalSessions.ShouldSkip(a) {
		t.Fatal("not tried again although the peer is there")
	}

	// One try for an address only a tracker names, and opening the app does not
	// give it another.
	GlobalSessions.RecordSuccess(a)
	GlobalSessions.NoteStranger(a.String())
	if GlobalSessions.ShouldSkip(a) {
		t.Fatal("a stranger gets no try")
	}
	GlobalSessions.RecordFailure(a)
	GlobalSessions.LiftLongBackoffs()
	if wait() != 10*time.Minute {
		t.Fatalf("a stranger is tried again after %v", wait())
	}
	GlobalSessions.HeardOf(a.String())
	if GlobalSessions.ShouldSkip(a) {
		t.Fatal("a stranger that turns out to be a peer has to wait")
	}
	if GlobalSessions.RecordFailure(a); wait() != 5*time.Second {
		t.Fatalf("a new peer is tried again after %v", wait())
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
