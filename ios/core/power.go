package overlaymobile

// power.go decides how much the overlay does on a PHONE (mobile only).
//
// What costs battery is not the amount of data, it is how often the radio has
// to come up: a cellular modem stays in its high-power state for some ten
// seconds after every packet, sent OR received. The overlay used to run as if
// someone were watching all day: a keepalive to and from every peer every 10s,
// each on its own schedule, LAN sweeps, probes, and handshakes with dead
// addresses from public trackers. With a handful of peers the radio never got
// to power down at all.
//
// THREE MODES, and the overlay's own USE decides between them. What the system
// says about sleep only helps: Android never says it, and iOS does not while
// the phone is charging, or while our own traffic keeps it awake.
//
//	ACTIVE    The app is open, or the overlay is being used (useSustained).
//	          Everything runs at full speed, as on a desktop.
//	RESTING   Nobody has used the overlay for useWindow, or the phone sleeps.
//	          One keepalive ROUND for all peers together, and the peers stay
//	          silent in between (quietpeer.go). No sweeps, probes or punching.
//	          The phone can still be reached at any time.
//	DORMANT   The phone sleeps and nobody has used the overlay for
//	          dormantAfter. Every session is put ON HOLD and then NOTHING is
//	          sent or received. This is what makes ZeroTier and WireGuard cost
//	          next to nothing on a phone that is lying there.
//
// Dormant ends with the first packet a user sends in either direction, when the
// app is opened, or once the phone has been awake for wakeSettle. The held
// sessions still have their keys, so the packet that ends it goes straight
// through, from whatever network the phone is on by then.
//
// The price: a dormant phone is not reachable from outside its own network,
// because nothing holds the NAT mapping open. keepReachable ("Stay reachable
// while asleep" in the apps) trades the battery back for that, and full VPN mode
// implies it, because push messages arrive through the tunnel then.
//
// All times here are WALL clock: the monotonic one stops while the CPU is
// suspended, and that is most of a phone's day.

import (
	"encoding/binary"
	"log"
	"net"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// useWindow is how long after its last use the overlay counts as in use.
	useWindow = time.Minute
	// useSustained: a few packets (an app checking its server) do not bring
	// back the full keepalive for a minute. Use that goes on this long does.
	useSustained = 10 * time.Second
	// useGap ends a run of use.
	useGap = 20 * time.Second
	// startGrace: a new connection finds its peers at full speed first.
	startGrace = 2 * time.Minute
	// appOpenFor is how long after the app last asked for live data it still
	// counts as open. It asks every 2 to 6 seconds.
	appOpenFor = 15 * time.Second

	// quietRoundEvery stays under the ~30s after which carrier and home NATs
	// commonly forget a UDP mapping.
	quietRoundEvery = 25 * time.Second
	// quietRoundSlow is the round once the overlay was idle for slowAfter. Many
	// NATs hold a mapping this long; where one does not, a packet from outside
	// waits for the next round. Peers accept up to quietMax.
	quietRoundSlow = 55 * time.Second
	slowAfter      = 5 * time.Minute
	// quietRoundSlack: a round this close to being due is run now, while the
	// radio is up anyway.
	quietRoundSlack = 3 * time.Second
	// holdFor covers a night and a long day. Peers drop the session after it.
	holdFor = 12 * time.Hour
	// wakeSettle: phones wake for a moment many times a night (a push message,
	// a background refresh). Only one that stays awake this long resumes.
	wakeSettle = 20 * time.Second
	// dormantTick is how often the keepalive loop looks around while dormant.
	dormantTick = 10 * time.Minute

	// sessionDoubtAfter is how long the phone may be suspended before its
	// sessions are tested. Same bound the wake detector has always used.
	sessionDoubtAfter = 35 * time.Second
	// quietReleases is how many keepalive ticks after becoming active repeat "I
	// am awake", in case the first is lost.
	quietReleases = 3
)

// dormantAfter is how long the overlay must be unused before a sleeping phone
// goes dormant. iOS suspends every app moments after the screen locks, so
// nothing on the phone is left waiting for an answer. Android apps go on.
var dormantAfter = func() time.Duration {
	if runtime.GOOS == "ios" {
		return 10 * time.Second
	}
	return 5 * time.Minute
}()

type powerMode int

const (
	modeActive powerMode = iota
	modeResting
	modeDormant
)

var (
	// keepReachable: never go dormant (the user's setting).
	keepReachable atomic.Bool

	// Written on the packet path, UnixNano.
	lastUse  atomic.Int64 // last packet of a user's
	useStart atomic.Int64 // first of the current run of use
	lastOpen atomic.Int64 // the app last asked for live data
	lastRx   atomic.Int64 // last packet from a peer while quiet

	dormant   atomic.Bool
	quietLast atomic.Int64 // the last round
	releases  atomic.Int32
	// roundNow makes the next round include every peer, due or not.
	roundNow atomic.Bool

	powerMu     sync.Mutex // guards the following and every change of mode
	mode        powerMode
	startedAt   time.Time
	asleep      bool // what the system last told us
	dormantAt   time.Time
	dormantPeer []*net.UDPAddr // the sessions we had when we went dormant
	settle      *time.Timer
	quietEnded  atomic.Int64

	// noHold lists addresses of peers that do not know "hold" (older builds).
	// While dormant their attempts to reconnect are ignored.
	noHoldMu sync.Mutex
	noHold   = map[string]bool{}

	// beatKick runs the keepalive loop now; wakeKick has the main loop test
	// the sessions; sweepKick and natKick run a LAN sweep / a NAT probe.
	beatKick  = make(chan struct{}, 1)
	wakeKick  = make(chan struct{}, 1)
	sweepKick = make(chan struct{}, 1)
	natKick   = make(chan struct{}, 1)
	pqKick    = make(chan struct{}, 1)
)

func kick(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

// deviceQuiet: the phone is resting or dormant. Background work waits.
func deviceQuiet() bool { return quietSelf.Load() > 0 }

// since is the wall-clock time since ns, never negative (the clock can step).
func since(now time.Time, ns int64) time.Duration {
	return max(0, now.Round(0).Sub(time.Unix(0, ns)))
}

// resetPower starts a new run: active, for at least startGrace.
func resetPower() {
	powerMu.Lock()
	defer powerMu.Unlock()
	if settle != nil {
		settle.Stop()
		settle = nil
	}
	mode, startedAt, asleep, dormantPeer = modeActive, time.Now().Round(0), false, nil
	dormant.Store(false)
	quietSelf.Store(0)
	releases.Store(0)
	quietLast.Store(0)
	quietEnded.Store(0)
	roundNow.Store(false)
	lastUse.Store(time.Now().UnixNano())
	useStart.Store(lastUse.Load())
	lastOpen.Store(0)
	noHoldMu.Lock()
	noHold = map[string]bool{}
	noHoldMu.Unlock()
	for _, c := range []chan struct{}{beatKick, wakeKick, sweepKick, natKick, pqKick} {
		select {
		case <-c:
		default:
		}
	}
}

// ---------------------------------------------------------------- the inputs

// noteUse is called for every packet a user sends or receives over the overlay.
func noteUse() {
	now := time.Now()
	ns, last := now.UnixNano(), lastUse.Load()
	if since(now, last) > useGap {
		useStart.Store(ns)
	}
	if ns-last > int64(time.Second) || ns < last {
		lastUse.Store(ns)
	}
	if !deviceQuiet() {
		return
	}
	if dormant.Load() {
		resume("the overlay is being used")
	} else if ns-useStart.Load() > int64(useSustained) {
		powerMu.Lock()
		if !asleep && mode == modeResting {
			kick(beatKick)
		}
		powerMu.Unlock()
	}
}

// isUserPacket leaves out what a phone sends into every interface by itself.
func isUserPacket(dst string) bool {
	ip := net.ParseIP(dst).To4()
	return ip != nil && !ip.IsMulticast() && !ip.IsUnspecified() && ip[3] != 255
}

// noteAppOpen is called when the app asks for live data, which it does only
// while it is on screen.
func noteAppOpen() {
	now := time.Now()
	opened := since(now, lastOpen.Swap(now.UnixNano())) > appOpenFor
	if !opened {
		return
	}
	powerMu.Lock()
	asleep = false // whatever the system told us last
	powerMu.Unlock()
	if dormant.Load() {
		resume("the app was opened")
	}
	GlobalSessions.LiftLongBackoffs()
	kick(beatKick)
	kick(sweepKick) // someone is looking for their devices
}

func appOpen(now time.Time) bool { return since(now, lastOpen.Load()) < appOpenFor }

// DeviceSleep is called by the tunnel when the device goes to sleep (iOS) or its
// screen goes off (Android). It returns once the peers know, within about a
// second: after that the CPU may be suspended.
func DeviceSleep() {
	if Running() {
		deviceSleep()
	}
}

func deviceSleep() {
	powerMu.Lock()
	if settle != nil {
		settle.Stop()
		settle = nil
	}
	first := !asleep
	asleep = true
	powerMu.Unlock()
	if first {
		lastRx.Store(time.Now().UnixNano())
		powerStep()
		kick(beatKick)
	}
}

// DeviceWake is called when the device wakes up or its screen goes on.
func DeviceWake() {
	if Running() {
		deviceWake()
	}
}

func deviceWake() {
	powerMu.Lock()
	defer powerMu.Unlock()
	if !asleep {
		return
	}
	if mode == modeDormant {
		if settle != nil {
			settle.Stop()
		}
		settle = time.AfterFunc(wakeSettle, func() {
			powerMu.Lock()
			still := settle != nil && asleep
			if still {
				asleep, settle = false, nil
			}
			powerMu.Unlock()
			if still {
				kick(beatKick)
			}
		})
		return
	}
	asleep = false
	kick(beatKick)
	if since(time.Now(), lastRx.Load()) > sessionDoubtAfter {
		kick(wakeKick) // suspended past a round: were we dropped?
	}
}

// NetworkChanged is called when the phone moved to another network.
func NetworkChanged() {
	if !Running() || dormant.Load() {
		return // dormant: found out when we resume
	}
	go func() {
		time.Sleep(time.Second) // addresses arrive one by one
		localNetsMu.Lock()
		localNetsAt = time.Time{}
		localNetsMu.Unlock()
		if noteLocalNetwork() {
			roundNow.Store(true)
			kick(beatKick)
			kick(wakeKick)
		}
	}()
}

// ------------------------------------------------------------------ the modes

// wantMode decides, under powerMu, how the overlay should run now.
func wantMode(now time.Time) (powerMode, time.Duration) {
	idle := since(now, lastUse.Load())
	if now.Round(0).Sub(startedAt) < startGrace && !now.Round(0).Before(startedAt) {
		return modeActive, 0
	}
	inUse := idle < useWindow && lastUse.Load()-useStart.Load() >= int64(useSustained)
	switch {
	case !asleep && (inUse || appOpen(now)):
		return modeActive, 0
	case asleep && idle >= dormantAfter && !keepReachable.Load() && !useExit:
		return modeDormant, 0
	case asleep || idle < slowAfter:
		return modeResting, quietRoundEvery
	default:
		return modeResting, quietRoundSlow
	}
}

// powerStep is run by the keepalive loop on every tick. It changes mode if it is
// time to, and does the resting work. It returns when to run again, or 0 when
// active: then the caller runs the normal tick.
func powerStep() time.Duration {
	powerMu.Lock()
	want, every := wantMode(time.Now())
	was := mode
	if was == modeDormant && want != modeDormant {
		powerMu.Unlock()
		resume("the phone is awake")
		return quietRoundEvery
	}
	mode = want
	switch want {
	case modeDormant:
		if was == modeDormant {
			powerMu.Unlock()
			return dormantTick
		}
		dormantAt = time.Now().Round(0)
		dormantPeer = GlobalSessions.EstablishedAddrs()
		quietSelf.Store(int64(quietRoundEvery))
		dormant.Store(true)
		powerMu.Unlock()
		log.Printf("[power] dormant: overlay unused, %d session(s) put on hold", len(dormantPeer))
		holdSessions()
		return dormantTick
	case modeResting:
		if was == modeActive {
			releases.Store(0)
			log.Printf("[power] resting: one keepalive round every %v", every)
		}
		if quietSelf.Swap(int64(every)) != int64(every) {
			roundNow.Store(true) // tell the peers, or they speak up on the old beat
		}
		powerMu.Unlock()
		return quietRound()
	}
	if was != modeActive {
		quietEnded.Store(time.Now().UnixNano())
		quietSelf.Store(0)
		releases.Store(quietReleases) // back to normal within a packet
		log.Printf("[power] active")
	}
	powerMu.Unlock()
	return 0
}

// holdSessions puts every session on hold. It returns when all peers have
// confirmed, or after the last try. A peer on an older build does not answer. It
// is left to drop the session by itself.
func holdSessions() {
	frame := buildHoldFrame(quietHold, holdFor)
	left := func() (out []*net.UDPAddr) {
		for _, a := range GlobalSessions.EstablishedAddrs() {
			if s := GlobalSessions.GetByAddr(a); s != nil && s.Established() && !s.held() {
				out = append(out, a)
			}
		}
		return out
	}
	for _, wait := range []time.Duration{300 * time.Millisecond, 400 * time.Millisecond, 500 * time.Millisecond} {
		for _, a := range left() {
			if s := GlobalSessions.GetByAddr(a); s != nil {
				_ = sendPacket(GlobalConn, a, s, frame)
			}
		}
		for until := time.Now().Add(wait); time.Now().Before(until); time.Sleep(20 * time.Millisecond) {
			if !dormant.Load() || len(left()) == 0 {
				return
			}
		}
	}
	noHoldMu.Lock()
	defer noHoldMu.Unlock()
	for _, a := range left() {
		noHold[a.String()] = true
	}
}

// quietHoldConfirmed: the peer holds this session for us.
func quietHoldConfirmed(s *session, hold time.Duration) {
	if dormant.Load() && hold == holdFor {
		// A little less than the peer does, so we never count on a session it
		// has already dropped.
		s.quiet.holdUntil.Store(time.Now().Add(hold - 5*time.Minute).UnixNano())
		if s.addr != nil {
			noHoldMu.Lock()
			delete(noHold, s.addr.String()) // the answer was late
			noHoldMu.Unlock()
		}
	}
}

// muteWhileDormant reports whether a control frame from addr is to be left
// alone. A peer that does not know "hold" goes on with its keepalives and pings.
// As long as one of them is answered it never stops, so none is, and it drops the
// session within about a minute. What carries a user's packet ('Z', sealed relay
// traffic) still gets through.
func muteWhileDormant(addr *net.UDPAddr, body []byte) bool {
	return dormant.Load() && len(body) > 0 && body[0] != 'Z' && body[0] != quietFrame && ignoreWhileDormant(addr)
}

// noteDormantSession holds a session that a peer opened while we are dormant.
func noteDormantSession() {
	if dormant.Load() {
		time.AfterFunc(2*time.Second, func() {
			if dormant.Load() {
				holdSessions()
			}
		})
	}
}

// ignoreWhileDormant reports whether an attempt to connect from addr is to be
// left unanswered: a dormant phone would only open a session that the peer then
// drops, and wake up for it again and again.
func ignoreWhileDormant(addr *net.UDPAddr) bool {
	if !dormant.Load() {
		return false
	}
	noHoldMu.Lock()
	defer noHoldMu.Unlock()
	return noHold[addr.String()]
}

// redialPeer connects to a peer again whose session was dropped. A variable for
// the tests.
var redialPeer = func(a *net.UDPAddr) {
	addKnownPeer(a.String())
	go connectToPeer(a.String(), gKP, gPSK)
}

// resuming counts the session tests that resume left running.
var resuming sync.WaitGroup

// resume ends the dormant mode. When it returns, every held session is ready to
// use from the phone's current address, and the rest are being rebuilt.
func resume(why string) {
	powerMu.Lock()
	if mode != modeDormant {
		powerMu.Unlock()
		return
	}
	mode = modeResting
	if settle != nil {
		settle.Stop()
		settle, asleep = nil, false
	}
	start := time.Now()
	slept, had := start.Round(0).Sub(dormantAt), dormantPeer
	dormantPeer = nil
	quietSelf.Store(int64(quietRoundEvery))
	dormant.Store(false)
	powerMu.Unlock()

	localNetsMu.Lock()
	localNetsAt = time.Time{}
	localNetsMu.Unlock()
	noteLocalNetwork() // drops the routes of a LAN we have left
	var redial []*net.UDPAddr
	kept := 0
	for _, a := range had {
		if isSyntheticRelayAddr(a) {
			// A relay closes a circuit after two silent minutes. quietRound asks
			// for a new one.
			if c := gRelayClient; c != nil && slept > relayClientCircuitIdle-10*time.Second {
				c.dropCircuit(a)
			}
			continue
		}
		s := GlobalSessions.GetByAddr(a)
		if s != nil && s.held() {
			kept++
			continue
		}
		if s != nil && (slept < 2*sessionStaleTimeout || since(start, lastSeenOf(s)) < sessionStaleTimeout) {
			// Not on hold, but the peer may not have dropped it yet. Shaking hands
			// again over a session it still has takes it up to 25s to accept, so
			// test this one first.
			kept++
			continue
		}
		// This peer has dropped us in the meantime.
		if s != nil {
			GlobalSessions.Evict(a)
			ipLearning.ForgetAddr(a)
		}
		if !leftBehind(a) {
			redial = append(redial, a)
		}
	}
	log.Printf("[power] resuming after %v: %s (%d session(s) kept, %d to reconnect)",
		slept.Round(time.Second), why, kept, len(redial))
	roundNow.Store(true)
	quietRound() // tells the peers, and opens the NAT for their answers
	for _, a := range redial {
		GlobalSessions.RecordSuccess(a) // no back-off
		redialPeer(a)
	}
	kick(beatKick) // the loop still waits for the dormant tick
	resuming.Go(func() {
		alive, dead := verifySince(start, 3*time.Second)
		for _, a := range dead {
			redialPeer(a)
		}
		if alive == 0 {
			kick(wakeKick) // nobody: announce and start over
		}
	})
}

// quietRound is the keepalive tick while resting. It returns how long until the
// next one is due.
func quietRound() time.Duration {
	now := time.Now()
	every := time.Duration(quietSelf.Load())
	if every <= 0 {
		return gKeepaliveInterval // became active in between
	}
	all := roundNow.Swap(false)
	quietLast.Store(now.UnixNano())
	if noteLocalNetwork() {
		all = true // from the new address: the peers follow at once
		kick(wakeKick)
	}
	if c := gRelayClient; c != nil {
		c.refreshDue() // first: relayed peers can only be reached after it
	}
	next := every
	keepalive, ask := buildKeepalive(), buildQuietFrame(quietAsk, every)
	for _, addr := range GlobalSessions.EstablishedAddrs() {
		s := GlobalSessions.GetByAddr(addr)
		if s == nil || !s.Established() {
			continue
		}
		s.quiet.holdUntil.Store(0)
		// A peer that has not agreed runs the normal liveness clock.
		beat := gKeepaliveInterval
		if s.quietAgreed() > 0 {
			beat = every
		}
		if waited := since(now, s.quiet.sentAt.Load()); !all && waited < beat-quietRoundSlack {
			next = min(next, beat-waited)
			continue
		}
		s.quiet.sentAt.Store(now.UnixNano())
		_ = sendPacket(GlobalConn, addr, s, keepalive)
		_ = sendPacket(GlobalConn, addr, s, ask)
		next = min(next, beat)
	}
	return next
}

// quietInbound is called for every packet a peer sends us while quiet: if the
// CPU was suspended past the time a round was due, run it now.
func quietInbound() {
	every := time.Duration(quietSelf.Load())
	if every <= 0 {
		return
	}
	now := time.Now()
	lastRx.Store(now.UnixNano())
	if !dormant.Load() && since(now, quietLast.Load()) >= every-quietRoundSlack {
		kick(beatKick)
	}
}

// quietRelease tells a peer that slowed down for us that we are active.
func quietRelease(addr *net.UDPAddr, s *session) {
	s.quiet.agreed.Store(0)
	_ = sendPacket(GlobalConn, addr, s, buildQuietFrame(quietAsk, 0))
}

// lastSeenOf is when the peer behind s was last heard from, on the wall clock.
func lastSeenOf(s *session) int64 {
	GlobalSessions.mu.RLock()
	defer GlobalSessions.mu.RUnlock()
	return s.lastSeen.UnixNano()
}

// verifySessions tests every established session with a ping that all builds
// answer, and drops the ones that stay silent. It returns how many survived
// and the addresses that were dropped.
func verifySessions(wait time.Duration) (alive int, dead []*net.UDPAddr) {
	return verifySince(time.Now(), wait)
}

// verifySince is verifySessions, except that a peer heard from since start does
// not need to be asked.
func verifySince(start time.Time, wait time.Duration) (alive int, dead []*net.UDPAddr) {
	addrs := GlobalSessions.EstablishedAddrs()
	if len(addrs) == 0 {
		return 0, nil
	}
	silent := func() (out []*net.UDPAddr) {
		GlobalSessions.mu.RLock()
		defer GlobalSessions.mu.RUnlock()
		for _, a := range addrs {
			if s := GlobalSessions.byAddr[a.String()]; s != nil && s.lastSeen.Before(start) {
				out = append(out, a)
			}
		}
		return out
	}
	settled := func(d time.Duration) bool {
		for until := time.Now().Add(d); time.Now().Before(until); time.Sleep(50 * time.Millisecond) {
			if len(silent()) == 0 {
				return true
			}
		}
		return len(silent()) == 0
	}
	const tries = 3
	if time.Since(start) < time.Second && settled(200*time.Millisecond) {
		return len(GlobalSessions.EstablishedAddrs()), nil
	}
	for i := 0; i < tries; i++ {
		var ts [8]byte
		binary.BigEndian.PutUint64(ts[:], uint64(time.Now().UnixNano())|routeProbeFlag)
		ping := append(append(append([]byte(nil), ctlMagic...), 'e'), ts[:]...)
		for _, a := range silent() {
			if s := GlobalSessions.GetByAddr(a); s != nil && s.Established() {
				_ = sendPacket(GlobalConn, a, s, ping)
			}
		}
		if settled(wait / tries) {
			break
		}
	}
	dead = silent()
	for _, a := range dead {
		GlobalSessions.Evict(a)
		ipLearning.ForgetAddr(a)
	}
	return len(GlobalSessions.EstablishedAddrs()), dead
}

// ------------------------------------------------------------- network changes

var (
	localNetMu   sync.Mutex
	localNetKey  string
	localNetLeft []*net.IPNet // attached to before the last change, and not now
)

// noteLocalNetwork checks whether the phone moved to another network (Wi-Fi to
// cellular, another Wi-Fi) and if so refreshes what depends on it: the NAT
// classification and the LAN sweep. Sessions to private addresses of the network
// we left are dropped at once, so traffic moves to the peer's other route
// instead of into the void until they time out. The others are left alone: the
// next keepalive roams them (RoamData). Reports whether it moved; the caller
// then has the sessions tested.
func noteLocalNetwork() bool {
	nets := localIPv4Nets()
	var names []string
	for _, n := range nets {
		names = append(names, n.String())
	}
	sort.Strings(names)
	key := strings.Join(names, ",")
	localNetMu.Lock()
	prev := localNetKey
	if key == "" || prev == key {
		localNetMu.Unlock()
		return false // no network at the moment, or the same one
	}
	localNetKey = key
	localNetLeft = nil
	for _, old := range strings.Split(prev, ",") {
		if _, n, err := net.ParseCIDR(old); err == nil && !attached(nets, n.IP) {
			localNetLeft = append(localNetLeft, n)
		}
	}
	localNetMu.Unlock()
	if prev == "" {
		return false
	}
	log.Printf("[net] local network changed")
	for _, a := range GlobalSessions.EstablishedAddrs() {
		if !a.IP.IsPrivate() || attached(nets, a.IP) {
			continue
		}
		GlobalSessions.Evict(a)
		ipLearning.ForgetAddr(a)
		if !leftBehind(a) {
			// Not on a subnet of ours before either (another VLAN, a tunnel):
			// it may still be reachable from here.
			redialPeer(a)
		}
	}
	GlobalSessions.LiftLongBackoffs() // reachable from here, maybe
	kick(natKick)
	kick(sweepKick)
	return true
}

func attached(nets []*net.IPNet, ip net.IP) bool {
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// leftBehind reports whether addr is on a private network the phone was attached
// to and has left.
func leftBehind(addr *net.UDPAddr) bool {
	if addr == nil || !addr.IP.IsPrivate() {
		return false
	}
	localNetMu.Lock()
	defer localNetMu.Unlock()
	return attached(localNetLeft, addr.IP)
}

// rosterKeep is how long a roster entry nobody repeats is kept. While we are
// quiet, by our own wish nobody repeats any, so they stay until the peers had
// time to send them again.
func rosterKeep() time.Duration {
	if deviceQuiet() || since(time.Now(), quietEnded.Load()) < 2*time.Minute {
		return holdMax
	}
	return rosterTTL
}
