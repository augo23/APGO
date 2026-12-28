package overlaymobile

// power.go is what the overlay does while the PHONE SLEEPS (mobile only).
//
// The tunnel extension keeps running when the phone is locked, and until now
// it ran exactly as if someone were watching: a keepalive to every peer every
// 10s, a LAN sweep of ~500 packets every 30s, NAT and route probes, punch
// retries. Every one of those, and every packet a peer sent on ITS schedule,
// powers the radio up.
//
// Worse, the core mistook sleep for failure. iOS suspends the CPU between
// packets, which looks like a jump of the wall clock, and any jump over 35s
// was taken to mean "every session is dead": all of them were dropped, every
// tracker was announced to and every peer was handshaken with again, once per
// jump, all night.
//
// The system tells the extension when the device sleeps and wakes
// (PacketTunnelProvider.sleep / wake), which call DeviceSleep / DeviceWake.
//
// ASLEEP
//   - One ROUND every quietRoundEvery: a keepalive and an ask (quietpeer.go) to
//     every peer, together, so the radio comes up once for all of them.
//   - Peers that agreed only speak when spoken to, or if a round is overdue.
//     The phone's timers stop with its CPU, so an overdue round is run as soon
//     as any packet wakes it.
//   - Peers on older builds never agree and keep the normal 10s keepalive:
//     their side would otherwise drop the session.
//   - Everything that only improves connectivity waits: LAN sweep, NAT and
//     route probes, punching at peers without a session.
//
// AWAKE AGAIN
//   - Every session is tested, and only the ones that do not answer are
//     dropped (verifySessions). If none answers it is the old full reconnect.
//
// Awake behaviour is unchanged, on purpose: see the notes on the keepalive in
// client/main.go and on the sweep in docs/ios-lan-relay-diagnosis.md.
// Android never calls these, so it only gets the verified reconnect.

import (
	"encoding/binary"
	"log"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// quietRoundEvery stays under the ~30s after which carrier and home NATs
	// commonly forget a UDP mapping.
	quietRoundEvery = 25 * time.Second
	// quietRoundSlack: a round this close to being due is run now, while the
	// radio is up anyway.
	quietRoundSlack = 3 * time.Second
	// sessionDoubtAfter is how long the phone may be suspended before its
	// sessions are tested. Same bound the wake detector has always used.
	sessionDoubtAfter = 35 * time.Second
	// quietReleases is how many keepalive ticks after waking repeat "I am
	// awake", in case the first is lost.
	quietReleases = 3
)

var (
	powerMu   sync.Mutex
	sleptAt   time.Time
	quietLast atomic.Int64 // wall clock of the last round (UnixNano)
	releases  atomic.Int32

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

func deviceAsleep() bool { return quietSelf.Load() > 0 }

// resetPower starts a new run awake.
func resetPower() {
	quietSelf.Store(0)
	releases.Store(0)
	quietLast.Store(0)
	for _, c := range []chan struct{}{beatKick, wakeKick, sweepKick, natKick, pqKick} {
		select {
		case <-c:
		default:
		}
	}
}

// DeviceSleep is called by the tunnel extension when the device goes to sleep.
func DeviceSleep() {
	if !Running() {
		return
	}
	deviceSleep()
}

func deviceSleep() {
	powerMu.Lock()
	defer powerMu.Unlock()
	if deviceAsleep() {
		return
	}
	sleptAt = time.Now().Round(0)
	releases.Store(0)
	quietSelf.Store(int64(quietRoundEvery))
	log.Printf("[power] device asleep — one keepalive round every %v", quietRoundEvery)
	kick(beatKick)
}

// DeviceWake is called by the tunnel extension when the device wakes up.
func DeviceWake() {
	if !Running() {
		return
	}
	deviceWake()
}

func deviceWake() {
	powerMu.Lock()
	defer powerMu.Unlock()
	if !deviceAsleep() {
		return
	}
	slept := time.Now().Round(0).Sub(sleptAt)
	quietSelf.Store(0)
	releases.Store(quietReleases)
	log.Printf("[power] device awake after %v", slept.Round(time.Second))
	kick(beatKick) // tells the peers; they are back to normal within a packet
	if slept > sessionDoubtAfter {
		kick(wakeKick)
		kick(sweepKick)
	}
}

// quietRound is the keepalive tick while asleep. It returns how long until the
// next one is due.
func quietRound() time.Duration {
	now := time.Now()
	every := time.Duration(quietSelf.Load())
	if every <= 0 {
		return gKeepaliveInterval // woke up in between
	}
	quietLast.Store(now.UnixNano())
	noteLocalNetwork()
	next := every
	keepalive, ask := buildKeepalive(), buildQuietFrame(quietAsk, every)
	for _, addr := range GlobalSessions.EstablishedAddrs() {
		s := GlobalSessions.GetByAddr(addr)
		if s == nil || !s.Established() {
			continue
		}
		// A peer that has not agreed runs the normal liveness clock.
		beat := gKeepaliveInterval
		if s.quietAgreed() > 0 {
			beat = every
		}
		since := now.Round(0).Sub(time.Unix(0, s.quiet.sentAt.Load()))
		if since < beat-quietRoundSlack {
			if left := beat - since; left < next {
				next = left
			}
			continue
		}
		s.quiet.sentAt.Store(now.UnixNano())
		_ = sendPacket(GlobalConn, addr, s, keepalive)
		_ = sendPacket(GlobalConn, addr, s, ask)
		if beat < next {
			next = beat
		}
	}
	if c := gRelayClient; c != nil {
		c.refreshDue()
	}
	return next
}

// quietInbound is called for every packet a peer sends us while asleep: if the
// CPU was suspended past the time a round was due, run it now.
func quietInbound() {
	every := time.Duration(quietSelf.Load())
	if every > 0 && time.Now().Round(0).Sub(time.Unix(0, quietLast.Load())) >= every-quietRoundSlack {
		kick(beatKick)
	}
}

// quietRelease tells a peer that slowed down for us that we are awake.
func quietRelease(addr *net.UDPAddr, s *session) {
	s.quiet.agreed.Store(0)
	_ = sendPacket(GlobalConn, addr, s, buildQuietFrame(quietAsk, 0))
}

// verifySessions tests every established session with a ping that all builds
// answer, and drops the ones that stay silent. It returns how many survived
// and the addresses that were dropped.
func verifySessions(wait time.Duration) (alive int, dead []*net.UDPAddr) {
	addrs := GlobalSessions.EstablishedAddrs()
	if len(addrs) == 0 {
		return 0, nil
	}
	start := time.Now()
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
	const tries = 3
	for i := 0; i < tries; i++ {
		var ts [8]byte
		binary.BigEndian.PutUint64(ts[:], uint64(time.Now().UnixNano())|routeProbeFlag)
		ping := append(append(append([]byte(nil), ctlMagic...), 'e'), ts[:]...)
		for _, a := range silent() {
			if s := GlobalSessions.GetByAddr(a); s != nil && s.Established() {
				_ = sendPacket(GlobalConn, a, s, ping)
			}
		}
		for until := time.Now().Add(wait / tries); time.Now().Before(until); time.Sleep(50 * time.Millisecond) {
			if len(silent()) == 0 {
				break
			}
		}
		if len(silent()) == 0 {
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

var (
	localNetMu  sync.Mutex
	localNetKey string
)

// noteLocalNetwork checks whether the phone moved to another network (Wi-Fi to
// cellular, another Wi-Fi) and if so refreshes what depends on it: the NAT
// classification, the LAN sweep and, with no peers left, the announce. Existing
// sessions are left alone: the next keepalive roams them (RoamData).
func noteLocalNetwork() {
	var nets []string
	for _, n := range localIPv4Nets() {
		nets = append(nets, n.String())
	}
	sort.Strings(nets)
	key := strings.Join(nets, ",")
	localNetMu.Lock()
	prev := localNetKey
	localNetKey = key
	localNetMu.Unlock()
	if prev == "" || key == "" || prev == key {
		return
	}
	log.Printf("[net] local network changed")
	kick(natKick)
	kick(sweepKick)
	if len(GlobalSessions.EstablishedAddrs()) == 0 {
		kick(wakeKick)
	}
}
