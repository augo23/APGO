package overlaymobile

// quietpeer.go lets a SLEEPING PHONE ask its peers to stop waking it up.
//
// Kept IDENTICAL (apart from the package line) between the desktop client and
// the mobile core. The phone's half (when to ask, when to stop) is
// ios/core/power.go.
//
// WHY
//
// Every packet a node sends to a phone powers the phone's radio up, and a
// cellular modem then stays in its high-power state for several seconds. Each
// peer sends a keepalive and its peer list every 10s, on its own schedule, plus
// all of its signed records once a minute. With a handful of peers the radio of
// a phone lying locked on a table never got to power down, whatever the phone
// itself did. The phone cannot fix that alone: it has to be able to ask.
//
// WHY NOT JUST A LONGER KEEPALIVE
//
// That was tried and reverted (see KeepaliveSeconds in client/main.go): the
// keepalive is the clock all liveness is derived from, so raising it made every
// dead route last twice as long for everyone. Here the slower clock applies to
// ONE session, only while the phone behind it is asleep, only after BOTH ends
// agreed to it, and each end scales its own liveness timers for that session.
// Awake sessions, and sessions to builds without this file, are untouched.
//
// THE FRAME
//
//	OVLYCTL1 L 'r' <uint16 seconds>   ask: speak to me at most this often
//	                                  (0 = I am awake, back to normal)
//	OVLYCTL1 L 'a' <uint16 seconds>   agreed
//
// The asker repeats the ask on every round. That is its keepalive, and the
// answer to it is the peer's, so one radio wake-up covers every peer in both
// directions. If the asker goes silent (its CPU is suspended and its timers
// with it) the peer speaks up by itself shortly after the round was due, which
// wakes the phone and holds the NAT mapping open. An ask that is not repeated
// lapses, so a phone that vanished is dropped by the ordinary stale sweep.
//
// Older builds ignore unknown control frames: they never agree, so the asker
// keeps the normal cadence with them.
//
// The frame travels inside the encrypted session, so only the peer itself can
// ask, and all it can ask for is to hear from us less.

import (
	"encoding/binary"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	quietFrame = 'L'
	quietAsk   = 'r'
	quietAgree = 'a'

	// Bounds on what a peer may ask for. The upper one keeps a session's
	// liveness window, and so the time a dead one lingers, reasonable.
	quietMin = 10 * time.Second
	quietMax = 60 * time.Second
	// quietSlack is how long after a missed round we speak up ourselves. Short,
	// because NAT mappings commonly expire at 30s and the ask is 25s.
	quietSlack = 3 * time.Second
	// quietRefreshEvery is how often a quiet peer still gets the periodic
	// refresh of our signed records. They are pushed on connect and on change
	// regardless; the refresh only repairs a push that was lost.
	quietRefreshEvery = 15 * time.Minute
)

// quietState is the per-session half of the agreement (embedded in session).
type quietState struct {
	// asked is the interval the PEER asked us to keep to (ns), askedAt when it
	// last did (UnixNano).
	asked   atomic.Int64
	askedAt atomic.Int64
	// agreed is the interval the peer agreed to when WE asked, agreedAt when
	// it last did.
	agreed   atomic.Int64
	agreedAt atomic.Int64
	// sentAt is when we last sent this peer a round while asleep.
	sentAt atomic.Int64
	// refreshedAt is when this peer last got the periodic record refresh.
	refreshedAt atomic.Int64

	timerMu sync.Mutex
	timer   *time.Timer // speaks up when the peer misses a round
}

// quietSelf is the interval this node is asking its own peers to keep to, or 0
// when it is awake. Only the mobile core ever sets it (power.go).
var quietSelf atomic.Int64

// quietStale is how long a session on a quiet interval may be silent: the same
// three missed beats plus slack as sessionStaleTimeout.
func quietStale(every time.Duration) time.Duration { return 3*every + 15*time.Second }

func quietCurrent(every, at int64) time.Duration {
	if every <= 0 || time.Since(time.Unix(0, at)) > quietStale(time.Duration(every)) {
		return 0
	}
	return time.Duration(every)
}

// quietEvery is the interval the peer asked us to keep to, or 0 if it is awake.
// Loops that send on a schedule skip a session for which this is non-zero.
func (s *session) quietEvery() time.Duration {
	if s == nil {
		return 0
	}
	return quietCurrent(s.quiet.asked.Load(), s.quiet.askedAt.Load())
}

// quietAgreed is the interval the peer agreed to at our request, or 0.
func (s *session) quietAgreed() time.Duration {
	if s == nil {
		return 0
	}
	return quietCurrent(s.quiet.agreed.Load(), s.quiet.agreedAt.Load())
}

// beatInterval is how often this session is expected to carry a packet: the
// normal keepalive, or the slower beat either end agreed to.
func (s *session) beatInterval() time.Duration {
	d := gKeepaliveInterval
	if q := s.quietEvery(); q > d {
		d = q
	}
	if q := s.quietAgreed(); q > d {
		d = q
	}
	return d
}

// staleAfter is sessionStaleTimeout for this session.
func (s *session) staleAfter() time.Duration {
	if d := s.beatInterval(); d > gKeepaliveInterval {
		if q := quietStale(d); q > sessionStaleTimeout {
			return q
		}
	}
	return sessionStaleTimeout
}

func buildQuietFrame(op byte, every time.Duration) []byte {
	out := append(append([]byte(nil), ctlMagic...), quietFrame, op, 0, 0)
	binary.BigEndian.PutUint16(out[len(out)-2:], uint16(every/time.Second))
	return out
}

// handleQuietFrame processes an 'L' frame body (after the 'L').
func handleQuietFrame(body []byte, raddr *net.UDPAddr) {
	if len(body) < 3 || GlobalSessions == nil {
		return
	}
	s := GlobalSessions.GetByAddr(raddr)
	if s == nil || !s.Established() {
		return
	}
	every := time.Duration(binary.BigEndian.Uint16(body[1:3])) * time.Second
	switch body[0] {
	case quietAgree:
		// Only meaningful while we are asking; a late one must not slow a
		// session down after we woke up.
		if self := quietSelf.Load(); self > 0 && every == time.Duration(self) {
			s.quiet.agreedAt.Store(time.Now().UnixNano())
			s.quiet.agreed.Store(self)
		}
	case quietAsk:
		if every == 0 {
			s.quiet.asked.Store(0)
			s.stopQuietTimer()
			return
		}
		if every < quietMin || every > quietMax {
			return // not agreed: the asker keeps the normal cadence
		}
		s.quiet.askedAt.Store(time.Now().UnixNano())
		s.quiet.asked.Store(int64(every))
		if GlobalConn != nil {
			_ = sendPacket(GlobalConn, raddr, s, buildQuietFrame(quietAgree, every))
			sendQuietBeat(raddr, s)
		}
		s.armQuietTimer(every + quietSlack)
	}
}

// sendQuietBeat is what a quiet peer gets instead of the keepalive tick: the
// keepalive, and the exit announce if this node is an exit.
func sendQuietBeat(addr *net.UDPAddr, s *session) {
	_ = sendPacket(GlobalConn, addr, s, buildKeepalive())
	if ad := buildExitAnnounce(); ad != nil {
		_ = sendPacket(GlobalConn, addr, s, ad)
	}
}

func (s *session) stopQuietTimer() {
	s.quiet.timerMu.Lock()
	if s.quiet.timer != nil {
		s.quiet.timer.Stop()
		s.quiet.timer = nil
	}
	s.quiet.timerMu.Unlock()
}

func (s *session) armQuietTimer(d time.Duration) {
	s.quiet.timerMu.Lock()
	if s.quiet.timer == nil {
		s.quiet.timer = time.AfterFunc(d, s.quietOverdue)
	} else {
		s.quiet.timer.Reset(d)
	}
	s.quiet.timerMu.Unlock()
}

// quietOverdue runs when a quiet peer missed its round: speak first. Ends by
// itself once the agreement lapsed or the session is gone.
func (s *session) quietOverdue() {
	every := s.quietEvery()
	addr := GlobalSessions.addrOf(s)
	if every == 0 || addr == nil || GlobalConn == nil {
		s.stopQuietTimer()
		return
	}
	sendQuietBeat(addr, s)
	s.armQuietTimer(every)
}

// addrOf is the address s is currently filed under, or nil once it is gone.
func (t *SessionTable) addrOf(s *session) *net.UDPAddr {
	if t == nil || s == nil {
		return nil
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if s.addr != nil && t.byAddr[s.addr.String()] == s && s.established {
		return s.addr
	}
	return nil
}

// peerAddrs is a list of session addresses to send to.
type peerAddrs = []*net.UDPAddr

// refreshTargets lists the peers the periodic re-flood of signed records goes
// to: everyone, except that a quiet peer is only refreshed every
// quietRefreshEvery. Call once per flood.
func refreshTargets() peerAddrs {
	if GlobalSessions == nil {
		return nil
	}
	now := time.Now()
	addrs := GlobalSessions.EstablishedAddrs()
	out := addrs[:0]
	for _, a := range addrs {
		s := GlobalSessions.GetByAddr(a)
		if s == nil {
			continue
		}
		if s.quietEvery() > 0 && now.Sub(time.Unix(0, s.quiet.refreshedAt.Load())) < quietRefreshEvery {
			continue
		}
		s.quiet.refreshedAt.Store(now.UnixNano())
		out = append(out, a)
	}
	return out
}

// signalTargets lists the peers a relayed connect request is broadcast to.
// Quiet peers are left out while anyone else can carry it.
func signalTargets() peerAddrs {
	addrs := GlobalSessions.EstablishedAddrs()
	awake := make([]*net.UDPAddr, 0, len(addrs))
	for _, a := range addrs {
		if GlobalSessions.GetByAddr(a).quietEvery() == 0 {
			awake = append(awake, a)
		}
	}
	if len(awake) > 0 {
		return awake
	}
	return addrs
}
