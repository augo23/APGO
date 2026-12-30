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
// ON HOLD
//
// A round every 25s is still a radio wake-up every 25s, and on a cellular modem
// that is a third of the full cost. It buys one thing: the phone can be reached
// from outside while it lies there. A phone nobody is using goes further and
// puts its sessions on hold:
//
//	OVLYCTL1 L 'h' <uint16 minutes>   hold: I will be silent for up to this long
//	OVLYCTL1 L 'H' <uint16 minutes>   held
//
// A held session is kept as it is, with its keys, and NOTHING is sent on it
// except a packet a user sends to the phone. The next ask, from whatever
// address the phone then has, ends the hold (RoamData finds the session by its
// key), so coming back costs one packet and no handshake. A phone that stays
// away longer than it said is dropped like any silent peer. An ask on one
// session, or a new handshake, also ends the holds on the peer's other sessions:
// the phone is back, and a route it does not come back on is dead.
//
// A phone on hold can still send a user's packet over a held session, without
// ending the hold. It repeats the hold first: that says where it is by now, and
// that this is the route to answer on.
//
//	OVLYCTL1 L 'n' 0 0                send me your signed records (recordsync.go)
//
// The frame travels inside the encrypted session, so only the peer itself can
// ask, and all it can ask for is to hear from us less.

import (
	"encoding/binary"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

const (
	quietFrame = 'L'
	quietAsk   = 'r'
	quietAgree = 'a'
	quietHold  = 'h'
	quietHeld  = 'H'
	quietNeed  = 'n'

	// Bounds on what a peer may ask for. The upper one keeps a session's
	// liveness window, and so the time a dead one lingers, reasonable.
	quietMin = 10 * time.Second
	quietMax = 60 * time.Second
	// quietSlack is how long after a missed round we speak up ourselves. Short,
	// because NAT mappings commonly expire at 30s and the ask is 25s.
	quietSlack = 3 * time.Second
	// quietRefreshEvery is how often we look whether a quiet peer still misses a
	// signed record (recordsync.go). Only when it asks, so its radio is up anyway.
	quietRefreshEvery = time.Minute
	// holdRepeat: a hold repeated sooner than this was only sent again because
	// our answer to it was lost.
	holdRepeat = 5 * time.Second
	// holdMax bounds how long a peer may put a session on hold.
	holdMax = 24 * time.Hour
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
	// refreshedAt is when we last checked this peer for missing records, and
	// neededAt when it last asked for all of them.
	refreshedAt atomic.Int64
	neededAt    atomic.Int64
	// holdUntil is when the hold on this session ends (UnixNano, 0 = none).
	// Set at both ends.
	holdUntil atomic.Int64
	// heldAt is when the peer last asked for the hold.
	heldAt atomic.Int64
	// phone: the peer has asked for quiet before, so silence means that it
	// sleeps. It calls us when it is back.
	phone atomic.Bool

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

// held reports whether this session is on hold: no traffic is expected on it,
// and none may be sent except a user's own.
func (s *session) held() bool {
	if s == nil {
		return false
	}
	u := s.quiet.holdUntil.Load()
	return u != 0 && time.Now().UnixNano() < u
}

// quietEvery is the interval the peer asked us to keep to, or 0 if it is awake.
// Loops that send on a schedule skip a session for which this is non-zero.
func (s *session) quietEvery() time.Duration {
	if s == nil {
		return 0
	}
	if s.held() {
		return holdMax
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

// staleAfter is sessionStaleTimeout for this session. A hold that has run out
// leaves the normal limit, so a phone that never came back is dropped at once.
func (s *session) staleAfter() time.Duration {
	if s.held() {
		return 2 * holdMax
	}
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
	arg := time.Duration(binary.BigEndian.Uint16(body[1:3]))
	every := arg * time.Second
	switch body[0] {
	case quietNeed:
		handleRecordRequest(raddr, s)
	case quietHold:
		if hold := arg * time.Minute; hold > 0 && hold <= holdMax {
			now := time.Now()
			again := s.held() && now.UnixNano()-s.quiet.heldAt.Load() > int64(holdRepeat)
			s.quiet.holdUntil.Store(now.Add(hold).UnixNano())
			s.quiet.heldAt.Store(now.UnixNano())
			s.quiet.phone.Store(true)
			s.stopQuietTimer()
			if again {
				takeHeldRoute(s, raddr)
			}
			if GlobalConn != nil {
				_ = sendPacket(GlobalConn, raddr, s, buildHoldFrame(quietHeld, hold))
			}
		}
	case quietHeld:
		quietHoldConfirmed(s, arg*time.Minute)
	case quietAgree:
		// Only meaningful while we are asking; a late one must not slow a
		// session down after we woke up.
		if self := quietSelf.Load(); self > 0 && every == time.Duration(self) {
			s.quiet.agreedAt.Store(time.Now().UnixNano())
			s.quiet.agreed.Store(self)
			noteOldPeer(s)
		}
	case quietAsk:
		wasHeld := s.quiet.holdUntil.Swap(0) != 0
		endOtherHolds(s)
		if every == 0 {
			wasQuiet := s.quiet.asked.Swap(0) != 0
			s.stopQuietTimer()
			if wasHeld || wasQuiet {
				sendRosterTo(raddr) // it missed the periodic ones
			}
			return
		}
		if every < quietMin || every > quietMax {
			return // not agreed: the asker keeps the normal cadence
		}
		s.quiet.askedAt.Store(time.Now().UnixNano())
		s.quiet.asked.Store(int64(every))
		s.quiet.phone.Store(true)
		if GlobalConn != nil {
			_ = sendPacket(GlobalConn, raddr, s, buildQuietFrame(quietAgree, every))
			sendQuietBeat(raddr, s)
			if wasHeld {
				sendRosterTo(raddr)
			}
			refreshQuietPeer(raddr, s)
		}
		s.armQuietTimer(every + quietSlack)
	}
}

func buildHoldFrame(op byte, hold time.Duration) []byte {
	out := buildQuietFrame(op, 0)
	binary.BigEndian.PutUint16(out[len(out)-2:], uint16(hold/time.Minute))
	return out
}

// endOtherHolds ends the holds on every other session of the peer behind s.
func endOtherHolds(s *session) {
	if GlobalSessions == nil || s.peerStatic == ([32]byte{}) {
		return
	}
	GlobalSessions.mu.RLock()
	defer GlobalSessions.mu.RUnlock()
	for _, o := range GlobalSessions.byAddr {
		if o != s && o.peerStatic == s.peerStatic {
			o.quiet.holdUntil.Store(0)
		}
	}
}

// takeHeldRoute sends what is for the peer behind s to raddr, where it has just
// used a session it has on hold. Its other routes may lead to where it was before.
func takeHeldRoute(s *session, raddr *net.UDPAddr) {
	endOtherHolds(s)
	if GlobalSessions == nil || s.peerStatic == ([32]byte{}) {
		return
	}
	for _, a := range GlobalSessions.EstablishedAddrs() {
		if o := GlobalSessions.GetByAddr(a); o != nil && o != s && o.peerStatic == s.peerStatic {
			ipLearning.RemapAddr(a, raddr)
		}
	}
}

// refreshQuietPeer sends a quiet peer the signed records it is due, right after
// it asked for something anyway.
func refreshQuietPeer(raddr *net.UDPAddr, s *session) {
	now := time.Now().UnixNano()
	last := s.quiet.refreshedAt.Load()
	if now-last < int64(quietRefreshEvery) || !s.quiet.refreshedAt.CompareAndSwap(last, now) {
		return
	}
	recordJobs.Go(func() { gossipSignedRecords(peerAddrs{raddr}) })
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
	if every == 0 || s.held() || addr == nil || GlobalConn == nil {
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

// heldAt reports whether the session at addr is on hold. Its route is kept: no
// keepalive refreshes it meanwhile.
func (t *SessionTable) heldAt(addr *net.UDPAddr) bool {
	return t != nil && t.GetByAddr(addr).held()
}

// peerAddrs is a list of session addresses to send to.
type peerAddrs = []*net.UDPAddr

// refreshTargets lists the peers the periodic refresh of signed records goes to:
// everyone who is awake, over one route each. A quiet peer gets what it is due
// when it speaks (refreshQuietPeer).
func refreshTargets() peerAddrs {
	if GlobalSessions == nil {
		return nil
	}
	addrs := GlobalSessions.EstablishedAddrs()
	out := make(peerAddrs, 0, len(addrs))
	for _, a := range addrs {
		if s := GlobalSessions.GetByAddr(a); s != nil && s.quietEvery() == 0 {
			out = append(out, a)
		}
	}
	return oneRoutePerPeer(out)
}

// signalTargets lists the peers a frame for a third party is broadcast to.
// Quiet peers are left out while anyone else can carry it, held ones always.
func signalTargets() peerAddrs {
	var awake, quiet peerAddrs
	for _, a := range GlobalSessions.EstablishedAddrs() {
		s := GlobalSessions.GetByAddr(a)
		switch {
		case s.quietEvery() == 0:
			awake = append(awake, a)
		case !s.held():
			quiet = append(quiet, a)
		}
	}
	if len(awake) > 0 {
		return awake
	}
	return quiet
}

// floodTargets is signalTargets for a packet without a known route: also every
// session of the destination itself, asleep or not. It may be the user reaching
// for their phone.
func floodTargets(dstIP string) peerAddrs {
	out := signalTargets()
	for _, a := range GlobalSessions.EstablishedAddrs() {
		s := GlobalSessions.GetByAddr(a)
		if s != nil && s.quietEvery() > 0 && peerOverlayIPByPub(s.peerStatic) == dstIP && !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	return out
}

// awakeSessions counts the established sessions that are not on hold. A node
// left with held ones only is as alone as one with none.
func awakeSessions() int {
	n := 0
	for _, a := range GlobalSessions.EstablishedAddrs() {
		if s := GlobalSessions.GetByAddr(a); s != nil && !s.held() {
			n++
		}
	}
	return n
}
