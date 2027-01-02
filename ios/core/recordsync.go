package overlaymobile

// recordsync.go keeps a node from sending a peer signed records it already has.
//
// Kept IDENTICAL (apart from the package line) between the desktop client and
// the mobile core.
//
// WHY
//
// Every node re-sent ALL of its signed records (approvals, provisions,
// policies, certificates, ...) to every peer, over every route to it, once a
// minute. A post-quantum signature is over 3 KB, so on a network with about a
// hundred records that was half a megabyte per route per minute: measured, one
// idle desktop sent one phone 1.1 GB a day. The phone received, decrypted and
// threw away the same records from every one of its peers, around the clock.
//
// The records do not expire and are pushed when a peer connects and whenever
// one changes. Repeating them only repairs a push that was lost.
//
// WHAT HAPPENS NOW
//
// The sender remembers, per peer and per record, how often and when it sent it.
// A record is repeated soon after the first push, when a loss would matter, and
// then less and less often (recordRepeat). A new or changed record is a
// different frame, so it starts over. Works with peers on any build: nothing on
// the wire changes for them.
//
// A node that could not use what it was sent, because it trusted no admin key
// yet, asks for everything again once it does (requestRecords).

import (
	"hash/maphash"
	"net"
	"sync"
	"time"
)

// recordRepeat is the wait after the 1st, 2nd, 3rd and every later push of a
// record to a peer. The first is just under the one-minute tick that sends them.
var recordRepeat = []time.Duration{55 * time.Second, 5 * time.Minute, 30 * time.Minute, 3 * time.Hour}

const (
	// adminSeedRepeat caps the wait for the admin PUBLIC key: a node that trusts
	// none lists the ones its peers name, and drops one nobody repeats
	// (adminOfferTTL).
	adminSeedRepeat = 5 * time.Minute
	// recordForget drops ledger entries of records that no longer exist.
	recordForget = 4 * time.Hour
	// recordRequestEvery limits how often one peer can ask for everything.
	recordRequestEvery = 10 * time.Second
)

type recordSent struct {
	n    int
	last time.Time
}

var (
	recordSeed   = maphash.MakeSeed()
	recordMu     sync.Mutex
	recordLedger = map[[32]byte]map[uint64]recordSent{}
	recordPruned time.Time

	// recordJobs counts the syncs that run in the background, away from the
	// receive loop.
	recordJobs sync.WaitGroup
)

func recordNote(pub [32]byte, frame []byte, limit time.Duration, force bool) bool {
	key, now := maphash.Bytes(recordSeed, frame), time.Now()
	recordMu.Lock()
	defer recordMu.Unlock()
	m := recordLedger[pub]
	if m == nil {
		m = map[uint64]recordSent{}
		recordLedger[pub] = m
	}
	e := m[key]
	if e.n > 0 && !force {
		wait := recordRepeat[min(e.n, len(recordRepeat))-1]
		if limit > 0 && wait > limit {
			wait = limit
		}
		if now.Sub(e.last) < wait {
			return false
		}
	}
	m[key] = recordSent{n: e.n + 1, last: now}
	if now.Sub(recordPruned) > recordForget {
		recordPruned = now
		for p, m := range recordLedger {
			for k, e := range m {
				if now.Sub(e.last) > recordForget {
					delete(m, k)
				}
			}
			if len(m) == 0 {
				delete(recordLedger, p)
			}
		}
	}
	return true
}

// recordDue reports whether the periodic refresh should send this record to
// this peer now, and if so counts it as sent.
func recordDue(pub [32]byte, frame []byte) bool { return recordNote(pub, frame, 0, false) }

// adminSeedDue is recordDue for the admin public key.
func adminSeedDue(pub [32]byte, frame []byte) bool {
	return recordNote(pub, frame, adminSeedRepeat, false)
}

// recordPushed counts a record that was sent regardless (on connect).
func recordPushed(pub [32]byte, frame []byte) { recordNote(pub, frame, 0, true) }

// forgetRecordsSent makes every record due again for this peer.
func forgetRecordsSent(pub [32]byte) {
	recordMu.Lock()
	delete(recordLedger, pub)
	recordMu.Unlock()
}

// sendRecord sends one signed record to a peer unless it is known to have it.
func sendRecord(addr *net.UDPAddr, s *session, frame []byte) {
	// Withheld ones (ztcore.go) must not count as sent.
	if s != nil && frame != nil && ztMayTell(frame, s.peerStatic) && recordDue(s.peerStatic, frame) {
		_ = sendPacket(GlobalConn, addr, s, frame)
	}
}

// oneRoutePerPeer keeps one address per peer: the one its traffic uses, if any.
// A peer is one device however many addresses it is reached at.
func oneRoutePerPeer(addrs peerAddrs) peerAddrs {
	at := map[[32]byte]int{}
	out := make(peerAddrs, 0, len(addrs))
	for _, a := range addrs {
		s := GlobalSessions.GetByAddr(a)
		if s == nil || !s.Established() {
			continue
		}
		if s.peerStatic == ([32]byte{}) {
			out = append(out, a)
			continue
		}
		i, seen := at[s.peerStatic]
		if !seen {
			at[s.peerStatic] = len(out)
			out = append(out, a)
		} else if ipLearning.RoutesVia(a) {
			out[i] = a
		}
	}
	return out
}

// requestRecords asks every peer for all of its signed records. Called when
// this node starts to trust an admin key: until then it had to refuse them.
// Peers on older builds ignore it, and re-send everything once a minute anyway.
func requestRecords() {
	if GlobalSessions == nil || GlobalConn == nil {
		return
	}
	for _, a := range oneRoutePerPeer(GlobalSessions.EstablishedAddrs()) {
		if s := GlobalSessions.GetByAddr(a); s != nil && s.Established() {
			_ = sendPacket(GlobalConn, a, s, buildQuietFrame(quietNeed, 0))
		}
	}
}

// requestRecordsFrom is requestRecords for one peer.
func requestRecordsFrom(pub [32]byte) {
	if GlobalSessions == nil || GlobalConn == nil {
		return
	}
	for _, a := range GlobalSessions.EstablishedAddrs() {
		if s := GlobalSessions.GetByAddr(a); s != nil && s.Established() && s.peerStatic == pub {
			_ = sendPacket(GlobalConn, a, s, buildQuietFrame(quietNeed, 0))
			return
		}
	}
}

// requestMissingCert runs with the periodic refresh. A device that is cut off
// because its own certificate never arrived asks for it, instead of waiting for
// a repeat that may be hours away. Peers that know it is admitted answer;
// the others ignore it, so a device still waiting for approval costs nothing.
func requestMissingCert() {
	if ztActive() && !ztCertValid(gKP.pub) {
		requestRecords()
	}
}

// certAskWait is the wait between two requests for one peer's certificate. A
// device that has none, because nobody approved it, is asked rarely.
var certAskWait = []time.Duration{0, recordRequestEvery, recordRequestEvery, time.Minute, 10 * time.Minute}

var (
	certAskMu sync.Mutex
	certAsked = map[[32]byte]recordSent{}
)

// requestCertOf asks a peer that is being blocked for its certificate: this node
// may have missed the record, and the next repeat can be a while away.
func requestCertOf(pub [32]byte) {
	if !ztActive() || pub == gKP.pub || ztCertValid(pub) {
		return
	}
	now := time.Now()
	certAskMu.Lock()
	defer certAskMu.Unlock()
	if len(certAsked) > 4096 {
		clear(certAsked)
	}
	e := certAsked[pub]
	if now.Sub(e.last) > time.Hour {
		e.n = 0 // it had one in between
	}
	if now.Sub(e.last) < certAskWait[min(e.n, len(certAskWait)-1)] {
		return
	}
	certAsked[pub] = recordSent{n: e.n + 1, last: now}
	go requestRecordsFrom(pub)
}

// requestMissingCerts does it for every connected peer: this node has just
// started to block the ones without a certificate.
func requestMissingCerts() {
	if GlobalSessions == nil {
		return
	}
	for _, a := range oneRoutePerPeer(GlobalSessions.EstablishedAddrs()) {
		if s := GlobalSessions.GetByAddr(a); s != nil && s.Established() {
			requestCertOf(s.peerStatic)
		}
	}
}

// handleRecordRequest answers requestRecords.
func handleRecordRequest(raddr *net.UDPAddr, s *session) {
	now := time.Now().UnixNano()
	last := s.quiet.neededAt.Load()
	if now-last < int64(recordRequestEvery) || !s.quiet.neededAt.CompareAndSwap(last, now) {
		return
	}
	forgetRecordsSent(s.peerStatic)
	recordJobs.Go(func() { syncAdminStateTo(raddr) })
}
