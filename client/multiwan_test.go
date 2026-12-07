package main

import (
	"bytes"
	"encoding/binary"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// testFrame encrypts pt on s exactly as sendPacket lays a data frame out on
// the wire, minus the leading type byte (the receive path strips it): an
// 8-byte nonce, a 2-byte length, then the AEAD ciphertext.
func testFrame(t *testing.T, s *session, pt []byte) []byte {
	t.Helper()
	s.sendMu.Lock()
	nonce := s.sendNonce
	s.sendNonce++
	s.send.SetNonce(nonce)
	ct, err := s.send.Encrypt(nil, nil, pt)
	s.sendMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	body := make([]byte, 10+len(ct))
	binary.BigEndian.PutUint64(body[:8], nonce)
	binary.BigEndian.PutUint16(body[8:10], uint16(len(ct)))
	copy(body[10:], ct)
	return body
}

// The 2026-11-23 node3 outage: the peer has two uplinks. We hold a session at
// each of its public addresses, but the peer saw both handshakes come from
// our one address and kept only the newer one. Its frames then arrive at the
// OLDER address under the NEWER session. They must be delivered, and that
// address must switch to the live session so our replies use the peer's keys.
func TestMultiHomedPeerFrameAtOtherUplinkIsDelivered(t *testing.T) {
	us, peer := testKeypair(t), testKeypair(t)
	testNode(t, us, nil)
	wanA := &net.UDPAddr{IP: net.IPv4(38, 131, 232, 148), Port: 24436}
	wanB := &net.UDPAddr{IP: net.IPv4(52, 144, 112, 197), Port: 64617}
	ourAddr := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 10), Port: 6969}

	oldS, _ := testSessionPair(t, us, peer, ourAddr, wanA) // peer has dropped its end
	oldS.lastSeen = time.Now().Add(-5 * time.Second)
	time.Sleep(2 * time.Millisecond)
	liveS, peerEnd := testSessionPair(t, us, peer, ourAddr, wanB)

	tbl := GlobalSessions
	tbl.mu.Lock()
	tbl.byAddr[wanA.String()] = oldS
	tbl.byAddr[wanB.String()] = liveS
	tbl.mu.Unlock()

	// The peer sends under its only session, out through uplink A.
	frame := testFrame(t, peerEnd, []byte("hello from the other uplink"))
	spare := append([]byte(nil), frame...)
	if _, err := recvPacket(oldS, frame); err == nil {
		t.Fatal("precondition: the superseded session must not open the frame")
	}
	got, pt := tbl.DecryptViaPeerRoute(wanA, oldS, spare)
	if got != liveS {
		t.Fatalf("frame not opened by the peer's live session (got %p, want %p)", got, liveS)
	}
	if !bytes.Equal(pt, []byte("hello from the other uplink")) {
		t.Fatalf("wrong plaintext %q", pt)
	}
	if s := tbl.GetByAddr(wanA); s != liveS {
		t.Fatal("uplink A still routes to the superseded session: replies there would use keys the peer no longer has")
	}

	// From now on frames at uplink A open on the first try ...
	if _, err := recvPacket(tbl.GetByAddr(wanA), testFrame(t, peerEnd, []byte("again"))); err != nil {
		t.Fatalf("second frame at uplink A: %v", err)
	}
	// ... and what we send there is readable by the peer.
	reply := testFrame(t, tbl.GetByAddr(wanA), []byte("reply"))
	if pt, err := recvPacket(peerEnd, reply); err != nil || !bytes.Equal(pt, []byte("reply")) {
		t.Fatalf("peer cannot read our reply sent via uplink A: %v", err)
	}
}

// A peer with two GENUINE routes (LAN + WAN) holds two sessions on its side
// too. A stray frame for one route showing up on the other must still be
// delivered, but must not retire a session that is carrying its own traffic.
func TestLiveSecondRouteIsNotRetired(t *testing.T) {
	us, peer := testKeypair(t), testKeypair(t)
	testNode(t, us, nil)
	lan := &net.UDPAddr{IP: net.IPv4(192, 168, 0, 123), Port: 32555}
	wan := &net.UDPAddr{IP: net.IPv4(38, 131, 232, 148), Port: 32555}
	ourAddr := &net.UDPAddr{IP: net.IPv4(192, 168, 0, 9), Port: 6969}

	wanS, _ := testSessionPair(t, us, peer, ourAddr, wan)
	time.Sleep(2 * time.Millisecond)
	lanS, lanPeer := testSessionPair(t, us, peer, ourAddr, lan)
	wanS.lastSeen = time.Now() // still decrypting its own traffic

	tbl := GlobalSessions
	tbl.mu.Lock()
	tbl.byAddr[wan.String()] = wanS
	tbl.byAddr[lan.String()] = lanS
	tbl.mu.Unlock()

	frame := testFrame(t, lanPeer, []byte("stray"))
	got, pt := tbl.DecryptViaPeerRoute(wan, wanS, frame)
	if got != lanS || !bytes.Equal(pt, []byte("stray")) {
		t.Fatal("stray frame not delivered via the peer's other session")
	}
	if s := tbl.GetByAddr(wan); s != wanS {
		t.Fatal("a live WAN route was retired because of one stray frame")
	}
}

// Only the SAME peer's sessions are tried: a frame under another peer's keys
// arriving at this address is not delivered and moves nothing.
func TestOtherPeersSessionsAreNotTried(t *testing.T) {
	us, peer, other := testKeypair(t), testKeypair(t), testKeypair(t)
	testNode(t, us, nil)
	a := &net.UDPAddr{IP: net.IPv4(38, 131, 232, 148), Port: 1}
	b := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 7), Port: 2}
	ourAddr := &net.UDPAddr{IP: net.IPv4(203, 0, 113, 10), Port: 6969}

	peerS, _ := testSessionPair(t, us, peer, ourAddr, a)
	peerS.lastSeen = time.Now().Add(-time.Hour)
	otherS, otherEnd := testSessionPair(t, us, other, ourAddr, b)

	tbl := GlobalSessions
	tbl.mu.Lock()
	tbl.byAddr[a.String()] = peerS
	tbl.byAddr[b.String()] = otherS
	tbl.mu.Unlock()

	frame := testFrame(t, otherEnd, []byte("not yours"))
	if got, _ := tbl.DecryptViaPeerRoute(a, peerS, frame); got != nil {
		t.Fatal("a frame under ANOTHER peer's keys was accepted at this peer's address")
	}
	if s := tbl.GetByAddr(a); s != peerS {
		t.Fatal("another peer's frame re-pointed this address")
	}
}

// A session reachable under two addresses goes stale once: both keys are
// dropped, but it is reported and re-punched a single time.
func TestStaleMultiAddressSessionTornDownOnce(t *testing.T) {
	us, peer := testKeypair(t), testKeypair(t)
	testNode(t, us, nil)
	a := &net.UDPAddr{IP: net.IPv4(38, 131, 232, 148), Port: 24436}
	b := &net.UDPAddr{IP: net.IPv4(52, 144, 112, 197), Port: 64617}
	s, _ := testSessionPair(t, us, peer, &net.UDPAddr{IP: net.IPv4(203, 0, 113, 10), Port: 6969}, b)
	s.lastSeen = time.Now().Add(-10 * time.Minute)

	tbl := GlobalSessions
	var lostCalls atomic.Int32
	tbl.SetSessionLostCallback(func(*net.UDPAddr) { lostCalls.Add(1) })
	tbl.mu.Lock()
	tbl.byAddr[a.String()] = s
	tbl.byAddr[b.String()] = s
	tbl.mu.Unlock()

	tbl.evictStale()
	time.Sleep(50 * time.Millisecond) // the callback runs in a goroutine
	if tbl.GetByAddr(a) != nil || tbl.GetByAddr(b) != nil {
		t.Fatal("stale session still reachable under one of its addresses")
	}
	if n := lostCalls.Load(); n != 1 {
		t.Fatalf("session-lost fired %d times for one session, want 1", n)
	}
}
