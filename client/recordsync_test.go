package main

import (
	"bytes"
	"testing"
	"time"
)

// ageRecords makes every record look sent d earlier than it was.
func ageRecords(d time.Duration) {
	recordMu.Lock()
	defer recordMu.Unlock()
	for _, m := range recordLedger {
		for k, e := range m {
			e.last = e.last.Add(-d)
			m[k] = e
		}
	}
}

// A record is repeated soon after it was first sent, then less and less often,
// and a changed one is sent at once.
func TestRecordsAreNotRepeatedForever(t *testing.T) {
	pub, other := [32]byte{1, 9}, [32]byte{2, 9}
	forgetRecordsSent(pub)
	forgetRecordsSent(other)
	rec := []byte("approval of A")
	if !recordDue(pub, rec) {
		t.Fatal("a record the peer never got is not sent")
	}
	for i, wait := range []time.Duration{55 * time.Second, 5 * time.Minute, 30 * time.Minute, 3 * time.Hour, 3 * time.Hour} {
		ageRecords(wait - 2*time.Second)
		if recordDue(pub, rec) {
			t.Fatalf("repeat %d came before %v", i+1, wait)
		}
		ageRecords(3 * time.Second)
		if !recordDue(pub, rec) {
			t.Fatalf("repeat %d did not come after %v", i+1, wait)
		}
	}
	if !recordDue(pub, []byte("approval of A, renamed")) || !recordDue(other, rec) {
		t.Fatal("a changed record, or another peer, has to wait")
	}
	forgetRecordsSent(pub)
	if !recordDue(pub, rec) {
		t.Fatal("not sent again although the peer asked for everything")
	}

	// The admin key is never away for longer than its listing lives.
	seed := []byte("admin key")
	for i := 0; i < 6; i++ {
		if !adminSeedDue(pub, seed) {
			t.Fatalf("the admin key is not repeated after %v", adminSeedRepeat)
		}
		ageRecords(adminSeedRepeat + time.Second)
	}
	if 2*adminSeedRepeat >= adminOfferTTL {
		t.Fatal("losing one repeat would drop the key from a new node's list")
	}
}

// What a minute of an idle network costs: over two routes to one phone, every
// record once, then nothing until it is due.
func TestPeriodicRefreshSendsEachRecordOnce(t *testing.T) {
	_, ss, got := quietNet(t, 2)
	forgetRecordsSent(ss[0].peerStatic)
	recs := [][]byte{[]byte("one"), []byte("two"), []byte("three")}
	minute := func() (n int) {
		for _, a := range refreshTargets() {
			for _, r := range recs {
				sendRecord(a, GlobalSessions.GetByAddr(a), r)
			}
		}
		return len(got(0)) + len(got(1))
	}
	if n := minute(); n != len(recs) {
		t.Fatalf("the first refresh sent %d frames, want %d", n, len(recs))
	}
	if n := minute(); n != 0 {
		t.Fatalf("the next one sent %d frames, want none", n)
	}
	recs = append(recs, []byte("four"))
	if n := minute(); n != 1 {
		t.Fatalf("a new record: %d frames sent, want 1", n)
	}
}

// A node that starts to trust an admin key gets the records it had to refuse
// before, but cannot make a peer send them over and over.
func TestRecordRequest(t *testing.T) {
	_, ss, _ := quietNet(t, 1)
	s := ss[0]
	rec := []byte("policy")
	recordPushed(s.peerStatic, rec)
	if recordDue(s.peerStatic, rec) {
		t.Fatal("sent twice")
	}
	quietOp(s, quietNeed, 0)
	first := s.quiet.neededAt.Load()
	if first == 0 || !recordDue(s.peerStatic, rec) {
		t.Fatal("the request was ignored")
	}
	quietOp(s, quietNeed, 0)
	if s.quiet.neededAt.Load() != first || recordDue(s.peerStatic, rec) {
		t.Fatal("asking again at once makes us send everything again")
	}
}

// What a peer sends right after we restart is sealed with the key we no longer
// have. The peer counts it as delivered, so it is asked for again once there is
// a new key, and only then.
func TestLostRecordsAreAskedForAgain(t *testing.T) {
	_, ss, got := quietNet(t, 1)
	pqHealReset(t)
	peer := ss[0].peerStatic
	asked := func() (n int) {
		time.Sleep(pqHealAskAfter + 100*time.Millisecond)
		for _, f := range got(0) {
			if bytes.Equal(f, buildQuietFrame(quietNeed, 0)) {
				n++
			}
		}
		return n
	}
	pqHealEstablished(peer)
	if n := asked(); n != 0 {
		t.Fatalf("nothing was lost, but %d requests were sent", n)
	}
	pqHealUnopenable(peer, ss[0].addr)
	pqHealUnopenable(peer, ss[0].addr)
	pqHealEstablished(peer)
	if n := asked(); n != 1 {
		t.Fatalf("%d requests after lost frames, want 1", n)
	}
	pqHealEstablished(peer)
	if n := asked(); n != 0 {
		t.Fatalf("asked %d more times for records that arrived", n)
	}
}

// A peer that is blocked only because its certificate never arrived here is
// asked for it at once, not at the next repeat. One that has none is not asked
// with every packet it sends.
func TestBlockedPeerIsAskedForItsCertificate(t *testing.T) {
	_, ss, got := quietNet(t, 1)
	peer := ss[0].peerStatic
	certAskMu.Lock()
	clear(certAsked)
	certAskMu.Unlock()
	end := ztMoveEnds.Load()
	t.Cleanup(func() { ztMoveEnds.Store(end) })
	asked := func() (n int) {
		time.Sleep(20 * time.Millisecond)
		for _, f := range got(0) {
			if bytes.Equal(f, buildQuietFrame(quietNeed, 0)) {
				n++
			}
		}
		return n
	}
	ztMoveEnds.Store(time.Now().Add(time.Hour).Unix())
	admissionOK(peer, "test")
	if n := asked(); n != 0 {
		t.Fatalf("asked %d times although nothing is blocked", n)
	}
	ztMoveEnds.Store(0)
	for i := 0; i < 50; i++ {
		if admissionOK(peer, "test") {
			t.Fatal("let in without a certificate")
		}
	}
	if n := asked(); n != 1 {
		t.Fatalf("asked %d times for 50 blocked packets, want 1", n)
	}
}
