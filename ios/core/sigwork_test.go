package overlaymobile

import (
	"net"
	"testing"
	"time"
)

func TestSigVerifyCache(t *testing.T) {
	pk, sk := adminSig.DeriveKey(make([]byte, 32))
	pk2, _ := adminSig.DeriveKey(append(make([]byte, 31), 1))
	msg := []byte("OVLYTEST|cache")
	sig := adminSig.Sign(sk, msg, nil)

	if !sigVerify(pk, msg, sig) || !sigVerify(pk, msg, sig) {
		t.Fatal("a valid signature must verify, cached or not")
	}
	if sigVerify(pk2, msg, sig) {
		t.Fatal("a cached signature must not verify under another key")
	}
	if sigVerify(pk, []byte("OVLYTEST|other"), sig) {
		t.Fatal("a cached signature must not verify another message")
	}
	bad := append([]byte(nil), sig...)
	bad[10] ^= 1
	if sigVerify(pk, msg, bad) || sigVerify(pk, msg, bad) {
		t.Fatal("a tampered signature must never verify")
	}
	if sigVerify(nil, msg, sig) {
		t.Fatal("no key, no verify")
	}
}

// Signed records leave the packet reader at once and are applied in order.
func TestSignedRecordsQueuedInOrder(t *testing.T) {
	if !isSignedRecordFrame('Y') || !isSignedRecordFrame(ztFrame) || isSignedRecordFrame('A') || isSignedRecordFrame('e') {
		t.Fatal("wrong frame classification")
	}
	addr := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 1}
	buf := []byte{'Y', '{', 'x'}
	queueSignedRecord(buf, addr)
	buf[1] = 'Z' // the reader reuses its buffer at once
	deadline := time.Now().Add(2 * time.Second)
	for len(signedRecordQueue) > 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if len(signedRecordQueue) != 0 {
		t.Fatal("the record worker did not drain the queue")
	}
}
