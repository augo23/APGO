package overlaymobile

import (
	"bytes"
	"crypto/rand"
	"testing"
)

// Incompressible traffic (TLS, video) must stop paying for a compression pass
// after a short run of failures, and compressible traffic must still be
// compressed once it shows up again.
func TestCompressionBacksOffOnIncompressibleTraffic(t *testing.T) {
	compressSkip.Store(0)
	t.Cleanup(func() { compressSkip.Store(0) })

	noise := make([]byte, 1200)
	for i := 0; i < compressGiveUpAfter; i++ {
		rand.Read(noise)
		if _, err := compressAndFrameTo(nil, noise); err != errCompressNoGain {
			t.Fatalf("attempt %d on random bytes: err = %v, want errCompressNoGain", i, err)
		}
	}
	// The first packet of the back-off window is a sample; the rest skip.
	rand.Read(noise)
	if _, err := compressAndFrameTo(nil, noise); err != errCompressNoGain {
		t.Fatalf("first sample: err = %v, want errCompressNoGain", err)
	}
	for i := 0; i < 10; i++ {
		if _, err := compressAndFrameTo(nil, noise); err != errCompressBackedOff {
			t.Fatalf("after %d useless attempts: err = %v, want errCompressBackedOff", compressGiveUpAfter+1, err)
		}
	}

	// A sample still gets through every compressRetryEvery packets; when it
	// compresses, the gate resets.
	text := bytes.Repeat([]byte("compressible overlay payload "), 40)
	ok := false
	for i := 0; i < compressRetryEvery+1; i++ {
		if out, err := compressAndFrameTo(nil, text); err == nil {
			plain, derr := decompressAndUnframe(out)
			if derr != nil || !bytes.Equal(plain, text) {
				t.Fatalf("round trip failed: %v", derr)
			}
			ok = true
			break
		}
	}
	if !ok {
		t.Fatal("compressible traffic was never sampled again")
	}
	if n := compressSkip.Load(); n != 0 {
		t.Fatalf("compressSkip = %d after a useful compression, want 0", n)
	}
}

// The pooled compressor output must not be shared between packets: a frame
// built into one buffer stays intact while another is built.
func TestCompressIntoPooledBuffersDoNotAlias(t *testing.T) {
	compressSkip.Store(0)
	a := bytes.Repeat([]byte("aaaa-first-packet "), 30)
	b := bytes.Repeat([]byte("bbbb-second-packet "), 30)
	ba, bb := make([]byte, 0, maxFrameSize), make([]byte, 0, maxFrameSize)
	fa, err := compressAndFrameTo(ba, a)
	if err != nil {
		t.Fatal(err)
	}
	keep := append([]byte(nil), fa...)
	if _, err := compressAndFrameTo(bb, b); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(fa, keep) {
		t.Fatal("building the second frame changed the first")
	}
}

// pqWrapTo into a reused buffer must round-trip, and must never repeat a
// nonce across packets.
func TestPQWrapToPooledRoundTrip(t *testing.T) {
	var peer [32]byte
	peer[0] = 0x42
	establishedPQ(t, peer)

	buf := make([]byte, 0, maxFrameSize)
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		pkt := bytes.Repeat([]byte{byte(i)}, 100+i)
		w, ok := pqWrapTo(buf[:0], peer, pkt)
		if !ok {
			t.Fatal("pqWrapTo refused a PQ-ready peer")
		}
		nonce := string(w[len(pqMagic) : len(pqMagic)+12])
		if seen[nonce] {
			t.Fatalf("nonce repeated at packet %d", i)
		}
		seen[nonce] = true
		// pqUnwrap decrypts into a fresh buffer; copy so the next wrap into
		// buf cannot disturb this check.
		got, ok := pqUnwrap(peer, append([]byte(nil), w...))
		if !ok || !bytes.Equal(got, pkt) {
			t.Fatalf("packet %d did not round-trip", i)
		}
	}
}
