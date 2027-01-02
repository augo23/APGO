package overlaymobile

import (
	"bytes"
	"math/rand"
	"net"
	"testing"
	"time"
)

// relaySegPair is two ends of one circuit, without the relay in between.
func relaySegPair(t *testing.T) (a, b *relayClientState, ca, cb *relayCircuitClient) {
	t.Helper()
	end := func(id uint32) (*relayClientState, *relayCircuitClient) {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		cc := &relayCircuitClient{id: id, synth: synthAddrFor(id), lastRx: time.Now()}
		return &relayClientState{conn: conn, circuits: map[uint32]*relayCircuitClient{id: cc},
			bySynth: map[string]*relayCircuitClient{cc.synth.String(): cc}}, cc
	}
	a, ca = end(9)
	b, cb = end(9)
	ca.relay, cb.relay = b.conn.LocalAddr().(*net.UDPAddr), a.conn.LocalAddr().(*net.UDPAddr)
	return
}

// payloads reads what arrived at an end, without the relay's header.
func (c *relayClientState) payloads(t *testing.T) (out [][]byte) {
	t.Helper()
	for {
		buf := make([]byte, 65535)
		_ = c.conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		n, _, err := c.conn.ReadFromUDP(buf)
		if err != nil {
			return out
		}
		out = append(out, buf[6:n])
	}
}

// A certificate does not fit into one packet, and a relay or a NAT on the way
// drops what does not. It must arrive in pieces, in any order.
func TestLargeFramesCrossARelay(t *testing.T) {
	a, b, ca, cb := relaySegPair(t)
	cert := make([]byte, 5200)
	rand.New(rand.NewSource(1)).Read(cert)

	// Until the other end says that it understands pieces, nothing changes.
	a.WriteVia(ca.synth, cert)
	if got := b.payloads(t); len(got) != 1 || !bytes.Equal(got[0], cert) {
		t.Fatalf("%d packets to an end that may be an older version", len(got))
	}

	// One hello settles it for both, and then they stop.
	b.segHello(cb)
	for i := 0; i < 2; i++ {
		for _, p := range a.payloads(t) {
			a.joinSplit(ca, p)
		}
		for _, p := range b.payloads(t) {
			b.joinSplit(cb, p)
		}
	}
	if !ca.splits.Load() || !cb.splits.Load() || len(a.payloads(t))+len(b.payloads(t)) != 0 {
		t.Fatal("the ends did not agree on pieces, or keep telling each other")
	}

	a.WriteVia(ca.synth, cert)
	parts := b.payloads(t)
	if len(parts) != 5 {
		t.Fatalf("%d pieces", len(parts))
	}
	rand.New(rand.NewSource(2)).Shuffle(len(parts), func(i, j int) { parts[i], parts[j] = parts[j], parts[i] })
	var got []byte
	for i, p := range append(parts, parts[0]) { // one arrives twice
		if len(p) > relaySegOver {
			t.Fatalf("a piece of %d bytes", len(p))
		}
		if f := b.joinSplit(cb, p); f != nil {
			if got != nil || i != len(parts)-1 {
				t.Fatal("put together too early, or twice")
			}
			got = f
		}
	}
	if !bytes.Equal(got, cert) {
		t.Fatal("the frame was not put together again")
	}

	// What fits goes as it is.
	small := cert[:1380]
	a.WriteVia(ca.synth, small)
	if p := b.payloads(t); len(p) != 1 || !bytes.Equal(p[0], small) {
		t.Fatal("a small frame was split")
	}
}

// Pieces come from a stranger's machine: they must not fill the memory or crash.
func TestRelayPiecesAreBounded(t *testing.T) {
	_, b, _, cb := relaySegPair(t)
	cb.splits.Store(true)
	for i := 0; i < 5000; i++ {
		b.joinSplit(cb, []byte{pktRelaySeg, byte(i >> 8), byte(i), 0, 2, 1})
	}
	if len(b.segs) > relaySegMsgs {
		t.Fatalf("%d unfinished frames kept", len(b.segs))
	}
	r := rand.New(rand.NewSource(3))
	for i := 0; i < 20000; i++ {
		p := make([]byte, 1+r.Intn(12))
		r.Read(p)
		p[0] = pktRelaySeg
		b.joinSplit(cb, p)
	}
	if b.joinSplit(cb, append([]byte{pktRelaySeg, 0, 1, 0, 1}, make([]byte, relaySegData+1)...)) != nil {
		t.Fatal("accepted a piece that is too large")
	}
}
