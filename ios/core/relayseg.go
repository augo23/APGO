package overlaymobile

// relayseg.go carries frames that are too large for one packet over a public
// relay. It is kept IDENTICAL (apart from the package line) between the desktop
// client and the mobile core.
//
// Zero trust needs it: a certificate carries a post-quantum signature and is
// about 5 kB. Relays used to drop everything over 1500 bytes without a word, so
// two devices met on a public relay and never got to know each other's
// certificate. Many NATs drop IP fragments as well.
//
// The ends of a circuit split such a frame; to the relay a piece looks like any
// other payload. A piece is not authenticated and need not be: what it is put
// together to is an ordinary encrypted frame, which fails if a relay touched it.
//
//	[0x11][message 2][index 1][count 1][data]     count 0: "I understand this"
//
// An end that has never said so gets its frames whole, as before. Nothing else
// starts with 0x11, so older versions ignore it.

import (
	"encoding/binary"
	"time"
)

const (
	pktRelaySeg   = 0x11
	relaySegHdr   = 5
	relaySegData  = 1200            // data in one piece
	relaySegOver  = 1400            // frames up to this go whole
	relaySegMax   = 48              // pieces of one frame
	relaySegMsgs  = 32              // unfinished frames kept, over all circuits
	relaySegTTL   = 5 * time.Second // for the last piece to arrive
	relaySegHello = 3               // times to tell a silent end
)

type relaySegKey struct {
	circuit uint32
	msg     uint16
}

type relaySegBuf struct {
	parts [][]byte
	left  int
	since time.Time
}

// segHello tells the other end of a circuit that it may split its frames.
func (c *relayClientState) segHello(cc *relayCircuitClient) {
	c.writeCircuit(cc, []byte{pktRelaySeg, 0, 0, 0, 0})
}

// segHelloAll tells it again to ends that have not answered yet.
func (c *relayClientState) segHelloAll() {
	var ask []*relayCircuitClient
	c.mu.Lock()
	for _, cc := range c.circuits {
		if !cc.splits.Load() && cc.hellos < relaySegHello {
			cc.hellos++
			ask = append(ask, cc)
		}
	}
	c.mu.Unlock()
	for _, cc := range ask {
		c.segHello(cc)
	}
}

// writeSplit sends a large frame in pieces. It reports false if the frame is to
// go whole.
func (c *relayClientState) writeSplit(cc *relayCircuitClient, frame []byte) bool {
	count := (len(frame) + relaySegData - 1) / relaySegData
	if len(frame) <= relaySegOver || count > relaySegMax || !cc.splits.Load() {
		return false
	}
	msg := uint16(c.segID.Add(1))
	for i := 0; i < count; i++ {
		part := frame[i*relaySegData : min(len(frame), (i+1)*relaySegData)]
		out := make([]byte, 0, relaySegHdr+len(part))
		out = append(out, pktRelaySeg)
		out = binary.BigEndian.AppendUint16(out, msg)
		out = append(out, byte(i), byte(count))
		c.writeCircuit(cc, append(out, part...))
	}
	return true
}

// joinSplit takes one piece. It returns the frame once it is complete.
func (c *relayClientState) joinSplit(cc *relayCircuitClient, p []byte) []byte {
	if len(p) < relaySegHdr {
		return nil
	}
	if !cc.splits.Swap(true) {
		c.segHello(cc)
	}
	i, count, data := int(p[3]), int(p[4]), p[relaySegHdr:]
	if count == 0 || count > relaySegMax || i >= count || len(data) == 0 || len(data) > relaySegData {
		return nil
	}
	now := time.Now()
	k := relaySegKey{cc.id, binary.BigEndian.Uint16(p[1:3])}
	c.segMu.Lock()
	defer c.segMu.Unlock()
	b := c.segs[k]
	if b == nil || len(b.parts) != count || now.Sub(b.since) > relaySegTTL {
		if c.segs == nil {
			c.segs = map[relaySegKey]*relaySegBuf{}
		}
		delete(c.segs, k)
		if len(c.segs) >= relaySegMsgs { // the oldest will not be finished
			oldest, at := k, now
			for o, ob := range c.segs {
				if !ob.since.After(at) {
					oldest, at = o, ob.since
				}
			}
			delete(c.segs, oldest)
		}
		b = &relaySegBuf{parts: make([][]byte, count), left: count, since: now}
		c.segs[k] = b
	}
	if b.parts[i] != nil {
		return nil
	}
	b.parts[i] = append([]byte(nil), data...)
	if b.left--; b.left > 0 {
		return nil
	}
	delete(c.segs, k)
	var frame []byte
	for _, part := range b.parts {
		frame = append(frame, part...)
	}
	return frame
}
