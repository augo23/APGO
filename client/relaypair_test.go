package main

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
)

// Members ask the relay to be paired every 45s. The same pair keeps its circuit:
// a new one each time cost both ends a handshake and a full sync.
func TestRelayPairsMembersOnce(t *testing.T) {
	listen := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	a, b, joined := listen(), listen(), listen()
	addr := func(c *net.UDPConn) *net.UDPAddr { return c.LocalAddr().(*net.UDPAddr) }
	r := &publicRelay{
		conn: listen(), limits: newBandwidthLimiter(0, 0, 0, 30, ""), maxCircuits: 8, maxPerIP: 8, maxReservations: 8,
		reservations: map[string][]*relayReservation{}, circuits: map[uint32]*relayCircuit{}, perIP: map[string]int{},
	}
	told := func(c *net.UDPConn) (ids []uint32) {
		buf := make([]byte, 64)
		for {
			c.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
			n, _, err := c.ReadFromUDP(buf)
			if err != nil {
				return ids
			}
			if n == 6 && (buf[1] == relayConnectOK || buf[1] == relayOpen) {
				ids = append(ids, binary.BigEndian.Uint32(buf[2:]))
			}
		}
	}
	g := [20]byte{7}
	r.reserve(g, addr(a))
	r.reserve(g, addr(b))
	r.connect(g, addr(a))
	id := told(a)
	if len(id) != 1 || len(r.circuits) != 1 {
		t.Fatalf("%d circuits for one pair", len(r.circuits))
	}
	told(b)
	for _, c := range []*net.UDPConn{a, b, a} { // either end asks again
		r.connect(g, addr(c))
		for _, end := range []*net.UDPConn{a, b} {
			if got := told(end); len(r.circuits) != 1 || len(got) != 1 || got[0] != id[0] {
				t.Fatalf("asking again: %d circuits, told %v, want the same one", len(r.circuits), got)
			}
		}
	}
	r.reserve(g, addr(joined))
	r.connect(g, addr(a))
	if len(r.circuits) != 2 {
		t.Fatal("a member that joined later is not paired")
	}
}
