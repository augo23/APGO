package overlaymobile

import (
	"net"
	"testing"
	"time"
)

// Relay control frames from an address we never asked for a slot must not
// get an answer (it would carry our group key) or change any circuit.
func TestRelayControlOnlyFromKnownRelays(t *testing.T) {
	listen := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	us, relay, stranger := listen(), listen(), listen()
	relayAddr, strangerAddr := relay.LocalAddr().(*net.UDPAddr), stranger.LocalAddr().(*net.UDPAddr)
	c := &relayClientState{conn: us, relays: map[string]*relayPeerState{relayAddr.String(): {addr: relayAddr}},
		circuits: map[uint32]*relayCircuitClient{}, bySynth: map[string]*relayCircuitClient{}}
	copy(c.group[:], "0123456789abcdefghij")
	c.enabled.Store(true)

	answered := func(conn *net.UDPConn) bool {
		_ = conn.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, _, err := conn.ReadFromUDP(make([]byte, 64))
		return err == nil && n > 0
	}
	ok := []byte{0, 120, 203, 0, 113, 9, 0x1b, 0x39}
	c.handleClient(relayReserveOK, ok, strangerAddr)
	if answered(stranger) {
		t.Error("the group key was sent to a stranger")
	}
	if c.observed != "" {
		t.Errorf("a stranger set our observed endpoint to %s", c.observed)
	}
	c.handleClient(relayReserveOK, ok, relayAddr)
	if !answered(relay) || c.observed != "203.0.113.9:6969" {
		t.Errorf("our own relay was ignored (observed %q)", c.observed)
	}

	id := []byte{0, 0, 0, 7}
	c.handleClient(relayOpen, id, strangerAddr)
	c.handleClient(relayConnectOK, id, strangerAddr)
	if len(c.circuits) != 0 {
		t.Error("a stranger opened a circuit")
	}
	cc := &relayCircuitClient{id: 7, relay: relayAddr, synth: synthAddrFor(7), lastRx: time.Now()}
	c.circuits[7], c.bySynth[cc.synth.String()] = cc, cc
	c.handleClient(relayClose, id, strangerAddr)
	c.relays[strangerAddr.String()] = &relayPeerState{addr: strangerAddr}
	c.handleClient(relayClose, id, strangerAddr) // a relay, but not this circuit's
	if c.circuits[7] == nil {
		t.Error("a circuit was closed by somebody other than its relay")
	}
	c.handleClient(relayClose, id, relayAddr)
	if c.circuits[7] != nil || len(c.bySynth) != 0 {
		t.Error("the circuit's own relay could not close it")
	}
}

func TestRelayCircuitLimit(t *testing.T) {
	now := time.Now()
	c := &relayClientState{circuits: map[uint32]*relayCircuitClient{}, bySynth: map[string]*relayCircuitClient{}}
	for i := uint32(1); i <= relayClientMaxCircuits; i++ {
		cc := &relayCircuitClient{id: i, synth: synthAddrFor(i), lastRx: now}
		c.circuits[i], c.bySynth[cc.synth.String()] = cc, cc
	}
	if _, ok := c.makeRoomLocked(now); ok {
		t.Fatal("over the limit with every circuit in use")
	}
	c.circuits[9].lastRx = now.Add(-relayClientCircuitIdle)
	ev, ok := c.makeRoomLocked(now)
	if !ok || ev == nil || ev.id != 9 || len(c.circuits) != relayClientMaxCircuits-1 || len(c.bySynth) != len(c.circuits) {
		t.Fatalf("idle circuit not replaced: %v %v", ev, ok)
	}
}
