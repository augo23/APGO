package overlaymobile

import (
	"fmt"
	"math/rand"
	"reflect"
	"sort"
	"testing"
	"time"
)

func relayPickClient(t *testing.T, group byte) *relayClientState {
	t.Helper()
	c := &relayClientState{relays: map[string]*relayPeerState{}, circuits: map[uint32]*relayCircuitClient{},
		bySynth: map[string]*relayCircuitClient{}, group: [20]byte{group}}
	c.enabled.Store(true)
	c.probing.Store(true) // the test calls probe itself
	old := gRelayClient
	gRelayClient = c
	t.Cleanup(func() { gRelayClient = old })
	return c
}

func (c *relayClientState) using() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := []string{}
	for k := range c.relays {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func relayEndpoints(n int) (eps []string) {
	for i := 0; i < n; i++ {
		eps = append(eps, fmt.Sprintf("93.184.%d.%d:6969", i/250, 1+i%250))
	}
	return eps
}

// Two devices meet only on a relay both use. They find the relays in a different
// order, and not all the same ones.
func TestMembersPickTheSameRelays(t *testing.T) {
	eps := relayEndpoints(40)
	a, b, other := relayPickClient(t, 1), relayPickClient(t, 1), relayPickClient(t, 2)
	shuffled := append([]string(nil), eps...)
	rand.New(rand.NewSource(1)).Shuffle(len(eps), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
	a.learn(eps, false)
	b.learn(shuffled[:10], false)
	b.learn(shuffled[10:], false)
	other.learn(eps, false)
	if !reflect.DeepEqual(a.using(), b.using()) || len(a.using()) != relayClientMaxRelays {
		t.Fatalf("two members of a network use %v and %v", a.using(), b.using())
	}
	if reflect.DeepEqual(a.using(), other.using()) {
		t.Fatal("another network uses the same relays: the choice must depend on the secret group key")
	}
}

// Relays that are gone, or full, make room for others, also several times over,
// and a relay that carries traffic is kept whatever it says.
func TestDeadRelaysAreReplaced(t *testing.T) {
	c := relayPickClient(t, 1)
	eps := relayEndpoints(8)
	c.learn(eps, false)
	alive := c.bestLocked(time.Now(), false)[2].addr // of the first three, only this one answers
	answer := func() {
		c.mu.Lock()
		if st := c.relays[alive.String()]; st != nil {
			c.answeredLocked(st)
		}
		c.mu.Unlock()
	}
	answer()
	seen := map[string]bool{}
	for i := 0; i < 4*relayProbeTries; i++ {
		for _, k := range c.using() {
			seen[k] = true
		}
		c.probe()
	}
	if len(seen) != len(eps) {
		t.Fatalf("tried %d of %d relays", len(seen), len(eps))
	}
	if got := c.using(); len(got) != 1 || got[0] != alive.String() {
		t.Fatalf("holding on to dead relays: %v", got)
	}

	// The regular refresh gives the others another chance, without losing it.
	for i := 0; i < 10; i++ {
		c.sweep()
		answer()
	}
	if c.relays[alive.String()] == nil || len(c.using()) != relayClientMaxRelays {
		t.Fatalf("after the second chances: %v", c.using())
	}

	cc := &relayCircuitClient{id: 7, relay: alive, synth: synthAddrFor(7), lastRx: time.Now()}
	c.circuits[7], c.bySynth[cc.synth.String()] = cc, cc
	c.refused(alive)
	if c.relays[alive.String()] == nil {
		t.Fatal("gave up a relay that carries traffic")
	}
	cc.lastRx = time.Now().Add(-time.Hour)
	c.refused(alive)
	if c.relays[alive.String()] != nil {
		t.Fatal("kept a relay without room for us")
	}
}

// A relay from the config is asked first and never given up, but while it is
// down it does not take the place of one that works.
func TestConfiguredRelayStays(t *testing.T) {
	c := relayPickClient(t, 1)
	c.AddRelay("198.51.100.7:6969")
	c.learn(relayEndpoints(5), false)
	if got := c.using(); len(got) != relayClientMaxRelays || c.relays["198.51.100.7:6969"] == nil {
		t.Fatalf("using %v", got)
	}
	for i := 0; i < relayProbeTries; i++ {
		c.probe()
	}
	c.choose(false)
	if c.relays["198.51.100.7:6969"] == nil {
		t.Fatal("the configured relay was given up")
	}
	// Switched off and on again, it is still known.
	c.SetEnabled(false)
	c.enabled.Store(true)
	c.choose(false)
	if c.relays["198.51.100.7:6969"] == nil {
		t.Fatal("the configured relay was forgotten")
	}
	if relayAddr("10.0.0.1:6969") != nil || relayAddr("not an address") != nil {
		t.Fatal("accepted a relay that cannot be one")
	}
}

// Without a slot the directory is asked again soon, then ever less often.
func TestRelayDirectoryBackoff(t *testing.T) {
	c := relayPickClient(t, 1)
	var got []time.Duration
	for i := 0; i < 6; i++ {
		got = append(got, c.nextDiscover())
	}
	if want := []time.Duration{1, 2, 4, 8, 10, 10}; got[0] != time.Minute*want[0] || got[3] != time.Minute*want[3] || got[5] != time.Minute*want[5] {
		t.Fatalf("waits %v", got)
	}
	c.relays["x"] = &relayPeerState{reserved: true}
	if c.nextDiscover() != relayClientDiscoverEvery || c.misses != 0 {
		t.Fatal("a relay that works must reset it")
	}
}
