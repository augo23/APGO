package overlaymobile

// relaypick.go decides WHICH public relays this node holds a slot on. It is kept
// IDENTICAL (apart from the package line) between the desktop client and the
// mobile core.
//
// Two members of a network meet only on a relay that both of them use, and
// relays are strangers' machines that come and go. So:
//
//   - Every member ranks the relays it knows in the same order, by a hash over
//     the network's secret group key and the relay's address, and uses the
//     first few. Members who found the same relays pick the same ones. Without
//     the group key nobody can tell the order, so a relay cannot put itself in
//     front for a network.
//   - A relay that does not answer, or refuses, makes room for the next one. It
//     gets another chance later.
//   - Relays named in the config are always asked as well.

import (
	"bytes"
	"crypto/sha256"
	"log"
	"net"
	"sort"
	"time"
)

const (
	// relayMaxCands bounds the relays remembered from the public directory.
	relayMaxCands = 200
	// relayProbeEvery and relayProbeTries: a new relay is asked this often and
	// this many times before the next one gets its place.
	relayProbeEvery = 5 * time.Second
	relayProbeTries = 3
	// How long a relay that did not answer, or had no room, goes to the back.
	relayFailSilent = 30 * time.Minute
	relayFailDenied = 10 * time.Minute
)

// relayCand is a relay this node knows of.
type relayCand struct {
	addr      *net.UDPAddr
	rank      [32]byte
	fixed     bool // named in the config
	failUntil time.Time
}

// learn adds relays found in the public directory, or (fixed) named in the
// config, and asks for slots on the best ones.
func (c *relayClientState) learn(eps []string, fixed bool) {
	added := 0
	c.mu.Lock()
	if c.cands == nil {
		c.cands = map[string]*relayCand{}
	}
	now := time.Now()
	for _, ep := range eps {
		addr := relayAddr(ep)
		if addr == nil {
			continue
		}
		k := addr.String()
		if cd := c.cands[k]; cd != nil {
			cd.fixed = cd.fixed || fixed
			continue
		}
		if len(c.cands) >= relayMaxCands && !fixed {
			for old, cd := range c.cands {
				if !cd.fixed && now.Before(cd.failUntil) && c.relays[old] == nil {
					delete(c.cands, old)
					break
				}
			}
			if len(c.cands) >= relayMaxCands {
				break
			}
		}
		c.cands[k] = &relayCand{addr: addr, fixed: fixed,
			rank: sha256.Sum256(append(append([]byte("apgo-relay-pick"), c.group[:]...), k...))}
		added++
	}
	c.mu.Unlock()
	if added > 0 && !fixed {
		log.Printf("[relay] found %d new public relay(s)", added)
	}
	c.choose(false)
}

// bestLocked is the relays this node should hold slots on: the configured ones,
// and the first few others. Relays that failed lately come only with retry, and
// then last. Caller holds c.mu.
func (c *relayClientState) bestLocked(now time.Time, retry bool) []*relayCand {
	var fixed, rest []*relayCand
	room := relayClientMaxRelays
	for k, cd := range c.cands {
		failed := now.Before(cd.failUntil)
		switch {
		case cd.fixed:
			if fixed = append(fixed, cd); !failed {
				room--
			}
		case !failed || retry || c.relays[k] != nil:
			rest = append(rest, cd)
		}
	}
	sort.Slice(rest, func(i, j int) bool {
		if a, b := now.Before(rest[i].failUntil), now.Before(rest[j].failUntil); a != b {
			return b
		}
		return bytes.Compare(rest[i].rank[:], rest[j].rank[:]) < 0
	})
	return append(fixed, rest[:max(0, min(room, len(rest)))]...)
}

// choose asks for slots on the relays this node should use, and gives up the
// others. One that still carries traffic stays until it is idle.
func (c *relayClientState) choose(retry bool) {
	if !c.enabled.Load() {
		return
	}
	now := time.Now()
	c.mu.Lock()
	keep := map[string]bool{}
	for _, cc := range c.circuits {
		if now.Sub(cc.lastRx) < relayClientCircuitIdle {
			keep[cc.relay.String()] = true
		}
	}
	var ask, gone []*net.UDPAddr
	for _, cd := range c.bestLocked(now, retry) {
		k := cd.addr.String()
		keep[k] = true
		if c.relays[k] == nil {
			c.relays[k] = &relayPeerState{addr: cd.addr, tries: 1}
			ask = append(ask, cd.addr)
		}
	}
	for k := range c.relays {
		if keep[k] {
			continue
		}
		delete(c.relays, k)
		for id, cc := range c.circuits {
			if cc.relay.String() == k {
				delete(c.circuits, id)
				delete(c.bySynth, cc.synth.String())
				gone = append(gone, cc.synth)
			}
		}
	}
	c.mu.Unlock()
	for _, synth := range gone {
		if GlobalSessions != nil {
			GlobalSessions.Evict(synth)
		}
	}
	for _, a := range ask {
		c.send(a, relayReserve, c.group[:])
	}
	if len(ask) > 0 {
		c.probeSoon()
	}
}

func (c *relayClientState) probeSoon() {
	if c.probing.CompareAndSwap(false, true) {
		time.AfterFunc(relayProbeEvery, func() {
			c.probing.Store(false)
			c.probe()
		})
	}
}

// probe asks new relays that have not answered again, and replaces the ones that
// never do. After that the regular refresh is enough (sweep).
func (c *relayClientState) probe() {
	if !c.enabled.Load() || gRelayClient != c || !relayMayProbe() {
		return
	}
	var ask []*net.UDPAddr
	now := time.Now()
	c.mu.Lock()
	failed := false
	for k, st := range c.relays {
		if st.reserved || st.tries == 0 {
			continue // it answered
		}
		if cd := c.cands[k]; cd != nil && now.Before(cd.failUntil) {
			continue // a second chance: the regular refresh asks it
		}
		if st.tries >= relayProbeTries {
			c.failLocked(k, now.Add(relayFailSilent))
			failed = true
			continue
		}
		st.tries++
		ask = append(ask, st.addr)
	}
	c.mu.Unlock()
	for _, a := range ask {
		c.send(a, relayReserve, c.group[:])
	}
	if failed {
		c.choose(false)
	}
	if len(ask) > 0 {
		c.probeSoon()
	}
}

// failLocked puts a relay at the back. Its place is free, unless it is a
// configured one. Caller holds c.mu.
func (c *relayClientState) failLocked(k string, until time.Time) {
	cd := c.cands[k]
	if cd == nil {
		delete(c.relays, k)
		return
	}
	cd.failUntil = until
	if !cd.fixed {
		delete(c.relays, k)
	}
}

// refused handles a relay without room for us. One that carries traffic for us
// only had no room for more.
func (c *relayClientState) refused(relay *net.UDPAddr) {
	now := time.Now()
	c.mu.Lock()
	for _, cc := range c.circuits {
		if cc.relay.String() == relay.String() && now.Sub(cc.lastRx) < relayClientCircuitIdle {
			c.mu.Unlock()
			return
		}
	}
	c.failLocked(relay.String(), now.Add(relayFailDenied))
	c.mu.Unlock()
	c.choose(false)
}

// sweep replaces relays that stopped answering. It runs before each refresh,
// which asks every relay in use once.
func (c *relayClientState) sweep() {
	now := time.Now()
	c.mu.Lock()
	for k, st := range c.relays {
		if st.tries >= relayProbeTries {
			c.failLocked(k, now.Add(relayFailSilent))
		}
		st.tries++
	}
	c.mu.Unlock()
	c.choose(true)
	c.segHelloAll()
}

// answered notes that a relay holds a slot for us.
func (c *relayClientState) answeredLocked(st *relayPeerState) {
	st.reserved, st.lastReserve, st.denied, st.tries = true, time.Now(), 0, 0
	if cd := c.cands[st.addr.String()]; cd != nil {
		cd.failUntil = time.Time{}
	}
}

// nextDiscover is how long until the directory is asked again: soon while no
// relay has a slot for us, later the longer that lasts.
func (c *relayClientState) nextDiscover() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, st := range c.relays {
		if st.reserved {
			c.misses = 0
			return relayClientDiscoverEvery
		}
	}
	c.misses = min(c.misses+1, 5)
	return min(time.Minute<<(c.misses-1), relayClientDiscoverEvery)
}
