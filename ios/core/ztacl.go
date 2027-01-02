package overlaymobile

// ztacl.go enforces zero-trust ACCESS RULES on the data plane. Identical in
// the desktop client and the mobile core (see ztcore.go).
//
// Rules are evaluated by the node RECEIVING a packet, against the sender's
// certificate (tags, address) and its own. Connection tracking lets replies
// to connections this node opened come back without a rule for them: every
// packet this node sends records its flow, and an inbound packet that is the
// reverse of a recorded flow is a reply.

import (
	"encoding/base64"
	"encoding/binary"
	"log"
	"net"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// ztPacket is the part of an IPv4 packet the rules look at.
type ztPacket struct {
	proto    byte
	src, dst [4]byte
	sport    uint16 // TCP/UDP source port; ICMP echo identifier
	dport    uint16 // TCP/UDP destination port
	icmpType byte
	hasPorts bool // false for non-first fragments and truncated headers
}

const (
	ztProtoICMP = 1
	ztProtoTCP  = 6
	ztProtoUDP  = 17
)

func parseZTPacket(pkt []byte) (ztPacket, bool) {
	var p ztPacket
	if len(pkt) < 20 || pkt[0]>>4 != 4 {
		return p, false
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl {
		return p, false
	}
	p.proto = pkt[9]
	copy(p.src[:], pkt[12:16])
	copy(p.dst[:], pkt[16:20])
	fragOff := binary.BigEndian.Uint16(pkt[6:8]) & 0x1fff
	if fragOff != 0 {
		return p, true // a later fragment: no transport header
	}
	l4 := pkt[ihl:]
	switch p.proto {
	case ztProtoTCP, ztProtoUDP:
		if len(l4) >= 4 {
			p.sport = binary.BigEndian.Uint16(l4[0:2])
			p.dport = binary.BigEndian.Uint16(l4[2:4])
			p.hasPorts = true
		}
	case ztProtoICMP:
		if len(l4) >= 8 {
			p.icmpType = l4[0]
			p.sport = binary.BigEndian.Uint16(l4[4:6]) // echo identifier
			p.hasPorts = true
		}
	}
	return p, true
}

// --- connection tracking ----------------------------------------------------

type ztFlowKey struct {
	proto  byte
	remote [4]byte
	rport  uint16 // remote port (ICMP: echo id)
	lport  uint16 // local port (ICMP: 0)
}

type ztFlowTable struct {
	mu      sync.Mutex
	flows   map[ztFlowKey]time.Time
	remotes map[[4]byte]time.Time // any flow to this remote (fragments, ICMP errors)
	swept   time.Time
}

var ztFlows = &ztFlowTable{flows: map[ztFlowKey]time.Time{}, remotes: map[[4]byte]time.Time{}}

const ztMaxFlows = 1 << 16

func (t *ztFlowTable) reset() {
	t.mu.Lock()
	t.flows = map[ztFlowKey]time.Time{}
	t.remotes = map[[4]byte]time.Time{}
	t.mu.Unlock()
}

func ztFlowTTL(proto byte) time.Duration {
	switch proto {
	case ztProtoTCP:
		return 30 * time.Minute
	case ztProtoUDP:
		return 3 * time.Minute
	}
	return 30 * time.Second
}

// ztNoteEgress records the flow of a packet this node is sending. Cheap and a
// no-op unless zero trust is active.
func ztNoteEgress(pkt []byte) {
	if !ztActive() {
		return
	}
	p, ok := parseZTPacket(pkt)
	if !ok {
		return
	}
	now := time.Now()
	exp := now.Add(ztFlowTTL(p.proto))
	t := ztFlows
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.flows) >= ztMaxFlows || now.Sub(t.swept) > time.Minute {
		t.sweepLocked(now)
	}
	t.remotes[p.dst] = exp
	if !p.hasPorts {
		return
	}
	switch p.proto {
	case ztProtoTCP, ztProtoUDP:
		t.flows[ztFlowKey{p.proto, p.dst, p.dport, p.sport}] = exp
	case ztProtoICMP:
		if p.icmpType == 8 { // echo request
			t.flows[ztFlowKey{ztProtoICMP, p.dst, p.sport, 0}] = exp
		}
	}
}

func (t *ztFlowTable) sweepLocked(now time.Time) {
	t.swept = now
	for k, e := range t.flows {
		if now.After(e) {
			delete(t.flows, k)
		}
	}
	for k, e := range t.remotes {
		if now.After(e) {
			delete(t.remotes, k)
		}
	}
	if len(t.flows) >= ztMaxFlows {
		t.flows = map[ztFlowKey]time.Time{} // under a flood, start over rather than grow
	}
}

// isReply reports whether an inbound packet answers a flow this node opened.
func (t *ztFlowTable) isReply(p ztPacket) bool {
	now := time.Now()
	t.mu.Lock()
	defer t.mu.Unlock()
	live := func(e time.Time, ok bool) bool { return ok && now.Before(e) }
	if !p.hasPorts {
		e, ok := t.remotes[p.src]
		return live(e, ok)
	}
	switch p.proto {
	case ztProtoTCP, ztProtoUDP:
		e, ok := t.flows[ztFlowKey{p.proto, p.src, p.sport, p.dport}]
		return live(e, ok)
	case ztProtoICMP:
		switch p.icmpType {
		case 0: // echo reply
			e, ok := t.flows[ztFlowKey{ztProtoICMP, p.src, p.sport, 0}]
			return live(e, ok)
		case 3, 11, 12: // unreachable, time exceeded, parameter problem
			e, ok := t.remotes[p.src]
			return live(e, ok)
		}
	}
	return false
}

// --- rule evaluation --------------------------------------------------------

var (
	ztDropCount   atomic.Uint64
	ztDropLogMu   sync.Mutex
	ztDropLogLast = map[[32]byte]time.Time{}
)

// ztWouldDropEvery is how often a peer is reported that will be blocked once the
// move period is over.
const ztWouldDropEvery = time.Hour

// ztNoteDrop counts a refused packet and logs it at most once a minute per
// peer. In the move period it only logs, once an hour.
func ztNoteDrop(peer [32]byte, why string, p ztPacket) {
	every := ztWouldDropEvery
	if ztActive() {
		ztDropCount.Add(1)
		every = time.Minute
	}
	ztDropLogMu.Lock()
	last, seen := ztDropLogLast[peer]
	fresh := !seen || time.Since(last) > every
	if fresh {
		if len(ztDropLogLast) > 4096 {
			ztDropLogLast = map[[32]byte]time.Time{}
		}
		ztDropLogLast[peer] = time.Now()
	}
	ztDropLogMu.Unlock()
	if !fresh {
		return
	}
	verb := "DROP"
	if !ztActive() {
		verb = "would drop"
		ztNoteTrial(peer, why)
	}
	log.Printf("[zt] %s %s from %s (%s -> %s proto %d port %d): %s",
		verb, "packet", peerKeyFingerprint(peer[:]), net.IP(p.src[:]), net.IP(p.dst[:]), p.proto, p.dport, why)
}

// selMatches reports whether a rule selector matches a node.
func selMatches(sel string, ip [4]byte, tags map[string]bool) bool {
	switch {
	case sel == "*":
		return true
	case len(sel) > 4 && sel[:4] == "tag:":
		return tags[sel[4:]]
	case len(sel) > 3 && sel[:3] == "ip:":
		return net.IP(ip[:]).String() == sel[3:]
	}
	return false
}

func (r ztRule) matchesTraffic(p ztPacket) bool {
	switch r.Proto {
	case "*":
	case "tcp":
		if p.proto != ztProtoTCP {
			return false
		}
	case "udp":
		if p.proto != ztProtoUDP {
			return false
		}
	case "icmp":
		if p.proto != ztProtoICMP {
			return false
		}
	}
	if r.ports == nil || p.proto == ztProtoICMP {
		return true
	}
	if !p.hasPorts || (p.proto != ztProtoTCP && p.proto != ztProtoUDP) {
		return false
	}
	for _, pr := range r.ports {
		if p.dport >= pr.lo && p.dport <= pr.hi {
			return true
		}
	}
	return false
}

// ztRulesAllow evaluates the ACL. toInternet selects "internet" rules (exit
// forwarding) instead of node-to-node rules.
func ztRulesAllow(peer [32]byte, p ztPacket, toInternet bool) bool {
	zt.mu.RLock()
	acl := zt.acl
	zt.mu.RUnlock()
	if acl == nil {
		return true // no rules published: every certified device may talk
	}
	from, _ := ztCertFor(peer)
	self, _ := ztCertFor(gKP.pub)
	var fromIP, selfIP [4]byte
	if ip := net.ParseIP(from.rec.OverlayIP).To4(); ip != nil {
		copy(fromIP[:], ip)
	}
	if ip := net.ParseIP(self.rec.OverlayIP).To4(); ip != nil {
		copy(selfIP[:], ip)
	}
	for _, r := range acl.rules {
		if !selMatches(r.From, fromIP, from.tags) {
			continue
		}
		if toInternet {
			if r.To != "internet" {
				continue
			}
		} else if r.To == "internet" || !selMatches(r.To, selfIP, self.tags) {
			continue
		}
		if r.matchesTraffic(p) {
			return true
		}
	}
	return false
}

// ztIngressAllowed decides whether a packet from peer, addressed to this node,
// may be delivered to the OS. Call after admission and source checks.
func ztIngressAllowed(peer [32]byte, pkt []byte) bool {
	p, ok := parseZTPacket(pkt)
	if !ok {
		return !ztActive()
	}
	if ztFlows.isReply(p) {
		return true
	}
	src := net.IP(p.src[:]).String()
	if !inOverlaySubnet(src) {
		// Internet-sourced: only ever a reply through our exit. With rules
		// published, an exit may not open connections into this device.
		zt.mu.RLock()
		haveACL := zt.acl != nil
		zt.mu.RUnlock()
		if haveACL {
			ztNoteDrop(peer, "internet traffic that is not a reply", p)
			return !ztActive()
		}
		return true
	}
	if ztRulesAllow(peer, p, false) {
		return true
	}
	ztNoteDrop(peer, "no access rule allows it", p)
	return !ztActive()
}

// ztExitForwardAllowed decides whether this node, as an exit, may forward a
// peer's internet-bound packet: its own certificate must allow exit duty and,
// with rules published, an "internet" rule must allow the peer.
func ztExitForwardAllowed(peer [32]byte, pkt []byte) bool {
	p, ok := parseZTPacket(pkt)
	if !ok {
		return !ztActive()
	}
	if !ztMayExit(gKP.pub) {
		ztNoteDrop(peer, "this node's certificate does not allow exit duty", p)
		return !ztActive()
	}
	if ztRulesAllow(peer, p, true) {
		return true
	}
	ztNoteDrop(peer, "no access rule allows it internet access", p)
	return !ztActive()
}

// ztNoteUncertified logs, once an hour per peer, that a peer admitted today
// would be refused once zero trust is enforced (it has no valid certificate).
func ztNoteUncertified(peer [32]byte, where string) {
	ztNoteTrial(peer, ztNoCertificate)
	ztDropLogMu.Lock()
	k := peer
	k[0] ^= 0xff // separate rate-limit slot from packet drops
	last, seen := ztDropLogLast[k]
	fresh := !seen || time.Since(last) > ztWouldDropEvery
	if fresh {
		ztDropLogLast[k] = time.Now()
	}
	ztDropLogMu.Unlock()
	if fresh {
		log.Printf("[zt] would drop %s from %s once zero trust is enforced: it has no valid device certificate", where, peerKeyFingerprint(peer[:]))
	}
}

// --- the trial ----------------------------------------------------------------
//
// In the move period (ztmove.go) nodes let everything through and note here what
// they would have blocked, so a person can put it right before it matters
// (GET /api/zt, "trial").

type ztTrialNote struct {
	PubKey string `json:"pubkey"`
	Why    string `json:"why"`
	Last   int64  `json:"last"`
}

const (
	ztTrialMax      = 512
	ztNoCertificate = "it has no valid device certificate"
)

var (
	ztTrialMu sync.Mutex
	ztTrial   = map[[32]byte]ztTrialNote{}
)

// ztNoteTrial records why a peer's traffic would be blocked. Outside a trial it
// does nothing.
func ztNoteTrial(peer [32]byte, why string) {
	if !ztWarnOnly() {
		return
	}
	now := time.Now().Unix()
	ztTrialMu.Lock()
	defer ztTrialMu.Unlock()
	if n, seen := ztTrial[peer]; (seen && n.Why == why && n.Last == now) || (!seen && len(ztTrial) >= ztTrialMax) {
		return
	}
	ztTrial[peer] = ztTrialNote{PubKey: base64.StdEncoding.EncodeToString(peer[:]), Why: why, Last: now}
}

// ztTrialNotes lists what is still wrong: a peer certified since then, for the
// address and duty it uses, stops being noted and drops out within minutes.
func ztTrialNotes() []ztTrialNote {
	out := []ztTrialNote{}
	if !ztWarnOnly() {
		return out
	}
	cutoff := time.Now().Add(-10 * time.Minute).Unix()
	ztTrialMu.Lock()
	defer ztTrialMu.Unlock()
	for pub, n := range ztTrial {
		if n.Last < cutoff || (n.Why == ztNoCertificate && ztCertValid(pub)) {
			delete(ztTrial, pub)
			continue
		}
		out = append(out, n)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PubKey < out[j].PubKey })
	return out
}

func ztTrialReset() {
	ztTrialMu.Lock()
	ztTrial = map[[32]byte]ztTrialNote{}
	ztTrialMu.Unlock()
}
