package main

// control.go implements a small local admin API served over a unix-domain
// socket on a shared volume. The separate overlay-admin container connects to
// it to list live sessions and revoke (kick) a peer. Nothing here is exposed
// on the network — access is gated by filesystem permissions on the socket.

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// overlayCIDR is this node's overlay subnet (e.g. "10.22.55.0/24"), set in
// main(). The control server uses it to derive a peer's stable overlay IP from
// that peer's static public key when no announced mapping is known yet.
var overlayCIDR string

// gNetworkName / gPSKString hold the join details (set in main())
// so the admin panel can build a "join QR" over the local control socket. The
// PSK is only exposed on the localhost/unix control socket, gated by the admin
// login on the dashboard side.
var (
	gNetworkName string
	gPSKString   string
	// gCipherName is the canonical transport-cipher name ("chacha"/"aesgcm"),
	// included in join info so a scanned QR configures matching crypto — a
	// cipher mismatch fails every handshake with only a silent MAC error.
	gCipherName string
)

// nodeStartTime marks process start, for uptime reporting.
var nodeStartTime = time.Now()

// --- revocation list ------------------------------------------------------

const defaultRevocationTTL = 30 * time.Minute

// revocationList holds peer static public keys an operator has kicked via the
// admin dashboard. Entries expire after ttl, so a revoke is a temporary ban (a
// live "kick"), not permanent membership removal. In-memory only: it resets on
// restart. Permanent, cryptographic membership control is the separate
// authorized-keys feature.
type revocationList struct {
	mu  sync.Mutex
	m   map[[32]byte]time.Time
	ttl time.Duration
}

func newRevocationList(ttl time.Duration) *revocationList {
	return &revocationList{m: map[[32]byte]time.Time{}, ttl: ttl}
}

func (r *revocationList) revoke(pub [32]byte) {
	if pub == ([32]byte{}) {
		return
	}
	r.mu.Lock()
	r.m[pub] = time.Now().Add(r.ttl)
	r.mu.Unlock()
}

func (r *revocationList) isRevoked(pub [32]byte) bool {
	if pub == ([32]byte{}) {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	exp, ok := r.m[pub]
	if !ok {
		return false
	}
	if time.Now().After(exp) {
		delete(r.m, pub)
		return false
	}
	return true
}

func revocationTTLFromEnv() time.Duration {
	if v := os.Getenv("REVOCATION_TTL_SECONDS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return time.Duration(n) * time.Second
		}
	}
	return defaultRevocationTTL
}

var revoked = newRevocationList(revocationTTLFromEnv())

// --- session listing / revocation ----------------------------------------

// SessionInfo is the JSON view of one live session, served to the admin UI.
type SessionInfo struct {
	Remote      string `json:"remote"`       // peer UDP endpoint (ip:port) — stable table key
	OverlayIP   string `json:"overlay_ip"`   // announced or key-derived overlay address
	Name        string `json:"name"`         // friendly name the peer advertises, if any
	KeyFP       string `json:"key_fp"`       // short fingerprint of the peer static key
	Code        string `json:"code"`         // longer one, for comparing before an approval (peerKeyCode)
	PubKey      string `json:"pubkey"`       // base64 peer static key
	Role        string `json:"role"`         // "initiator" or "responder"
	Approved    bool   `json:"approved"`     // admission control: peer is admin-approved
	PostQuantum bool   `json:"post_quantum"` // peer's advertised live PQ state
	Established bool   `json:"established"`
	Exit        bool   `json:"exit"`        // peer advertises as an internet exit node
	ExitFailed  bool   `json:"exit_failed"` // peer WANTS to be an exit but its NAT setup failed (gossiped)
	V6          bool   `json:"v6"`          // peer has a globally routable IPv6 transport address (gossiped)
	// IPDerived: the overlay IP shown is a GUESS derived from the peer's
	// public key, because the peer has not announced one and no admin
	// provision exists. It is what that peer WOULD get by default, but it is
	// not confirmed — and presenting a guess identically to a known address
	// is how a peer ends up "showing the wrong IP" in the UI.
	IPDerived  bool   `json:"ip_derived"`
	ActiveExit bool   `json:"active_exit"` // the exit THIS device currently egresses through
	Relayed    bool   `json:"relayed"`     // reachable only via a relay (no direct session)
	Via        string `json:"via"`         // relayed rows: the relaying node (overlay IP or endpoint)
	// Path is what packets to this peer ACTUALLY do, as opposed to Established,
	// which only says a handshake completed once. The two diverge constantly:
	// a peer can hold a perfectly good established session while the routing
	// table sends its traffic through a relay (ip_learning rules 2/3, when the
	// direct route stops being live) or over the router's hairpin instead of
	// the LAN wire (rule 4). Both reported established=true, relayed=false.
	//
	// One of: "lan", "direct", "wan", "relay", "unknown".
	Path string `json:"path"`
	// RouteRTTMs is the measured round trip over the route shown (Remote),
	// when this peer has several routes (routeprobe.go); 0 = not measured.
	RouteRTTMs int64 `json:"route_rtt_ms,omitempty"`
	// Routes is how many established routes this peer has (1 when omitted).
	Routes       int   `json:"routes,omitempty"`
	SinceUnix    int64 `json:"since_unix"`     // when the session was created
	LastSeenUnix int64 `json:"last_seen_unix"` // last inbound activity
	// Asleep: a phone that nobody is using. It said it would be silent and is
	// back with its next packet, so an old LastSeenUnix is normal (quietpeer.go).
	Asleep bool `json:"asleep,omitempty"`
	// ApprovedAt is when an admin signed this device's approval (0 = none). Under
	// zero trust Approved means "has a valid certificate", and this tells an
	// approved device still waiting for one from a stranger.
	ApprovedAt int64 `json:"approved_at,omitempty"`
	// ClaimedName is what a device that is not admitted calls itself: unproven,
	// shown beside its request to join.
	ClaimedName string `json:"claimed_name,omitempty"`

	// Traffic is the per-peer byte accounting (peerstats.go): lifetime totals
	// and the current smoothed rate in each direction. Present on every row
	// that has a static key, including relayed ones — a relayed peer's bytes
	// are real bytes and belong in the total, even though they crossed
	// somebody else's link to get here.
	Traffic peerTraffic `json:"traffic"`
}

// pathLabel classifies how traffic to overlayIP currently leaves this device.
// addr is the peer's own session endpoint (nil for relay-only rows).
//
// It reads the SAME table the send path reads (ipLearning.Lookup(dst) decides
// where the packet goes), so this cannot drift from reality the way a flag
// derived from session state does.
func pathLabel(overlayIP string, addr *net.UDPAddr) string {
	// GlobalSessions is checked too: GetByAddr guards a nil ADDRESS but not a
	// nil receiver.
	if overlayIP == "" || ipLearning == nil || GlobalSessions == nil {
		return "unknown"
	}
	hop := ipLearning.Lookup(overlayIP)
	if hop == nil {
		// No learned route: the TUN egress path floods these to every peer
		// until something comes back.
		return "unknown"
	}
	// Next hop is somebody else's endpoint: this peer is being relayed for,
	// whatever its own session says.
	if addr == nil || !sameUDPAddr(hop, addr) {
		if s := GlobalSessions.GetByAddr(hop); s.Established() && peerOverlayIPByPub(s.peerStatic) != overlayIP {
			return "relay"
		}
	}
	switch routeClass(hop) {
	case routeClassLAN:
		return "lan"
	case routeClassPrivate:
		return "direct"
	case routeClassGlobalV6:
		// End-to-end IPv6: no NAT on either side. Worth its own badge — it is
		// the difference between a path that survives a router reboot and one
		// that depends on a translation entry this node does not control.
		return "ipv6"
	default:
		return "wan"
	}
}

// RevocationInfo is the JSON view of one admin-signed revocation, for the
// dashboard's "revoked peers" list.
type RevocationInfo struct {
	PubKey    string `json:"pubkey"`
	KeyFP     string `json:"key_fp"`
	OverlayIP string `json:"overlay_ip"`
	Name      string `json:"name"`
	Action    string `json:"action"`
	Seq       int64  `json:"seq"`
	Ts        int64  `json:"ts"`
	Signed    bool   `json:"signed"`
}

// resolvePeerIP returns the best-known overlay IP for a peer key: its announced
// IP, then an admin-assigned (provisioned) address, then the key-derived IP.
func resolvePeerIP(pub [32]byte) string {
	if ip := peerOverlayIPByPub(pub); ip != "" {
		return ip
	}
	if rec, ok := provisions.get(pub); ok && rec.Address != "" {
		return stripMask(normalizeOverlayAddr(rec.Address))
	}
	// Gossiped self-entry beats key derivation: it is what the node actually
	// uses, whereas a derived address is only what it WOULD default to.
	if ip := rosterIPByKey(pub); ip != "" {
		return ip
	}
	if overlayCIDR != "" {
		if d, err := deriveOverlayIP(overlayCIDR, pub); err == nil {
			return stripMask(d)
		}
	}
	return ""
}

// syncAdminStateTo pushes the full admin/network state to a single peer that
// just connected: the admin-key seed + sealed blob, all signed records
// (revocations, approvals, provisions), our friendly name, and the current
// network config + policy. This is the primary delivery path — the keepalive
// loop only re-floods this set on a slow (~5 min) safety cadence, so a fresh or
// reconnecting peer converges instantly without steady per-tick bandwidth.
// mayReceiveAdminSecrets reports whether a peer may be sent a rotated network
// config: it is admitted, or this node isn't blocking anyone yet (same rule as
// the data plane).
func mayReceiveAdminSecrets(pub [32]byte) bool {
	return admitted(pub) || !admissionEnforced()
}

// sendToAdmittedPeers sends frame to every established session whose peer is
// admitted (approved, or admission control is off). Used for material an
// unapproved device must not receive: the sealed admin key and rotated
// network configs.
func sendToAdmittedPeers(frame []byte) {
	if GlobalSessions != nil {
		sendToAdmitted(GlobalSessions.EstablishedAddrs(), frame)
	}
}

func sendToAdmitted(targets peerAddrs, frame []byte) {
	if frame == nil || GlobalSessions == nil || GlobalConn == nil {
		return
	}
	for _, addr := range targets {
		if s := GlobalSessions.GetByAddr(addr); s != nil && s.Established() && mayReceiveAdminSecrets(s.peerStatic) {
			_ = sendPacket(GlobalConn, addr, s, frame)
		}
	}
}

// greetUncertifiedPeer answers a newly connected device that zero trust does not
// admit yet with the two things it needs to become a member: the public admin
// key, which it checks against its pin or shows for confirmation, and its own
// certificate records. Without this it would wait up to a minute for the slow
// gossip. The replies are bigger than the frame that asks for them, so a
// device gets them at most every 10 seconds.
func greetUncertifiedPeer(raddr *net.UDPAddr, s *session) {
	now := time.Now().Unix()
	last := s.greetedAt.Load()
	if now-last < 10 || !s.greetedAt.CompareAndSwap(last, now) || GlobalConn == nil || !s.Established() {
		return
	}
	peer := s.peerStatic
	for _, f := range append([][]byte{buildAdminSeed()}, ztFramesFor(&peer)...) {
		if f != nil {
			_ = sendPacket(GlobalConn, raddr, s, f)
		}
	}
}

func syncAdminStateTo(raddr *net.UDPAddr) {
	if GlobalSessions == nil || GlobalConn == nil {
		return
	}
	s := GlobalSessions.GetByAddr(raddr)
	if s == nil || !s.Established() {
		return
	}
	send := func(f []byte) {
		if f != nil && ztMayTell(f, s.peerStatic) {
			recordPushed(s.peerStatic, f) // no need to repeat it soon (recordsync.go)
			_ = sendPacket(GlobalConn, raddr, s, f)
		}
	}
	// The admin PUBLIC key is public; everyone may have it. The rotated network
	// config goes only to ADMITTED peers: a rotation must actually shut
	// unapproved devices out (netconfig.go).
	peerAdmitted := mayReceiveAdminSecrets(s.peerStatic)
	send(buildPathReport(raddr)) // is there a machine in between? (forwarder.go)
	send(buildAdminSeed())
	// Zero-trust records first: delegations must arrive before the records
	// their delegates signed, and a new device needs its certificate before
	// an enforcing peer will carry anything else for it.
	peerKey := s.peerStatic
	for _, f := range ztFramesFor(&peerKey) {
		send(f)
	}
	send(buildNameAnnounce())
	// Our live post-quantum state. This belongs in the on-connect sync and
	// was missing from it: the keepalive loop only re-sends it on the ~minute
	// "heavy" tick, so a new session showed no PQ shield for up to a minute —
	// and a session that gets torn down and re-handshaken more often than
	// that (key desync, a roaming phone) showed one NEVER, even with the PQ
	// layer demonstrably up in the log.
	send(buildPQStatus())
	for _, e := range revocations.list() {
		if e.Signed && e.Rec != nil {
			send(buildRevocationFrame(*e.Rec))
		}
	}
	for _, e := range approvals.list() {
		if e.Rec != nil {
			send(buildApprovalFrame(*e.Rec))
		}
	}
	for _, rec := range provisions.list() {
		send(buildProvisionFrame(rec))
	}
	// Where copies of our service run, so a new peer can use them at once
	// instead of after the next keepalive (replicas.go).
	send(buildReplicaAnnounce())
	if nc, ok := persistedNetConfig(); ok && peerAdmitted {
		send(buildNetConfigFrame(nc))
	}
	policyMu.Lock()
	pols := make([]SignedPolicy, 0, len(nodePolicies))
	for _, p := range nodePolicies {
		pols = append(pols, p)
	}
	policyMu.Unlock()
	for _, p := range pols {
		send(buildPolicyFrame(p))
	}
}

// adminSourceLabel describes the peer that sent an admin-key frame, for logs:
// its UDP endpoint plus (if known) its overlay IP and key fingerprint, so you can
// track down which node is seeding a stray admin key.
func adminSourceLabel(raddr *net.UDPAddr) string {
	label := raddr.String()
	if s := GlobalSessions.GetByAddr(raddr); s != nil {
		var zero [32]byte
		if s.peerStatic != zero {
			extra := "key " + peerKeyFingerprint(s.peerStatic[:])
			if ip := resolvePeerIP(s.peerStatic); ip != "" {
				extra = "overlay " + ip + ", " + extra
			}
			if n := resolvePeerName(s.peerStatic); n != "" {
				extra = "\"" + n + "\", " + extra
			}
			label += " (" + extra + ")"
		}
	}
	return label
}

// resolvePeerName returns the best-known friendly name for a peer key.
func resolvePeerName(pub [32]byte) string {
	if n := peerNameByPub(pub); n != "" {
		return n
	}
	if rec, ok := provisions.get(pub); ok && rec.Name != "" {
		return rec.Name
	}
	return ztAdmittedName(pub)
}

// peerKeyCode is the device code: 80 bits of the hash peerKeyFingerprint takes
// 48 from, in groups of four. The fingerprint labels rows; it is too short to
// decide by, because a key that shares 48 bits with somebody else's can be
// searched for. The code starts with the fingerprint, so a device that shows
// only that can still be compared.
func peerKeyCode(pub []byte) string {
	h := sha256.Sum256(pub)
	s := hex.EncodeToString(h[:10])
	groups := make([]string, 0, 5)
	for ; len(s) > 0; s = s[4:] {
		groups = append(groups, s[:4])
	}
	return strings.Join(groups, "-")
}

func peerKeyFingerprint(pub []byte) string {
	h := sha256.Sum256(pub)
	return hex.EncodeToString(h[:6])
}

// publicIPOnly returns just the host part of the STUN reflexive endpoint
// ("203.0.113.7" from "203.0.113.7:6969"), or "" when unknown.
func publicIPOnly() string {
	ep := currentPublicEndpoint()
	if ep == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(ep); err == nil {
		return host
	}
	return ep
}

func stripMask(cidr string) string {
	if i := strings.IndexByte(cidr, '/'); i >= 0 {
		return cidr[:i]
	}
	return cidr
}

// Snapshot returns a point-in-time view of all sessions for the admin UI. All
// session fields are read under the table lock; the overlay-IP resolution
// (which takes other locks) is done afterward on copied data.
func (t *SessionTable) Snapshot() []SessionInfo {
	type raw struct {
		info   SessionInfo
		addr   *net.UDPAddr
		key    [32]byte
		routed bool // an overlay IP routes here: this route carries traffic
	}

	t.mu.RLock()
	raws := make([]raw, 0, len(t.byAddr))
	for k, s := range t.byAddr {
		info := SessionInfo{
			Remote:       k,
			Established:  s.established,
			SinceUnix:    s.createdAt.Unix(),
			LastSeenUnix: s.lastSeen.Unix(),
			Asleep:       s.held(),
			Role:         "responder",
		}
		if s.initiator {
			info.Role = "initiator"
		}
		if s.peerStatic != ([32]byte{}) {
			info.PubKey = base64.StdEncoding.EncodeToString(s.peerStatic[:])
			info.KeyFP = peerKeyFingerprint(s.peerStatic[:])
		}
		raws = append(raws, raw{info: info, addr: s.addr, key: s.peerStatic})
	}
	t.mu.RUnlock()
	routes := map[[32]byte]int{}
	for i := range raws {
		raws[i].routed = ipLearning.RoutesVia(raws[i].addr)
		if raws[i].key != ([32]byte{}) && raws[i].info.Established {
			routes[raws[i].key]++
		}
	}

	// Collapse same-key entries: multiple sessions to one device are ROUTES
	// (LAN primary + WAN standby kept warm for roaming failover) — one
	// device, one row. Show only the primary: established beats not, a LAN
	// address beats a WAN one, then the most recently seen. The hidden
	// backup keeps working underneath; it simply isn't listed twice.
	best := map[[32]byte]int{}
	for i := range raws {
		if raws[i].key == ([32]byte{}) {
			continue
		}
		j, ok := best[raws[i].key]
		if !ok {
			best[raws[i].key] = i
			continue
		}
		a, b := raws[i], raws[j]
		better := false
		switch {
		case a.info.Established != b.info.Established:
			better = a.info.Established
		case a.routed != b.routed:
			// The route traffic actually takes (ip_learning, routeprobe.go).
			better = a.routed
		case routeClass(a.addr) != routeClass(b.addr):
			// Ranked by route class rather than a plain private/public test,
			// so the row shown for a device is its LAN session if it has one,
			// then its IPv6 session, and only then a NAT'd IPv4 one — the same
			// order ip_learning uses to pick the route that carries traffic.
			// With the old two-way test a v6 and a v4 session were
			// indistinguishable and the displayed "primary" could be the v4
			// one while data actually flowed over v6.
			better = routeClass(a.addr) > routeClass(b.addr)
		default:
			better = a.info.LastSeenUnix > b.info.LastSeenUnix
		}
		if better {
			best[raws[i].key] = i
		}
	}
	primary := make([]raw, 0, len(raws))
	for i := range raws {
		if raws[i].key != ([32]byte{}) && best[raws[i].key] != i {
			continue // hidden backup route
		}
		primary = append(primary, raws[i])
	}
	raws = primary

	out := make([]SessionInfo, 0, len(raws))
	for _, r := range raws {
		info := r.info
		if n := routes[r.key]; n > 1 {
			info.Routes = n
			info.RouteRTTMs = t.routeRTTFor(r.addr).Milliseconds()
		}
		// Prefer the peer's own announced overlay IP (authoritative, updates on
		// re-address); then the routing table; then an ADMIN-ASSIGNED address
		// from a provision (for peers whose keepalives haven't reached us yet but
		// whose signed provision has — we knew the name from it but were showing
		// a key-derived IP); then the key-derived fallback.
		ip := peerOverlayIPByPub(r.key)
		if ip == "" {
			ip = ipLearning.OverlayIPFor(r.addr)
		}
		if ip == "" {
			if rec, ok := provisions.get(r.key); ok && rec.Address != "" {
				ip = stripMask(normalizeOverlayAddr(rec.Address))
				if ip != "" && r.addr != nil {
					ipLearning.Learn(ip, r.addr) // so traffic to the assigned IP routes to this peer
				}
			}
		}
		// The ROSTER, before guessing. Each node publishes its own configured
		// address in its roster self-entry, so this resolves nodes whose IP
		// comes from config (OVERLAY_ADDRESS) rather than an admin provision —
		// including a peer whose keepalive announce has not arrived yet.
		// Without this step such a peer was shown at a DERIVED address that
		// nothing on the network answers on, while the real one (reachable,
		// pingable) was discarded by de-duplication.
		if ip == "" {
			ip = rosterIPByKey(r.key)
		}
		derived := false
		if ip == "" && overlayCIDR != "" && r.key != ([32]byte{}) {
			if d, err := deriveOverlayIP(overlayCIDR, r.key); err == nil {
				ip = stripMask(d)
				derived = true // a guess, not an announced address
			}
		}
		info.OverlayIP = ip
		info.IPDerived = derived
		info.Path = pathLabel(ip, r.addr)
		info.Name = peerNameByPub(r.key)
		info.Approved = admitted(r.key)
		// PQ has REDUNDANT paths to the UI, exactly like the exit badge below.
		// peerPQByPub is what the peer ADVERTISED, which needs its 'p' frame to
		// have arrived and survived. pqReady is what we KNOW: the ML-KEM layer
		// with this peer is up on our side, so the session is post-quantum
		// protected whatever the gossip says. Either one lights the shield, so a
		// single lost frame can no longer hide it.
		info.PostQuantum = peerPQByPub(r.key) || pqReady(r.key)
		info.Exit, info.ActiveExit = exitStatusFor(r.key)
		// Merge the gossiped roster view into the direct row. Exit capability
		// deliberately has REDUNDANT paths to the UI: the peer's own 'E'
		// announce over this session, its self-report in its roster, and
		// every OTHER node's roster view of it. Any one of them lights the
		// green E — so one flaky link can't hide the only exit on the mesh.
		// (exitStatusFor stays authoritative for ACTIVE exit selection; the
		// roster only widens what is DISPLAYED.) A failed exit never
		// announces at all, so its failure flag can ONLY come from gossip.
		if rv, ok := rosterLookup(ip); ok {
			info.Exit = info.Exit || rv.Exit
			info.ExitFailed = rv.ExitErr
			info.V6 = rv.V6
		}
		out = append(out, info)
	}

	// RELAY-ONLY peers. The list above is built purely from DIRECT sessions, so
	// a peer we can only reach through another node's relay is invisible even
	// though traffic to it works. Surface those from the routing table, but
	// tightly filtered so we never show junk or duplicates:
	//   * overlay-range IPs ONLY — never internet destinations learned while an
	//     exit node is in use (that was surfacing public IPs),
	//   * only when the next hop is a LIVE session that is NOT the peer's own
	//     endpoint (i.e. a genuine relay, not a direct peer or a stale route),
	//   * deduped against the direct list by overlay IP AND by device key, so a
	//     peer that also has a direct route never appears twice and the relayed
	//     row disappears the moment a direct route forms.
	if ipLearning != nil {
		directIPs := map[string]bool{}
		directKeys := map[[32]byte]bool{}
		directFPs := map[string]bool{}
		for _, si := range out {
			if si.OverlayIP != "" {
				directIPs[si.OverlayIP] = true
			}
			if si.KeyFP != "" {
				directFPs[si.KeyFP] = true
			}
		}
		for _, r := range raws {
			if r.key != ([32]byte{}) {
				directKeys[r.key] = true
			}
		}
		var overlayNet *net.IPNet
		if overlayCIDR != "" {
			if _, n, err := net.ParseCIDR(overlayCIDR); err == nil {
				overlayNet = n
			}
		}
		seen := map[string]bool{}
		for _, e := range ipLearning.Entries() {
			if e.IP == "" || e.IP == myOverlayIP() || directIPs[e.IP] || seen[e.IP] {
				continue
			}
			// Overlay range only — drops internet destinations (exit mode) and
			// anything else that isn't an overlay address.
			if overlayNet != nil {
				if pip := net.ParseIP(e.IP); pip == nil || !overlayNet.Contains(pip) {
					continue
				}
			}
			// The next hop must be a live session, and must be a RELAY — not the
			// endpoint's own peer (that would be a direct peer, already listed).
			hop := GlobalSessions.GetByAddr(e.Addr)
			if !hop.Established() || peerOverlayIPByPub(hop.peerStatic) == e.IP {
				continue
			}
			name, keyFP, key := relayPeerIdentity(e.IP)
			if key != ([32]byte{}) && directKeys[key] {
				continue // same device already has a direct route — not relayed
			}
			// Fill identity gaps from the gossip'd roster, including the
			// node's live post-quantum state (per-session PQ status frames
			// only flow over direct sessions, so without this a relayed
			// node always showed PQ off — the encryption was never dropped,
			// each hop is its own PQ-wrapped session; only the DISPLAY was
			// blind).
			pq := false
			exitCap := false
			if key != ([32]byte{}) {
				pq = peerPQByPub(key)
				exitCap, _ = exitStatusFor(key)
			}
			// pubKey is what the admin UI needs to ACT on this row — rename,
			// revoke, approve are all addressed to the full static key, and a
			// row without one can only be looked at. It comes from a stored
			// provision when we have one, else from the gossip'd roster.
			pubKey := ""
			if key != ([32]byte{}) {
				pubKey = base64.StdEncoding.EncodeToString(key[:])
			}
			if r, ok := rosterLookup(e.IP); ok {
				if name == "" {
					name = r.Name
				}
				if keyFP == "" {
					keyFP = r.FP
				}
				if pubKey == "" {
					pubKey = r.PK
				}
				if !pq {
					pq = r.PQ
				}
				// Exit capability travels in the roster for the same reason
				// PQ does: the 'E' announce only flows over direct sessions.
				if !exitCap {
					exitCap = r.Exit
				}
			}
			// The same DEVICE may already be listed directly under a
			// different resolved IP (announce raced the snapshot, or a
			// key-derived fallback address) — never show it twice, once
			// "direct" and once "relayed".
			if keyFP != "" && directFPs[keyFP] {
				continue
			}
			// Register this row's identity so LATER relay rows dedup against it
			// too. These sets were built once from the direct rows and never
			// updated, so two relay rows for the SAME device under different
			// overlay addresses both survived — which is what happens whenever a
			// node is re-addressed and the old address is still inside its
			// roster TTL. The result was a peer count larger than the number of
			// devices, with the same machine listed twice.
			if keyFP != "" {
				directFPs[keyFP] = true
			}
			if key != ([32]byte{}) {
				directKeys[key] = true
			}
			seen[e.IP] = true
			// Which node is doing the relaying — its overlay IP when it has
			// announced one, else its UDP endpoint.
			via := peerOverlayIPByPub(hop.peerStatic)
			if via == "" && e.Addr != nil {
				via = e.Addr.String()
			}
			out = append(out, SessionInfo{
				// Relay-only rows have no direct UDP endpoint, but the client
				// UIs use Remote as the stable unique identity for a row. Give
				// each one a deterministic, unique key ("relay/<overlayIP>",
				// already deduped by IP above) so two relay peers — or a relay
				// peer whose key fingerprint / overlay IP happens to coincide
				// with another row — never collapse into a single list entry.
				Remote:       "relay/" + e.IP,
				Approved:     admittedB64(pubKey),
				OverlayIP:    e.IP,
				Name:         name,
				KeyFP:        keyFP,
				PubKey:       pubKey,
				PostQuantum:  pq,
				Exit:         exitCap,
				ExitFailed:   func() bool { rv, ok := rosterLookup(e.IP); return ok && rv.ExitErr }(),
				V6:           func() bool { rv, ok := rosterLookup(e.IP); return ok && rv.V6 }(),
				Established:  false,
				Relayed:      true,
				Path:         "relay",
				Via:          via,
				LastSeenUnix: e.Seen.Unix(),
			})
		}
	}

	// Gossip'd roster: nodes the network says exist but that this device has
	// neither a direct session nor a traffic-learned relay route to right
	// now. They're reachable through the relay flood (that's why pings work
	// even while they're missing), so list them as relayed instead of letting
	// them flicker in and out with the routing table's memory.
	{
		listed := map[string]bool{}
		listedFPs := map[string]bool{}
		for _, si := range out {
			if si.OverlayIP != "" {
				listed[si.OverlayIP] = true
			}
			if si.KeyFP != "" {
				listedFPs[si.KeyFP] = true
			}
		}
		myFP := peerKeyFingerprint(gKP.pub[:])
		var overlayNet *net.IPNet
		if overlayCIDR != "" {
			if _, n, err := net.ParseCIDR(overlayCIDR); err == nil {
				overlayNet = n
			}
		}
		for _, e := range rosterSnapshot() {
			if e.IP == myOverlayIP() || listed[e.IP] {
				continue
			}
			// Same DEVICE already listed (directly or via a relay route)
			// under a different resolved IP — or the roster echoing OUR OWN
			// node back at us under a stale address. One device, one row.
			if e.FP != "" && (e.FP == myFP || listedFPs[e.FP]) {
				continue
			}
			if overlayNet != nil {
				if pip := net.ParseIP(e.IP); pip == nil || !overlayNet.Contains(pip) {
					continue
				}
			}
			listed[e.IP] = true
			if e.FP != "" {
				listedFPs[e.FP] = true
			}
			name, keyFP, pubKey := e.Name, e.FP, e.PK
			if name == "" || keyFP == "" || pubKey == "" {
				n2, fp2, k2 := relayPeerIdentity(e.IP)
				if name == "" {
					name = n2
				}
				if keyFP == "" {
					keyFP = fp2
				}
				if pubKey == "" && k2 != ([32]byte{}) {
					pubKey = base64.StdEncoding.EncodeToString(k2[:])
				}
			}
			out = append(out, SessionInfo{
				Remote:       "known/" + e.IP,
				Approved:     admittedB64(pubKey),
				OverlayIP:    e.IP,
				Name:         name,
				KeyFP:        keyFP,
				PubKey:       pubKey,
				PostQuantum:  e.PQ,
				Exit:         e.Exit,
				ExitFailed:   e.ExitErr,
				V6:           e.V6,
				Established:  false,
				Relayed:      true,
				Path:         "relay",
				LastSeenUnix: e.Seen.Unix(),
			})
		}
	}

	// HEARD THROUGH THE MESH: nodes whose relayed control frames are arriving
	// right now, but which are in neither the routing table nor the roster.
	//
	// A node that can dial out but never be dialled — anything behind a
	// symmetric NAT, including an overlay client running inside a Kubernetes
	// pod behind CNI masquerade — holds zero direct sessions. Nothing
	// advertises it into the roster (roster.go gossips only DIRECT peers, one
	// hop), and ip_learning drops it as soon as data traffic pauses. It was
	// therefore reachable and serving traffic while appearing nowhere in this
	// list, which reads as "the node is gone" when it plainly isn't.
	//
	// Its connect requests/acks are the proof of life the other two sources
	// lack, so they get their own row source here. Listed LAST so a direct
	// session or a real learned route always wins the row. See heard.go.
	{
		listed := map[string]bool{}
		listedFPs := map[string]bool{}
		for _, si := range out {
			if si.OverlayIP != "" {
				listed[si.OverlayIP] = true
			}
			if si.KeyFP != "" {
				listedFPs[si.KeyFP] = true
			}
		}
		myFP := peerKeyFingerprint(gKP.pub[:])
		var overlayNet *net.IPNet
		if overlayCIDR != "" {
			if _, n, err := net.ParseCIDR(overlayCIDR); err == nil {
				overlayNet = n
			}
		}
		for ip, h := range heardSnapshot() {
			if ip == myOverlayIP() || listed[ip] {
				continue
			}
			// Overlay range only, mirroring the relay-route filter above: a
			// forged or malformed source IP never becomes a row.
			if overlayNet != nil {
				if pip := net.ParseIP(ip); pip == nil || !overlayNet.Contains(pip) {
					continue
				}
			}
			name, keyFP, key := relayPeerIdentity(ip)
			pubKey := ""
			if key != ([32]byte{}) {
				pubKey = base64.StdEncoding.EncodeToString(key[:])
			}
			if r, ok := rosterLookup(ip); ok {
				if name == "" {
					name = r.Name
				}
				if keyFP == "" {
					keyFP = r.FP
				}
				if pubKey == "" {
					pubKey = r.PK
				}
			}
			// One device, one row — never echo ourselves back, and never show
			// a device that is already listed under a different resolved IP.
			if keyFP != "" && (keyFP == myFP || listedFPs[keyFP]) {
				continue
			}
			listed[ip] = true
			if keyFP != "" {
				listedFPs[keyFP] = true
			}
			out = append(out, SessionInfo{
				Remote:       "heard/" + ip,
				Approved:     admittedB64(pubKey),
				OverlayIP:    ip,
				Name:         name,
				KeyFP:        keyFP,
				PubKey:       pubKey,
				Established:  false,
				Relayed:      true,
				Path:         "relay",
				Via:          h.Via,
				LastSeenUnix: h.Seen.Unix(),
			})
		}
	}
	// Attach per-peer traffic in ONE pass over the finished list rather than at
	// each of the four places a row is built (direct sessions, learned relay
	// routes, roster-only peers, heard-through-the-mesh peers). Those sites
	// already disagree about which fields they set; adding a fifth thing each
	// must remember is how a column ends up silently empty for one row type.
	for i := range out {
		out[i].Traffic = trafficForB64(out[i].PubKey)
	}
	return collapseByDevice(out)
}

// collapseByDevice is the LAST word on "one device, one row".
//
// Four independent sources feed the list above — direct sessions, learned relay
// routes, the gossip'd roster, and mesh-heard nodes — and each dedupes itself
// against the ones before it. That works only while a device's IDENTITY
// resolves the same way in every source, and it does not always. A relay row's
// key is resolved by looking its overlay ADDRESS up in the provisions table, so
// a device whose address changed (re-provisioned, or a stale record from an
// earlier install) resolves to a different key — or to no key at all — and
// slips past every per-source check. The visible result is the one people
// report: the same machine listed twice, once "direct" and once "relayed", with
// a peer count larger than the number of devices they own.
//
// Rather than add a fifth special case, collapse once at the end on the
// strongest identity each row has, and keep the row that describes the path
// traffic is really taking: a direct session beats a relayed one, an
// established row beats a placeholder, and among equals the most recently seen
// wins. The losing row is not a separate connection — it is another view of the
// same device — so nothing is lost by hiding it, and the relay path underneath
// keeps working until the routing table stops choosing it.
func collapseByDevice(rows []SessionInfo) []SessionInfo {
	// identity returns the strongest stable key this row carries. Overlay IP is
	// the last resort ONLY: two rows for one device under two addresses is
	// exactly the case this exists to merge, so it must not be tried first.
	identity := func(si SessionInfo) string {
		switch {
		case si.PubKey != "":
			return "pk:" + si.PubKey
		case si.KeyFP != "":
			return "fp:" + si.KeyFP
		case si.OverlayIP != "":
			return "ip:" + si.OverlayIP
		default:
			return "rm:" + si.Remote
		}
	}
	better := func(a, b SessionInfo) bool {
		if a.Relayed != b.Relayed {
			return !a.Relayed // a real path beats a relayed one
		}
		if a.Established != b.Established {
			return a.Established
		}
		return a.LastSeenUnix > b.LastSeenUnix
	}
	// Identity gaps are filled from the row being dropped: a direct session
	// that has not yet learned a peer's name or overlay address should not lose
	// the ones the roster already knew.
	fill := func(keep, drop SessionInfo) SessionInfo {
		if keep.Name == "" {
			keep.Name = drop.Name
		}
		if keep.OverlayIP == "" {
			keep.OverlayIP = drop.OverlayIP
		}
		if keep.KeyFP == "" {
			keep.KeyFP = drop.KeyFP
		}
		if keep.PubKey == "" {
			keep.PubKey = drop.PubKey
			keep.Approved = drop.Approved
		}
		if keep.Via == "" {
			keep.Via = drop.Via
		}
		if keep.Traffic == (peerTraffic{}) {
			keep.Traffic = drop.Traffic
		}
		if drop.LastSeenUnix > keep.LastSeenUnix {
			keep.LastSeenUnix = drop.LastSeenUnix
		}
		return keep
	}

	at := map[string]int{}
	out := make([]SessionInfo, 0, len(rows))
	for _, si := range rows {
		id := identity(si)
		i, seen := at[id]
		if !seen {
			at[id] = len(out)
			out = append(out, si)
			continue
		}
		if better(si, out[i]) {
			out[i] = fill(si, out[i])
		} else {
			out[i] = fill(out[i], si)
		}
	}
	// A row can carry a key that another row only learned later (the roster
	// arrives after the session). Merge once more on fingerprint alone so a
	// device that was keyless on its first pass still collapses.
	byFP := map[string]int{}
	merged := make([]SessionInfo, 0, len(out))
	for _, si := range out {
		if si.KeyFP == "" {
			merged = append(merged, si)
			continue
		}
		if i, seen := byFP[si.KeyFP]; seen {
			if better(si, merged[i]) {
				merged[i] = fill(si, merged[i])
			} else {
				merged[i] = fill(merged[i], si)
			}
			continue
		}
		byFP[si.KeyFP] = len(merged)
		merged = append(merged, si)
	}
	return merged
}

// trafficForB64 looks up a peer's byte counters by its base64 static key,
// which is the only peer identifier every row type carries. Returns a zero
// value for a row with no key (nothing has been exchanged with it yet), which
// the UI renders as "—" rather than as a genuine zero.
func trafficForB64(pubB64 string) peerTraffic {
	if pubB64 == "" {
		return peerTraffic{}
	}
	raw, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil || len(raw) != 32 {
		return peerTraffic{}
	}
	var pub [32]byte
	copy(pub[:], raw)
	return peerStats.Traffic(pub)
}

// relayPeerIdentity returns a best-effort friendly name, key fingerprint, and
// static key for a relay-only peer, matched by overlay IP against admin-signed
// provisions — the only IP-keyed identity we might hold for a peer we have no
// direct session to. All zero when the peer isn't provisioned (the row still
// shows its overlay IP); the returned key lets the caller dedupe against a
// direct route to the same device.
// admittedB64 reports whether a base64 static key is admitted by admission
// control. An empty or malformed key reports TRUE: a row whose identity we
// could not establish must not be labelled "pending", which would invite an
// approval the UI has no key to send.
func admittedB64(b64 string) bool {
	if b64 == "" {
		return true
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) != 32 {
		return true
	}
	var pub [32]byte
	copy(pub[:], raw)
	return admitted(pub)
}

// peerPubByOverlayIP resolves an overlay address back to the device's full
// static public key, using the announce table every node maintains.
//
// This is what makes the admin actions work on a RELAYED row. Edit, Revoke and
// Approve are all addressed to a full public key; a relayed row carries only
// what gossip gave it, which is a truncated fingerprint. The previous lookup
// searched stored provisions, so the buttons appeared only for devices an admin
// had already renamed or re-addressed — i.e. almost never, and never for the
// device you had just noticed and wanted to act on.
//
// peerOverlayIPs is populated from each peer's own address announce, which
// reaches us over the relay flood as readily as over a direct session, and is
// filled in regardless of what build the peer runs. So any node that has ever
// announced itself to us is resolvable here, with no dependency on roster
// gossip carrying the key.
func peerPubByOverlayIP(ip string) ([32]byte, bool) {
	var zero [32]byte
	if ip == "" {
		return zero, false
	}
	nameMu.Lock()
	defer nameMu.Unlock()
	for pub, got := range peerOverlayIPs {
		if got == ip && pub != zero {
			return pub, true
		}
	}
	return zero, false
}

func relayPeerIdentity(ip string) (name, keyFP string, key [32]byte) {
	for _, rec := range provisions.list() {
		if rec.Address == "" || stripMask(normalizeOverlayAddr(rec.Address)) != ip {
			continue
		}
		name = rec.Name
		if raw, err := base64.StdEncoding.DecodeString(rec.PubKey); err == nil && len(raw) == 32 {
			copy(key[:], raw)
			keyFP = peerKeyFingerprint(raw)
		}
		return name, keyFP, key
	}
	// No provision for this address — fall back to the announce table, which
	// covers every node that has ever told us its overlay IP. Without this the
	// admin buttons on a relayed row only ever appeared for a device that had
	// already been provisioned.
	if pub, ok := peerPubByOverlayIP(ip); ok {
		return peerNameByPub(pub), peerKeyFingerprint(pub[:]), pub
	}
	return "", "", key
}

// RevokeByRemote tears down the session to the given UDP endpoint, forgets its
// overlay-IP mappings, and adds the peer's static key to the revocation list
// so it cannot immediately re-handshake. Returns false if no such session.
func (t *SessionTable) RevokeByRemote(remote string) bool {
	t.mu.Lock()
	s := t.byAddr[remote]
	if s == nil {
		t.mu.Unlock()
		return false
	}
	key := s.peerStatic
	// Tear down EVERY route to this device, not just the listed one — peers
	// may hold a hidden backup session (LAN + WAN roaming routes), and a
	// revoked node must not stay reachable through its standby path.
	addrs := []*net.UDPAddr{}
	for k, o := range t.byAddr {
		if k == remote || (key != ([32]byte{}) && o.peerStatic == key) {
			delete(t.byAddr, k)
			if o.addr != nil {
				addrs = append(addrs, o.addr)
			}
		}
	}
	cb := t.onSessionLost
	t.mu.Unlock()

	// Record a local (unsigned) revocation so the peer is blocked from
	// reconnecting and shows up in the dashboard's revoked list with an Accept
	// button. This node only — network-wide requires the signed path.
	revocations.applyLocal(key, "revoke")
	// All routes are gone — forget the negotiated PQ layer so a re-admitted
	// peer renegotiates cleanly.
	pqForget(key)
	forgetPeerPQStatus(key)
	for _, a := range addrs {
		ipLearning.ForgetAddr(a)
		if cb != nil {
			go cb(a)
		}
	}
	log.Printf("[admin] revoked session %s and %d route(s) (key %s)", remote, len(addrs), peerKeyFingerprint(key[:]))
	return true
}

// --- control HTTP server (unix socket) ------------------------------------

// anotherClientIsLive reports whether a FULLY STARTED client owns socketPath.
//
// A bare Dial is not enough, and the difference is a deadlock. An UNCONFIGURED
// client serves the first-run setup UI on this very socket (see
// runSetupServerAndWait), so "the socket answers" is also true when the only
// thing running is a node waiting to be told its network name. Treating that as
// "already running" wedges the machine permanently: the setup server holds the
// socket forever, and every properly configured client that tries to start
// refuses and exits. Nothing ever connects, and the log says only that another
// client is already running.
//
// So ask for /api/info and require a public key in the reply. Only a client
// that finished startup can produce one; the setup server cannot, and is
// correctly treated as replaceable.
func anotherClientIsLive(socketPath string) bool {
	if socketPath == "" {
		return false
	}
	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socketPath)
		},
	}
	c := &http.Client{Transport: tr, Timeout: 2 * time.Second}
	resp, err := c.Get("http://unix/api/info")
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false
	}
	var m struct {
		PublicKey string `json:"public_key"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&m) != nil {
		return false
	}
	return m.PublicKey != ""
}

func startControlServer(socketPath string) {
	// SINGLE-INSTANCE GUARD. This used to unconditionally os.Remove the
	// socket and listen — silently STEALING it from an already-running
	// client. The old process kept running headless (holding its utun, its
	// UDP port, and its node key), so the machine ended up with TWO overlay
	// identities fighting over one pinned overlay IP: the node handshakes
	// with itself, peers see an address conflict, and the shared log shows
	// every line twice. If the socket answers, another instance is alive —
	// refuse to start instead of shouldering past it.
	if anotherClientIsLive(socketPath) {
		log.Fatalf("[control] another overlay client is ALREADY RUNNING (control socket %s is live). "+
			"Stop it first (macOS: sudo pkill -f overlay-client) — running two instances gives this "+
			"machine two identities and breaks the mesh.", socketPath)
	}
	// No live responder — any leftover socket file is stale (unclean shutdown).
	_ = os.Remove(socketPath)
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		log.Printf("[control] cannot listen on %s: %v", socketPath, err)
		return
	}
	// Owned by the socket directory's owner, mode 0660 — so the macOS
	// menu-bar app running as the user (while the client runs as root) still
	// reaches it, but other local users do not. See ctlsock_unix.go.
	secureControlSocket(socketPath)

	mux := http.NewServeMux()

	// The key this computer's files are encrypted with, for its desktop app
	// (statekey.go). The panels do not pass this on to a browser.
	mux.HandleFunc("/api/state-key", handleStateKeyGet)

	// Retry a DIRECT connection to a relayed peer now, instead of waiting for
	// the next periodic attempt (the admin panel's "relayed" badge calls this).
	mux.HandleFunc("/api/retry-direct", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			OverlayIP string `json:"overlay_ip"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		ip := net.ParseIP(strings.TrimSpace(req.OverlayIP)).To4()
		if ip == nil || overlayNet == nil || !overlayNet.Contains(ip) || ip.String() == myOverlayIP() {
			http.Error(w, "overlay_ip must be another node's overlay address", http.StatusBadRequest)
			return
		}
		cands := myConnectCandidates()
		if cands == "" || myOverlayIP() == "" {
			http.Error(w, "this node has no connect candidates yet", http.StatusServiceUnavailable)
			return
		}
		dst := ip.String()
		connectAttemptMu.Lock()
		delete(connectAttempt, dst) // bypass the 15s throttle for this one
		connectAttemptMu.Unlock()
		shouldTryConnect(dst) // re-arm the throttle so a click burst sends one
		sendControlToward(dst, buildConnectFrame('C', dst, myOverlayIP(), cands))
		log.Printf("[connect] direct-connection retry to %s requested from the admin panel", dst)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	mux.HandleFunc("/api/info", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"overlay_ip":      myOverlayIP(),
			"public_key":      base64.StdEncoding.EncodeToString(gKP.pub[:]),
			"key_fp":          peerKeyFingerprint(gKP.pub[:]),
			"friendly_name":   getMyFriendlyName(),
			"pending_address": getPendingAddress(),
			// Last overlay-address collision. Non-null when this device's
			// address was already in use by another node: it carries the old
			// and new address so the dashboard can tell the person their IP
			// changed and why (see ipclaim.go).
			"ip_conflict": getIPConflict(),
			// This node's public (STUN reflexive) endpoint: "ip:port", or "" if
			// STUN hasn't succeeded yet. public_ip is the host part alone for
			// simple display.
			"public_endpoint": currentPublicEndpoint(),
			"public_ip":       publicIPOnly(),
			// admin_trusted: this node trusts a network admin public key (so the
			// network HAS an admin key), even if the encrypted blob for signing
			// hasn't synced here yet.
			"admin_trusted": adminKeySet(),
			// Tag admin-signed records carry for this network (netbind.go).
			"network_tag": currentNetworkTag(),
			// Fingerprint of the trusted admin key, and the configured pin (if
			// any). Operators copy the fingerprint into admin_key_fp /
			// ADMIN_KEY_FP on nodes that don't join by QR.
			"admin_key_fp":        trustedAdminKeyFP(),
			"admin_key_pinned":    adminKeyPinned() != "",
			"admin_key_fp_pinned": adminKeyPinned(),
			// Admin keys peers offer while this node trusts none; a person
			// confirms one with /api/trust-admin-key (adminoffer.go).
			"admin_key_offers": pendingAdminOffers(),
			// zero_trust: devices without a certificate are blocked. False only in
			// the move period of an older network (ztmove.go), which ends at
			// zt_enforce_after. zero_trust_required is for panels of earlier
			// versions, which knew networks without zero trust.
			"zero_trust":          ztActive(),
			"zero_trust_required": true,
			"zt_move_ends":        ztMoveEnds.Load(),
			"self_cert_valid":     ztCertValid(gKP.pub),
			// When this device starts blocking (Unix seconds), and how many
			// connected devices it blocks or would block.
			"zt_enforce_after": ztEnforceAfter(),
			"zt_uncertified":   ztUncertifiedPeers(),
			"zt_ready":         ztReady(), // an admin has set the network's certificates up
			"trust_dir":        ztTrustDir() != "",
			// The device code a person compares before approving a device.
			"device_code": peerKeyCode(gKP.pub[:]),
			// Admission control: whether the network gates new devices, and whether
			// THIS node has been approved (used by the mobile "pending" banner).
			"admission_required": admissionRequired(),
			"self_approved":      selfApproved(),
			// Current network-wide post-quantum state (admin-signed policy).
			"post_quantum": pqEnabled,
			// Local transport toggles (per-node).
			"ipv6":            ipv6Enabled,
			"pq_auth":         pqAuth,
			"port_prediction": portPredictionOn.Load(),
			// How this node's NAT allocates external ports. "symmetric" means
			// peers behind their own NAT cannot punch to us and will relay —
			// the one diagnosis the UI previously had no way to show.
			"nat":            natSummary(),
			"nat_type":       natTypeLabel(),
			"uptime_seconds": int64(time.Since(nodeStartTime).Seconds()),
			// Distinct DEVICES, not sessions: a peer reached over both its LAN
			// and WAN address holds two established sessions, and the peer table
			// collapses those into one row. Counting addresses here made the
			// card disagree with the table underneath it.
			"sessions":       GlobalSessions.EstablishedPeerCount(),
			"session_routes": len(GlobalSessions.EstablishedAddrs()),
			// Full-VPN state: whether this node routes internet traffic via an
			// exit, which exit is pinned ("" = automatic/fastest), and which exit
			// is currently carrying traffic.
			"use_exit":     usingExit(),
			"exit_pin":     currentExitPin(),
			"current_exit": currentExitSummary(),
			// With use_exit on, whether the system's route follows it.
			"internet_uses_tunnel": internetUsesTunnel(),
			"interface":            tunName,
			"os":                   runtime.GOOS,
			// Whether THIS node is an exit (EXIT_NODE / exit_node, with NAT
			// successfully enabled). The sessions table can only badge PEERS
			// (they announce 'E' over their sessions), so without this field
			// an exit node's own dashboard showed no green E anywhere — the
			// one node guaranteed to be an exit was the one place it was
			// invisible.
			"exit_node": amExit,
			// Non-empty when exit-node mode was REQUESTED but NAT setup
			// failed (the node then refuses to advertise rather than
			// black-hole clients). Dashboards surface this string.
			"exit_node_error": exitNATErr,
			// Non-empty when this node wants to be an exit and the admin's
			// setting for it says no.
			"exit_node_note": exitOverrideNote(),
			// Public exit node: this node sharing its connection with any
			// APGO user (public_exit), and this node allowed to USE public
			// exits for its own full VPN (use_public_exits).
			"public_exit":        publicExitStatus(),
			"use_public_exits":   pxUsePublic.Load(),
			"public_exit_client": pubExitClientStatus(),
			// Non-empty when the overlay CIDR collides with a physical
			// network this machine is on — a config error that breaks exit
			// return-routing and makes peer IPs ambiguous.
			"overlay_lan_conflict": overlayLANConflict,
			// IPv6 TRANSPORT reachability. "Does this node have a globally
			// routable IPv6 address it can be dialled on?" — the single fact
			// that decides whether a peer pair can skip NAT traversal
			// entirely. Two nodes that BOTH report true should never need a
			// relay; a node reporting false can only be reached over IPv4,
			// with all the NAT rules that implies. Reported per node so the
			// dashboard can say WHICH end lacks it instead of leaving
			// "should we go IPv6?" to guesswork.
			"ipv6_global":    hasGlobalIPv6(),
			"ipv6_endpoints": globalIPv6Endpoints(myUDPPort),
			// INBOUND REACHABILITY — has any off-LAN peer ever completed a
			// handshake TOWARD this node? "false" while peers exist is the
			// signature of a firewall dropping inbound UDP on our port, which
			// is the most common reason a node is permanently relayed.
			"inbound_ok":        func() bool { ok, _, _ := inboundStatus(); return ok }(),
			"inbound_last_unix": func() int64 { _, l, _ := inboundStatus(); return l }(),
			"inbound_from":      func() string { _, _, f := inboundStatus(); return f }(),
			"listen_port":       myUDPPort,
			"advertise_port":    advertisePort,
			// WHAT WE TELL PEERS TO DIAL. This is the single most useful fact
			// for "why is this node relayed", and it was invisible: if the
			// list is EMPTY (STUN blocked, no LAN address a peer could use,
			// no configured candidate) then peers have nothing to dial and
			// relay is guaranteed — with no firewall involved at all. A
			// Kubernetes pod is the classic case: cluster-internal pod IP,
			// egress-only network, STUN filtered.
			"my_candidates": myConnectCandidates(),
			// behind_router: our STUN-observed public IP is not an address on
			// any local interface, so at least one NAT sits between us and the
			// internet that we do NOT control from this host. It decides
			// whether "open the port" means a HOST firewall rule or a ROUTER
			// port-forward — advice that is useless (and misleading) if it
			// names the wrong device. A Kubernetes pod on a LAN node is
			// behind two: the CNI masquerade and the site router.
			"behind_router": behindRouter(),
			"local_v4":      localIPv4Strings(),
			"nat_advice": func() string {
				p := advertisePort
				if p == 0 {
					p = myUDPPort
				}
				return natTraversalAdvice(p)
			}(),
			// Data-path counters (datastats.go). A peer showing "connected"
			// only proves CONTROL frames flow — names and rosters gossip over
			// a session that may be carrying no useful data at all. These
			// separate the causes of "the peer is listed but I can't reach
			// anything on it", which are otherwise indistinguishable.
			"data_path": dataStats(),
			// One sentence naming WHY the data path is failing, derived from the
			// drop counters. See dataPathVerdict.
			"data_path_verdict": dataPathVerdict(),
		})
	})

	// Known exit nodes (outproxies), with latency + which one is selected —
	// lets a UI render a "choose your exit" picker.
	mux.HandleFunc("/api/exits", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"use_exit":         usingExit(),
			"pin":              currentExitPin(),
			"exits":            exitCandidateList(),
			"use_public_exits": pxUsePublic.Load(),
			"public_exit":      pubExitClientStatus(),
		})
	})

	// Allow / forbid falling back to PUBLIC exit nodes: {"use_public_exits": true}.
	// Applies live; persisting is the caller's job (it owns the config file).
	mux.HandleFunc("/api/use-public-exits", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			On *bool `json:"use_public_exits"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.On == nil {
			http.Error(w, "use_public_exits required", http.StatusBadRequest)
			return
		}
		if pxUsePublic.Swap(*req.On) != *req.On {
			if *req.On {
				log.Printf("[public-exit] public exit nodes ALLOWED for full VPN (used when no internal exit is reachable)")
			} else {
				log.Printf("[public-exit] public exit nodes no longer allowed for full VPN")
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "use_public_exits": pxUsePublic.Load()})
	})

	// This node as a PUBLIC exit node: GET = status, POST = change
	// ({"enabled":true,"up":"20mbit","down":"20mbit","quota":"200GB",
	//   "max_clients":16,"per_client":"10mbit","blocked_ports":"25"}).
	// Enabling fails (400, with the reason) unless the DHT and the public
	// relay are on and internet sharing could be set up.
	mux.HandleFunc("/api/public-exit", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			var req publicExitRequest
			if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			if err := applyPublicExitRequest(req); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
		}
		writeJSON(w, http.StatusOK, publicExitStatus())
	})

	// Set the outproxy selection mode: {"pin":""} = automatic (fastest exit),
	// {"pin":"10.22.55.7"} (or a friendly name / base64 key / fingerprint
	// prefix) = always egress via that node. Applies live within seconds and
	// persists across restarts when NODE_SETTINGS_FILE is configured.
	mux.HandleFunc("/api/exit-pin", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Pin string `json:"pin"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		pin := strings.TrimSpace(req.Pin)
		setExitPin(pin)
		persisted := saveNodeExitPin(pin) == nil
		if pin == "" {
			log.Printf("[exit] outproxy selection set to automatic (fastest)")
		} else {
			log.Printf("[exit] outproxy pinned to %q", pin)
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "pin": pin, "persisted": persisted})
	})

	// Switch full-VPN mode live: {"use_exit": true, "exit_peer": "10.22.55.7"}.
	// exit_peer is optional ("" = fastest). The desktop apps call this after
	// saving Settings so the change applies without a reconnect; persisting
	// use_exit is the caller's job (it owns the config file).
	mux.HandleFunc("/api/use-exit", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			UseExit  *bool   `json:"use_exit"`
			ExitPeer *string `json:"exit_peer"`
			Routes   *bool   `json:"vpn_routes"` // Linux: cover everything (vpnroutes_linux.go)
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.UseExit == nil {
			http.Error(w, "use_exit required", http.StatusBadRequest)
			return
		}
		if err := applyUseExitRequest(*req.UseExit, req.ExitPeer, req.Routes); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "use_exit": usingExit(), "pin": currentExitPin()})
	})

	// Switch THIS node's exit-node mode live: {"exit_node": true}. Does the
	// NAT work first and refuses (500, with the reason) if it cannot, so a
	// node never advertises an exit that black-holes its clients. The desktop
	// apps call this after saving Settings; persisting is the caller's job.
	mux.HandleFunc("/api/exit-node", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			ExitNode *bool `json:"exit_node"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ExitNode == nil {
			http.Error(w, "exit_node required", http.StatusBadRequest)
			return
		}
		if err := setExitNodeEnabled(*req.ExitNode); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "exit_node": amExit})
	})

	// Approvals still lacking a network tag, for the admin panel to re-sign
	// (netbind.go): key and action only.
	mux.HandleFunc("/api/approvals-unbound", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, approvals.unbound())
	})

	// Admin-signed device approval (admission control): verify, apply, gossip now.
	mux.HandleFunc("/api/approve-signed", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		var rec SignedApproval
		if err := json.NewDecoder(r.Body).Decode(&rec); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		pub, ok := verifyApproval(rec)
		if !ok {
			http.Error(w, "invalid signature", http.StatusBadRequest)
			return
		}
		approvals.applySigned(rec, pub)
		if f := buildApprovalFrame(rec); f != nil && GlobalSessions != nil && GlobalConn != nil {
			for _, addr := range GlobalSessions.EstablishedAddrs() {
				if s := GlobalSessions.GetByAddr(addr); s != nil && s.Established() {
					_ = sendPacket(GlobalConn, addr, s, f)
				}
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	// Admin-signed network name/PSK rotation: verify, persist, gossip, restart.
	mux.HandleFunc("/api/network-config-signed", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		var nc SignedNetworkConfig
		if err := json.NewDecoder(r.Body).Decode(&nc); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if !verifyNetConfig(nc) {
			http.Error(w, "invalid signature", http.StatusBadRequest)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		go adoptNetConfig(nc) // persists, floods, then restarts this node
	})

	// Service copies (replicas.go).
	//   GET /api/services -> copies this node publishes (health), and every
	//                        service with copies it knows, with RTTs
	mux.HandleFunc("/api/services", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, replicaStatus())
	})

	// Admin-signed network policy (post-quantum on/off): verify, apply LIVE, gossip.
	mux.HandleFunc("/api/policy-signed", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		var p SignedPolicy
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if !verifyPolicy(p) {
			http.Error(w, "invalid signature", http.StatusBadRequest)
			return
		}
		adoptPolicy(p)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "post_quantum": pqEnabled})
	})

	// Per-node runtime config (nodeconfig.go). Two shapes:
	//
	//   GET  ?pubkey=<b64>   -> the merged effective config for that node
	//   POST <SignedNodeConfig> -> verify + adopt + re-flood
	//
	// The POST body is signed by the ADMIN PANEL, not here: the panel holds
	// the admin key (sealed, unlocked by the network password), and this node
	// only verifies. That is the same split as /api/policy-signed and
	// /api/provision-signed, and it is what allows a node to be configured
	// from a dashboard running anywhere on the mesh -- including one on a
	// phone -- without the admin key ever reaching this process.
	mux.HandleFunc("/api/node-config", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			pub := r.URL.Query().Get("pubkey")
			if pub == "" && r.URL.Query().Get("scope") != "network" {
				pub = selfPubB64() // no target = this node; scope=network = the network-wide record
			}
			out := nodeConfigSnapshot(pub)
			// Live status for THIS node only: a remote node's running state
			// comes from its own announcements, not from our copy of its
			// config. Showing our config as if it were its live state would
			// claim a change had taken effect before the target had seen it.
			if pub == selfPubB64() {
				out["live"] = map[string]any{
					"dht":          dhtStatusSnapshot(gDHTKey),
					"public_relay": publicRelayStatusSnapshot(),
					"relay_client": relayClientStatusSnapshot(),
					"exit":         exitLimitStatus(),
					"discovery":    discoveryStatus(),
				}
			}
			writeJSON(w, http.StatusOK, out)
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, "GET or POST only", http.StatusMethodNotAllowed)
			return
		}
		var c SignedNodeConfig
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&c); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if !verifyNodeConfig(c) {
			http.Error(w, "invalid signature", http.StatusBadRequest)
			return
		}
		if why := signedRendezvousProblem(c); why != "" {
			http.Error(w, "not applied: "+why, http.StatusConflict)
			return
		}
		adoptNodeConfig(c)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":     true,
			"config": nodeConfigSnapshot(c.PubKey),
		})
	})

	// /api/node-config-record?pubkey=<key or empty for network-wide> returns
	// the stored signed record as-is (404 if there is none). An admin panel
	// reads it before signing a change that touches only SOME fields -- the
	// network-wide discovery switches, say -- and carries the rest over, so
	// changing discovery for every node does not also reset every node's
	// relay, exit and proxy settings. Served only on the local control socket,
	// like the rest of this API.
	mux.HandleFunc("/api/node-config-record", func(w http.ResponseWriter, r *http.Request) {
		c, ok := storedNodeConfig(r.URL.Query().Get("pubkey"))
		if !ok {
			http.Error(w, "no record", http.StatusNotFound)
			return
		}
		writeJSON(w, http.StatusOK, c)
	})

	// Generate a fresh random PSK ("base64:<32 bytes>") for the admin UI.
	mux.HandleFunc("/api/gen-psk", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"psk": generatePSK()})
	})

	// Current epoch of the applied network config (0 = original).
	mux.HandleFunc("/api/net-epoch", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"epoch": currentNetEpoch.Load()})
	})

	// Tracker management: GET the effective list; POST a replacement list (the
	// announce loops pick it up on the next tick — no restart).
	mux.HandleFunc("/api/trackers", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			var req struct {
				Trackers []string `json:"trackers"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			// Refuse to save an empty list — that would leave the node with no way
			// to discover peers. Keep at least one tracker.
			nonEmpty := 0
			for _, t := range req.Trackers {
				if t = strings.TrimSpace(t); t == "" {
					continue
				}
				if !isTrackerURL(t) {
					http.Error(w, "not a tracker URL (udp://, http://, https:// or wss://): "+t, http.StatusBadRequest)
					return
				}
				nonEmpty++
			}
			if nonEmpty == 0 {
				http.Error(w, "keep at least one tracker", http.StatusBadRequest)
				return
			}
			if err := saveTrackers(req.Trackers); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "trackers": currentTrackers()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"trackers": currentTrackers()})
	})

	mux.HandleFunc("/api/sessions", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, fillIdentity(GlobalSessions.Snapshot()))
	})

	// Join details for building a "join QR" on the admin panel. Contains the PSK,
	// so it is only ever served on the localhost/unix control socket and is gated
	// behind the admin login on the dashboard that renders the QR.
	mux.HandleFunc("/api/join-info", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			// Pin for the network admin key. A device that joins with it
			// refuses any other admin key a peer tries to seed (adminpin.go);
			// without it, a person has to
			// confirm the key a peer offers.
			"admin_key_fp": trustedAdminKeyFP(),
			// For devices of earlier versions, which are open unless told. They
			// refuse it without the fingerprint of an admin key.
			"zero_trust":   adminKeySet(),
			"network_name": gNetworkName,
			"psk":          gPSKString,
			"overlay_cidr": overlayCIDR,
			// The servers this node is USING: none when its rendezvous is
			// switched off, so a QR from such a node does not point new
			// devices at a server the network has stopped using.
			"rendezvous_servers": joinRendezvousServers(),
			// The rendezvous credential travels with the join details so a
			// phone that scans the QR can actually USE the server. It is no
			// more sensitive than the PSK sitting next to it, and this page
			// is already admin-authenticated.
			"rendezvous_auth": joinRendezvousCredential(),
			// Top trackers so a scanned phone uses this network's discovery
			// (incl. any private tracker) instead of only its compiled-in
			// defaults. Capped so the QR stays small enough to scan.
			"trackers": topN(currentTrackers(), 8),
			// Crypto settings ride along so a joining device matches this node
			// exactly — mismatches fail every handshake silently.
			"cipher":       gCipherName,
			"post_quantum": pqEnabled,
			"pq_auth":      pqAuth,
		})
	})

	mux.HandleFunc("/api/revoke", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Remote string `json:"remote"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Remote == "" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if GlobalSessions.RevokeByRemote(req.Remote) {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "remote": req.Remote})
			return
		}
		http.Error(w, "session not found", http.StatusNotFound)
	})

	// List the current admin-signed revocations (for the dashboard's
	// "revoked peers" panel, with an Accept/restore button).
	mux.HandleFunc("/api/revocations", func(w http.ResponseWriter, r *http.Request) {
		recs := revocations.list()
		out := make([]RevocationInfo, 0, len(recs))
		for _, rec := range recs {
			info := RevocationInfo{PubKey: rec.PubKey, Action: rec.Action, Seq: rec.Seq, Ts: rec.Ts, Signed: rec.Signed}
			if raw, err := base64.StdEncoding.DecodeString(rec.PubKey); err == nil && len(raw) == 32 {
				info.KeyFP = peerKeyFingerprint(raw)
				var k [32]byte
				copy(k[:], raw)
				info.OverlayIP = resolvePeerIP(k)
				info.Name = resolvePeerName(k)
			}
			out = append(out, info)
		}
		writeJSON(w, http.StatusOK, out)
	})

	// Accept (re-admit) a LOCAL, unsigned revocation. Signed revocations must
	// be lifted with a signed "restore" instead.
	mux.HandleFunc("/api/local-restore", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			PubKey string `json:"pubkey"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.PubKey == "" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		raw, err := base64.StdEncoding.DecodeString(req.PubKey)
		if err != nil || len(raw) != 32 {
			http.Error(w, "bad pubkey", http.StatusBadRequest)
			return
		}
		var pub [32]byte
		copy(pub[:], raw)
		if revocations.removeLocal(pub) {
			log.Printf("[admin] local revocation lifted for key %s", peerKeyFingerprint(pub[:]))
			writeJSON(w, http.StatusOK, map[string]any{"ok": true})
			return
		}
		http.Error(w, "no local revocation for that key (a signed restore is required)", http.StatusBadRequest)
	})

	// Apply an admin-signed revoke/restore record: verify against the
	// configured admin public key, apply + persist, and tear down any matching
	// session. (Network-wide gossip of the record is added in the next stage.)
	mux.HandleFunc("/api/revoke-signed", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		var rec SignedRevocation
		if err := json.NewDecoder(r.Body).Decode(&rec); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if len(adminPubBytes()) == 0 {
			http.Error(w, "no admin public key configured on this node (set ADMIN_PUBLIC_KEY)", http.StatusBadRequest)
			return
		}
		pub, ok := verifyRevocation(rec)
		if !ok {
			http.Error(w, "signature verification failed", http.StatusUnauthorized)
			return
		}
		changed, nowRevoked := revocations.applySigned(rec, pub)
		if nowRevoked {
			GlobalSessions.RevokeByKey(pub)
		}
		// Broadcast to peers immediately so the record reaches (and is enforced +
		// shown on) every node without waiting for the keepalive gossip tick.
		if frame := buildRevocationFrame(rec); frame != nil {
			for _, addr := range GlobalSessions.EstablishedAddrs() {
				if s := GlobalSessions.GetByAddr(addr); s != nil && s.Established() {
					_ = sendPacket(GlobalConn, addr, s, frame)
				}
			}
		}
		log.Printf("[admin] applied signed %s for key %s (seq %d, changed=%v)",
			rec.Action, peerKeyFingerprint(pub[:]), rec.Seq, changed)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "action": rec.Action, "changed": changed})
	})

	// Apply an admin-signed network share/unshare (join or leave a secondary
	// network): verify, store, gossip immediately, and apply if it targets this
	// node. The multi-network management endpoints live in multinet.go.
	mux.HandleFunc("/api/netshare-signed", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		var rec SignedNetShare
		if err := json.NewDecoder(r.Body).Decode(&rec); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if len(adminPubBytes()) == 0 {
			http.Error(w, "no admin public key configured on this node", http.StatusBadRequest)
			return
		}
		if !verifyNetShare(rec) {
			http.Error(w, "signature verification failed", http.StatusUnauthorized)
			return
		}
		changed := netShares.apply(rec)
		if changed {
			applyNetShareSelf(rec)
		}
		// Flood immediately so the target (and every store-and-forward node)
		// gets it without waiting for the keepalive gossip tick.
		if frame := buildNetShareFrame(rec); frame != nil {
			for _, addr := range GlobalSessions.EstablishedAddrs() {
				if s := GlobalSessions.GetByAddr(addr); s != nil && s.Established() {
					_ = sendPacket(GlobalConn, addr, s, frame)
				}
			}
		}
		log.Printf("[admin] applied signed net-%s of %s for network %q (seq %d, changed=%v)",
			rec.Action, rec.PubKey[:min(12, len(rec.PubKey))], rec.NetworkName, rec.Seq, changed)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "action": rec.Action, "changed": changed})
	})

	// List stored share records (the panel shows which devices are shared into
	// which networks, and derives the next Seq).
	mux.HandleFunc("/api/netshares", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, netShares.list())
	})

	// Multi-network management: /api/networks, /api/network-add, -remove, -set.
	registerMultinetAPI(mux)

	// Apply an admin-signed provision (overlay IP and/or friendly name for a
	// target node): verify, store, gossip to peers immediately, and apply if it
	// targets this node.
	mux.HandleFunc("/api/provision-signed", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		var rec SignedProvision
		if err := json.NewDecoder(r.Body).Decode(&rec); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if len(adminPubBytes()) == 0 {
			http.Error(w, "no admin public key configured on this node", http.StatusBadRequest)
			return
		}
		pub, ok := verifyProvision(rec)
		if !ok {
			http.Error(w, "signature verification failed", http.StatusUnauthorized)
			return
		}
		if !provisions.put(pub, rec) {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "changed": false})
			return
		}
		if rec.Name != "" {
			setPeerName(pub, rec.Name)
		}
		if pub == gKP.pub {
			applyProvisionSelf(rec)
		} else if rec.Address != "" && stripMask(normalizeOverlayAddr(rec.Address)) == myOverlayIP() {
			// The admin gave THIS node's address to another key: move off it.
			go resolveOverlayIPCollision("provision")
		}
		// Broadcast the signed record to every established peer right away so it
		// reaches the target quickly (keepalive gossip keeps re-flooding it).
		if frame := buildProvisionFrame(rec); frame != nil {
			for _, addr := range GlobalSessions.EstablishedAddrs() {
				if s := GlobalSessions.GetByAddr(addr); s != nil && s.Established() {
					_ = sendPacket(GlobalConn, addr, s, frame)
				}
			}
		}
		log.Printf("[admin] applied signed provision for key %s (addr=%q name=%q seq=%d)",
			peerKeyFingerprint(pub[:]), rec.Address, rec.Name, rec.Seq)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "changed": true})
	})

	// Zero-trust status and record submission (ztcore.go). GET returns the
	// mode, access rules, certificates and delegations this node holds; POST
	// {"kind": "delegation"|"cert"|"mode"|"acl", "record": {...}} verifies a
	// signed record against the admin key, stores it and floods it. Only
	// signed records are accepted, so this socket grants no authority by
	// itself.
	mux.HandleFunc("/api/zt", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			st := ztStatus()
			st["mode_holders"] = ztModeHolders()
			writeJSON(w, http.StatusOK, st)
		case http.MethodPost:
			var req struct {
				Kind   string          `json:"kind"`
				Record json.RawMessage `json:"record"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil || len(req.Record) == 0 {
				http.Error(w, "bad request", http.StatusBadRequest)
				return
			}
			kind, ok := ztKindByName(req.Kind)
			if !ok {
				http.Error(w, "unknown kind (use delegation, cert, mode or acl)", http.StatusBadRequest)
				return
			}
			if err := submitZTRecord(kind, req.Record); err != nil {
				http.Error(w, err.Error(), http.StatusConflict)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		default:
			http.Error(w, "GET or POST only", http.StatusMethodNotAllowed)
		}
	})

	// The address to certify a device for that may not be connected yet.
	mux.HandleFunc("/api/zt-address", func(w http.ResponseWriter, r *http.Request) {
		raw, err := base64.StdEncoding.DecodeString(r.URL.Query().Get("pubkey"))
		if err != nil || len(raw) != 32 {
			http.Error(w, "bad pubkey", http.StatusBadRequest)
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"address": ztAddressFor([32]byte(raw))})
	})

	// Store/serve the password-encrypted admin key blob. This node's admin panel
	// POSTs it on create and password change and GETs it to sign with the admin
	// password. It never leaves the node: another panel signs with a key of its
	// own, which the admin certifies (ztcore.go).
	mux.HandleFunc("/api/admin-key-sealed", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			blob := getSealedAdminKey()
			if blob == nil {
				http.Error(w, "no sealed admin key on this node", http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(blob)
		case http.MethodPost:
			blob, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
			// force=true: a local action. It may re-store a blob for the trusted
			// key regardless of epoch, or replace a STALE bare public key (no
			// sealed blob held) — but never switch a live admin key; see
			// storeSealedAdminKeyForce.
			if !storeSealedAdminKeyForce(blob, true, true) {
				http.Error(w, "rejected: older than the stored key, unsigned while a signed one is held, "+
					"a different admin key than this network's (factory-reset the node with APGO_RESET_ADMIN=1 to change it), "+
					"or not matching admin_key_fp", http.StatusConflict)
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		default:
			http.Error(w, "GET or POST only", http.StatusMethodNotAllowed)
		}
	})

	// Confirm an admin key a peer offered (adminoffer.go). The caller names the
	// fingerprint a person compared; only a key on offer right now qualifies.
	mux.HandleFunc("/api/trust-admin-key", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Fingerprint string `json:"fingerprint"`
		}
		if json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req) != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if err := trustOfferedAdminKey(req.Fingerprint); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	// Set (and auto-seed to peers) the trusted admin public key. The local
	// admin app calls this after `genkey`, so nodes that pinned it learn the
	// key itself over the tunnel, and others are offered it.
	mux.HandleFunc("/api/set-admin-pubkey", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			PubKey string `json:"pubkey"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.PubKey == "" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		raw, err := base64.StdEncoding.DecodeString(req.PubKey)
		if err != nil || !adminPubValid(raw) {
			http.Error(w, "bad pubkey", http.StatusBadRequest)
			return
		}
		// This socket is reachable by local processes, so it must not be a way
		// to take over a network's admin. Setting the SAME key is a no-op
		// refresh; a first key or a replacement for a stale bare key (no sealed
		// blob held) must match admin_key_fp when one is pinned; a node that
		// holds a live sealed blob never switches keys here (factory-reset it).
		if !adminSameKey(raw) {
			if adminKeySet() && getSealedAdminKey() != nil {
				http.Error(w, "this node already trusts a different admin key; factory-reset it (APGO_RESET_ADMIN=1) to change the admin key", http.StatusConflict)
				return
			}
			if pin := adminKeyPinned(); pin != "" && adminKeyFingerprint(raw) != pin {
				http.Error(w, "admin key does not match the pinned admin_key_fp "+pin, http.StatusConflict)
				return
			}
		}
		setAdminPub(raw, true)
		seedAdminKey()
		log.Printf("[admin] admin public key set locally and seeded to peers")
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	// Per-node IPv6 transport toggle. Persists a local override (survives
	// restarts) and reports whether a restart is needed to apply it (changing
	// IPv6 re-binds the UDP socket, so it takes effect on the next start).
	// Rendezvous discovery config (servers, credential, on/off). Lets the admin
	// panel on a CONTAINERIZED node -- where there is no desktop Settings
	// window -- point the node at a discovery server, or switch it off,
	// without editing YAML and redeploying. Persisted to node settings and
	// applied live (discovery.go).
	//
	// GET never returns the credential, only whether one is set, its scheme
	// and (for username/password) the username.
	//
	// POST fields, all optional:
	//   servers     []string  replaces the list; empty = back to config/env
	//   enabled     bool      the on/off switch
	//   user, pass  string    a new credential (see below)
	//   clear_auth  bool      drop the panel-set credential (back to config/env)
	//
	// A blank password KEEPS the current credential when the username is
	// blank or unchanged. Before this, saving the form without retyping the
	// password turned "user:pass" into the bare "user" -- which is then sent
	// as a Bearer token and refused with 401 -- and an empty username box
	// silently erased a configured token.
	// The panels' "Test" button beside the rendezvous fields (rendezvoustest.go).
	mux.HandleFunc("/api/rendezvous-test", handleRendezvousTest)
	mux.HandleFunc("/api/rendezvous-config", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			st := discoveryStatus()
			st["servers"] = st["rendezvous_servers"]
			st["enabled"] = st["rendezvous_on"]
			st["auth_set"] = st["rendezvous_auth_set"]
			st["auth_user"] = st["rendezvous_auth_user"]
			writeJSON(w, http.StatusOK, st)
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, "GET or POST only", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Servers   *[]string `json:"servers"`
			Enabled   *bool     `json:"enabled"`
			User      string    `json:"user"`
			Pass      string    `json:"pass"`
			ClearAuth bool      `json:"clear_auth"`
			// Kind is the sign-in the panel's selector chose: "basic"
			// (username + password) or "token". "" = an older panel; the
			// boxes are then read as before.
			Kind string `json:"kind"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		var servers *[]string
		if req.Servers != nil {
			clean := []string{}
			for _, s := range *req.Servers {
				s = strings.TrimSpace(s)
				if s == "" {
					continue
				}
				if !strings.HasPrefix(s, "http://") && !strings.HasPrefix(s, "https://") {
					http.Error(w, "rendezvous URLs must start with http:// or https://", http.StatusBadRequest)
					return
				}
				clean = append(clean, s)
			}
			servers = &clean
		}
		if err := checkCredentialKind(req.Kind, rendezvousCredential(), req.User, &req.Pass, req.ClearAuth); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		auth, err := resolveRendezvousCredential(rendezvousCredential(), req.User, req.Pass, req.ClearAuth)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		// Refuse, rather than accept a save that the rule would undo.
		proposed := loadNodeSettings()
		if servers != nil {
			proposed.RendezvousServers = servers
		}
		if auth != nil {
			proposed.RendezvousAuth = auth
		}
		if req.Enabled != nil {
			proposed.RendezvousOn = req.Enabled
		}
		if empty, why := discoveryWouldBeEmpty(proposed); empty {
			http.Error(w, "not saved: "+why+". Turn on trackers or the DHT first (Discovery & relays).", http.StatusConflict)
			return
		}
		if why := localRendezvousProblem(proposed); why != "" {
			http.Error(w, "not saved: "+why, http.StatusConflict)
			return
		}
		if err := saveNodeRendezvous(servers, auth, req.Enabled); err != nil {
			http.Error(w, "no persistent settings path configured on this node (set NODE_SETTINGS_FILE)", http.StatusBadRequest)
			return
		}
		recomputeDiscovery()
		st := discoveryStatus()
		log.Printf("[admin] rendezvous settings updated — %s", discoveryNow().summary())
		st["ok"] = true
		st["servers"] = st["rendezvous_servers"]
		st["enabled"] = st["rendezvous_on"]
		st["auth_set"] = st["rendezvous_auth_set"]
		st["auth_user"] = st["rendezvous_auth_user"]
		writeJSON(w, http.StatusOK, st)
	})

	// /api/discovery reports the DHT and both relay halves in one call, and
	// accepts the panel's changes. One endpoint rather than three because the
	// settings are interdependent — a public relay with the DHT off can never
	// be found, and showing those two switches in separate round-trips is how
	// a panel ends up letting an operator save that combination.
	mux.HandleFunc("/api/discovery", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, map[string]any{
				"dht":          dhtStatusSnapshot(gDHTKey),
				"public_relay": publicRelayStatusSnapshot(),
				"relay_client": relayClientStatusSnapshot(),
				"discovery":    discoveryStatus(),
			})
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, "GET or POST only", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			DHT         bool `json:"dht"`
			UseRelays   bool `json:"use_public_relays"`
			PublicRelay bool `json:"public_relay"`
			// Public-tracker announces. Optional: a panel that predates the
			// switch leaves it as it is.
			TrackersOn *bool `json:"trackers_on"`
			// Human strings, as typed into the panel: "5MB", "20mbit",
			// "200GB", "unlimited".
			UpLimit   string `json:"up_limit"`
			DownLimit string `json:"down_limit"`
			Quota     string `json:"quota"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		up, down, quota := parseRate(req.UpLimit), parseRate(req.DownLimit), parseRate(req.Quota)
		// A public relay with no rate limit at all is almost never what an
		// operator means, and it is not recoverable from once strangers find
		// it. Refuse rather than silently accepting an open commitment.
		if req.PublicRelay && up <= 0 && down <= 0 && quota <= 0 {
			http.Error(w, "set at least one limit (upload, download, or a period quota) before enabling the public relay",
				http.StatusBadRequest)
			return
		}
		// Refuse, rather than accept a save that the at-least-one-discovery-
		// method rule would undo (discovery.go).
		proposed := loadNodeSettings()
		proposed.DHT = &req.DHT
		if req.TrackersOn != nil {
			proposed.TrackersOn = req.TrackersOn
		}
		if empty, why := discoveryWouldBeEmpty(proposed); empty {
			http.Error(w, "not saved: "+why+". Keep trackers or the DHT on, or switch on a rendezvous server first.", http.StatusConflict)
			return
		}
		if why := localRendezvousProblem(proposed); why != "" {
			http.Error(w, "not saved: "+why, http.StatusConflict)
			return
		}
		if req.TrackersOn != nil {
			if err := saveNodeTrackersOn(*req.TrackersOn); err != nil {
				http.Error(w, "no persistent settings path configured on this node (set NODE_SETTINGS_FILE)", http.StatusBadRequest)
				return
			}
		}
		if err := saveNodeRelaySettings(req.DHT, req.UseRelays, req.PublicRelay, up, down, quota); err != nil {
			http.Error(w, "no persistent settings path configured on this node (set NODE_SETTINGS_FILE)", http.StatusBadRequest)
			return
		}
		log.Printf("[admin] discovery updated — dht=%v use_relays=%v public_relay=%v up=%s down=%s quota=%s",
			req.DHT, req.UseRelays, req.PublicRelay, formatRate(up), formatRate(down), formatRate(quota))
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":           true,
			"dht":          dhtStatusSnapshot(gDHTKey),
			"public_relay": publicRelayStatusSnapshot(),
			"relay_client": relayClientStatusSnapshot(),
			"discovery":    discoveryStatus(),
		})
	})

	mux.HandleFunc("/api/set-ipv6", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Enabled bool `json:"enabled"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if err := saveNodeIPv6(req.Enabled); err != nil {
			http.Error(w, "no persistent settings path configured on this node (set NODE_SETTINGS_FILE)", http.StatusBadRequest)
			return
		}
		log.Printf("[admin] IPv6 transport set to %v (applies on restart)", req.Enabled)
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": true, "ipv6": req.Enabled, "restart_required": req.Enabled != ipv6Enabled,
		})
	})

	// IdleTimeout: older panels never close their connections, and polled every
	// 3s they piled up by the thousand.
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, IdleTimeout: time.Minute}
	log.Printf("[control] admin control socket listening at %s", socketPath)
	if err := srv.Serve(ln); err != nil {
		log.Printf("[control] server stopped: %v", err)
	}
}

// topN returns at most the first n entries of s (for keeping the join QR small).
func topN(s []string, n int) []string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// --- exit (outproxy) views for the admin/UI --------------------------------

// ExitInfoView is the JSON view of one known exit node.
type ExitInfoView struct {
	OverlayIP string `json:"overlay_ip"`
	Name      string `json:"name"`
	KeyFP     string `json:"key_fp"`
	PubKey    string `json:"pubkey"`
	RttMs     int64  `json:"rtt_ms"` // -1 = not yet measured
	Reachable bool   `json:"reachable"`
	Selected  bool   `json:"selected"` // currently carrying this node's traffic
	Pinned    bool   `json:"pinned"`   // matches the configured pin
}

func currentExitPin() string {
	exitMu.Lock()
	defer exitMu.Unlock()
	return exitPin
}

// currentExitSummary describes the exit currently carrying traffic, or nil.
func currentExitSummary() map[string]any {
	exitMu.Lock()
	e := selectedExit
	var pub [32]byte
	var rtt int64
	if e != nil {
		pub, rtt = e.pub, e.rttMs
	}
	exitMu.Unlock()
	if e == nil {
		return nil
	}
	return map[string]any{
		"overlay_ip": resolvePeerIP(pub),
		"name":       resolvePeerName(pub),
		"key_fp":     peerKeyFingerprint(pub[:]),
		"rtt_ms":     rtt,
	}
}

// exitCandidateList snapshots every exit the mesh has advertised, for the
// "choose your exit" picker. Mutable exitInfo fields are copied under the
// lock; overlay IP / name resolution (which takes other locks) happens after.
func exitCandidateList() []ExitInfoView {
	type raw struct {
		pub       [32]byte
		addr      *net.UDPAddr
		rttMs     int64
		lastReply time.Time
		selected  bool
	}
	exitMu.Lock()
	pin := exitPin
	raws := make([]raw, 0, len(exitCandidates))
	for _, e := range exitCandidates {
		raws = append(raws, raw{
			pub: e.pub, addr: e.addr, rttMs: e.rttMs,
			lastReply: e.lastReply, selected: e == selectedExit,
		})
	}
	exitMu.Unlock()

	out := make([]ExitInfoView, 0, len(raws))
	for _, r := range raws {
		v := ExitInfoView{
			OverlayIP: resolvePeerIP(r.pub),
			Name:      resolvePeerName(r.pub),
			KeyFP:     peerKeyFingerprint(r.pub[:]),
			PubKey:    base64.StdEncoding.EncodeToString(r.pub[:]),
			RttMs:     -1,
			Selected:  r.selected,
			Pinned:    pin != "" && exitPinMatches(pin, r.pub),
		}
		if !r.lastReply.IsZero() {
			v.RttMs = r.rttMs
		}
		if s := GlobalSessions.GetByAddr(r.addr); s != nil && s.Established() &&
			time.Since(r.lastReply) <= 90*time.Second {
			v.Reachable = true
		}
		out = append(out, v)
	}
	return out
}
