package overlaymobile

// control.go implements a small local admin API served over a unix-domain
// socket on a shared volume. The separate overlay-admin container connects to
// it to list live sessions and revoke (kick) a peer. Nothing here is exposed
// on the network — access is gated by filesystem permissions on the socket.

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"os"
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
	// included in join info so a scanned QR configures matching crypto.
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
	Remote       string `json:"remote"`     // peer UDP endpoint (ip:port) — stable table key
	OverlayIP    string `json:"overlay_ip"` // announced or key-derived overlay address
	Name         string `json:"name"`       // friendly name the peer advertises, if any
	KeyFP        string `json:"key_fp"`     // short fingerprint of the peer static key
	PubKey       string `json:"pubkey"`     // base64 peer static key
	Role         string `json:"role"`       // "initiator" or "responder"
	Approved     bool   `json:"approved"`   // admission control: peer is admin-approved
	PostQuantum  bool   `json:"post_quantum"` // peer's advertised live PQ state
	Established  bool   `json:"established"`
	Exit         bool   `json:"exit"`        // peer advertises as an internet exit node
	ActiveExit   bool   `json:"active_exit"` // the exit THIS device currently egresses through
	Relayed      bool   `json:"relayed"`     // reachable only via a relay (no direct session)
	Via          string `json:"via"`         // relayed rows: the relaying node (overlay IP or endpoint)
	SinceUnix    int64  `json:"since_unix"`     // when the session was created
	LastSeenUnix int64  `json:"last_seen_unix"` // last inbound activity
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
// mayReceiveAdminSecrets reports whether a peer may be sent the sealed admin
// key or a rotated network config: it is approved, or this node isn't
// enforcing admission (same rule as the data plane — a network that has an
// admin key but has never approved anyone keeps working as before).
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
	// The admin PUBLIC key is public; the sealed (password-encrypted) private
	// key and rotated network configs go only to ADMITTED peers.
	peerAdmitted := mayReceiveAdminSecrets(s.peerStatic)
	send(buildPathReport(raddr)) // is there a machine in between? (forwarder.go)
	send(buildAdminSeed())
	// Zero-trust records first (delegations before what delegates signed);
	// an unadmitted peer gets only its own certificate (ztcore.go).
	peerKey := s.peerStatic
	for _, f := range ztFramesFor(&peerKey) {
		send(f)
	}
	if peerAdmitted {
		send(buildSealedKeyFrame())
	}
	send(buildNameAnnounce())
	// Our post-quantum state, now that the keepalive loop only re-sends it on
	// the once-a-minute tick (run.go): without this a new session showed no
	// PQ shield for up to a minute. Same as the desktop client.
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

func peerKeyFingerprint(pub []byte) string {
	h := sha256.Sum256(pub)
	return hex.EncodeToString(h[:6])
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
		info SessionInfo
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
	for i := range raws {
		raws[i].routed = ipLearning.RoutesVia(raws[i].addr)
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
		case isPrivateUDPAddr(a.addr) != isPrivateUDPAddr(b.addr):
			better = isPrivateUDPAddr(a.addr)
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
		// Prefer the peer's own announced overlay IP (authoritative, updates on
		// re-address); then the routing table; then an ADMIN-ASSIGNED address
		// from a provision (this is the case when a peer's keepalives haven't
		// reached us yet — e.g. behind a Wi-Fi NAT — but the admin's signed
		// provision has: we were showing the right name from the provision but a
		// key-derived IP because this path skipped the provision); then the
		// key-derived fallback.
		ip := peerOverlayIPByPub(r.key)
		if ip == "" {
			ip = ipLearning.OverlayIPFor(r.addr)
		}
		if ip == "" {
			if rec, ok := provisions.get(r.key); ok && rec.Address != "" {
				ip = stripMask(normalizeOverlayAddr(rec.Address))
				// Teach the routing table this mapping so traffic to the assigned
				// IP actually reaches this peer's endpoint (fixes "can't ping the
				// assigned IP" even though the peer is connected).
				if ip != "" && r.addr != nil {
					ipLearning.Learn(ip, r.addr)
				}
			}
		}
		if ip == "" && overlayCIDR != "" && r.key != ([32]byte{}) {
			if d, err := deriveOverlayIP(overlayCIDR, r.key); err == nil {
				ip = stripMask(d)
			}
		}
		info.OverlayIP = ip
		info.Name = peerNameByPub(r.key)
		info.Approved = admitted(r.key)
		info.PostQuantum = peerPQByPub(r.key)
		info.Exit, info.ActiveExit = exitStatusFor(r.key)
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
			if e.IP == "" || e.IP == myOverlayIP || directIPs[e.IP] || seen[e.IP] {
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
			if key != ([32]byte{}) {
				pq = peerPQByPub(key)
			}
			// pubKey is what the admin UI needs to ACT on this row — rename,
			// revoke and approve are all addressed to the full static key, and
			// a row without one can only be looked at.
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
				OverlayIP:    e.IP,
				Name:         name,
				KeyFP:        keyFP,
				PubKey:       pubKey,
				Approved:     admittedB64(pubKey),
				PostQuantum:  pq,
				Established:  false,
				Relayed:      true,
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
			if e.IP == myOverlayIP || listed[e.IP] {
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
				OverlayIP:    e.IP,
				Name:         name,
				KeyFP:        keyFP,
				PubKey:       pubKey,
				Approved:     admittedB64(pubKey),
				PostQuantum:  e.PQ,
				Established:  false,
				Relayed:      true,
				LastSeenUnix: e.Seen.Unix(),
			})
		}
	}

	// HEARD THROUGH THE MESH: nodes whose relayed control frames are arriving
	// right now, but which are in neither the routing table nor the roster.
	// A node that can dial out but never be dialled holds zero direct sessions,
	// so nothing gossips it and ip_learning drops it whenever traffic pauses —
	// leaving it reachable but absent from this list. Listed LAST so a direct
	// session or a real learned route always wins the row.
	// Mirrors client/control.go. See heard.go.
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
			if ip == myOverlayIP || listed[ip] {
				continue
			}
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
			if keyFP != "" && (keyFP == myFP || listedFPs[keyFP]) {
				continue
			}
			listed[ip] = true
			if keyFP != "" {
				listedFPs[keyFP] = true
			}
			out = append(out, SessionInfo{
				Remote:       "heard/" + ip,
				OverlayIP:    ip,
				Name:         name,
				KeyFP:        keyFP,
				PubKey:       pubKey,
				Approved:     admittedB64(pubKey),
				Established:  false,
				Relayed:      true,
				Via:          h.Via,
				LastSeenUnix: h.Seen.Unix(),
			})
		}
	}
	return collapseByDevice(out)
}

// collapseByDevice is the LAST word on "one device, one row".
//
// Four independent sources feed the list above — direct sessions, learned
// relay routes, the gossip'd roster, and mesh-heard nodes — and each dedupes
// itself against the ones before it. That works only while a device's IDENTITY
// resolves the same way in every source, and it does not always. A relay row's
// key is resolved by looking its overlay ADDRESS up in the provisions table, so
// a device whose address changed (re-provisioned, or a stale record from an
// earlier install) resolves to a different key — or to no key at all — and
// slips past every per-source check. The visible result is the one people
// actually report: the same phone or laptop listed twice, once "direct" and
// once "relayed", with a peer count larger than the number of devices they own.
//
// Rather than add a fifth special case, collapse once at the end on the
// strongest identity each row has, and keep the row that describes the path
// traffic is really taking: a direct session beats a relayed one, an
// established row beats a placeholder, and among equals the most recently seen
// wins. The losing row is not a separate connection — it is another view of the
// same device — so nothing is lost by hiding it, and the relay path underneath
// keeps working until the routing table stops choosing it.
//
// Identity gaps are filled from the row being dropped: a direct session that
// has not yet learned a peer's name or overlay address should not lose the ones
// the roster already knew.
func collapseByDevice(rows []SessionInfo) []SessionInfo {
	// identity returns the strongest stable key this row carries. Overlay IP
	// is the last resort ONLY: two rows for one device under two addresses is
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
	// better reports whether a should replace b as the row shown for a device.
	better := func(a, b SessionInfo) bool {
		if a.Relayed != b.Relayed {
			return !a.Relayed // a real path beats a relayed one
		}
		if a.Established != b.Established {
			return a.Established
		}
		return a.LastSeenUnix > b.LastSeenUnix
	}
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
		if drop.LastSeenUnix > keep.LastSeenUnix {
			keep.LastSeenUnix = drop.LastSeenUnix
		}
		return keep
	}

	at := map[string]int{} // identity -> index into out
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

func startControlServer(socketPath string) {
	// SINGLE-INSTANCE GUARD. This used to unconditionally os.Remove the
	// socket and listen — silently STEALING it from an already-running
	// client. The old process kept running headless (holding its utun, its
	// UDP port, and its node key), so the machine ended up with TWO overlay
	// identities fighting over one pinned overlay IP: the node handshakes
	// with itself, peers see an address conflict, and the shared log shows
	// every line twice. If the socket answers, another instance is alive —
	// refuse to start instead of shouldering past it.
	if conn, err := net.DialTimeout("unix", socketPath, time.Second); err == nil {
		conn.Close()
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
	// Owned by the socket directory's owner, mode 0660 (ctlsock_unix.go).
	secureControlSocket(socketPath)

	mux := http.NewServeMux()

	mux.HandleFunc("/api/info", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"overlay_ip":      myOverlayIP,
			"public_key":      base64.StdEncoding.EncodeToString(gKP.pub[:]),
			"key_fp":          peerKeyFingerprint(gKP.pub[:]),
			"friendly_name":   getMyFriendlyName(),
			"pending_address": getPendingAddress(),
			// admin_trusted: this node trusts a network admin public key (so the
			// network HAS an admin key), even if the encrypted blob for signing
			// hasn't synced here yet.
			"admin_trusted":  adminKeySet(),
			"admin_key_fp":   trustedAdminKeyFP(),
			"admin_key_offers": pendingAdminOffers(),
			// Admission control: whether the network gates new devices, and whether
			// THIS node has been approved (used by the mobile "pending" banner).
			"admission_required": admissionRequired(),
			"self_approved":      selfApproved(),
			// Current network-wide post-quantum state (admin-signed policy).
			"post_quantum": pqEnabled,
			"uptime_seconds":     int64(time.Since(nodeStartTime).Seconds()),
			// Distinct DEVICES, not sessions: a peer reached over both its LAN
			// and WAN address holds two established sessions, and the peer table
			// collapses those into one row. Counting addresses here made the
			// card disagree with the table underneath it.
			"sessions":           GlobalSessions.EstablishedPeerCount(),
			"session_routes":     len(GlobalSessions.EstablishedAddrs()),
			// How this device's NAT allocates external ports. "symmetric" means
			// peers behind their own NAT cannot punch to this phone and will
			// relay — the one diagnosis the app previously could not show.
			"nat":      natSummary(),
			"nat_type": natTypeLabel(),
		})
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

	// Generate a fresh random PSK ("base64:<32 bytes>") for the admin UI.
	mux.HandleFunc("/api/gen-psk", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"psk": generatePSK()})
	})

	// Current epoch of the applied network config (0 = original).
	mux.HandleFunc("/api/net-epoch", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"epoch": currentNetEpoch})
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
				if strings.TrimSpace(t) != "" {
					nonEmpty++
				}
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
		writeJSON(w, http.StatusOK, GlobalSessions.Snapshot())
	})

	// Join details for building a "join QR" on the admin panel. Contains the PSK,
	// so it is only ever served on the localhost/unix control socket and is gated
	// behind the admin login on the dashboard that renders the QR.
	mux.HandleFunc("/api/join-info", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			// Pin for the network admin key (adminpin.go).
			"admin_key_fp": trustedAdminKeyFP(),
			"zero_trust":         ztRequired(),
			"network_name":       gNetworkName,
			"psk":                gPSKString,
			"overlay_cidr":       overlayCIDR,
			"rendezvous_servers": joinRendezvousServers(),
			// The credential travels with the servers, or a scanned device
			// would be refused by an authenticated rendezvous server.
			"rendezvous_auth": joinRendezvousCredential(),
			// Top trackers so a scanned phone uses this network's discovery
			// (incl. any private tracker), capped to keep the QR scannable.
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
		if len(adminPub) == 0 {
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
		if len(adminPub) == 0 {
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
		} else if rec.Address != "" && stripMask(normalizeOverlayAddr(rec.Address)) == myOverlayIP {
			// The admin gave THIS device's address to another key: move off it.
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

	// Store/serve the password-encrypted admin key blob. The admin panel POSTs it
	// on create/password-change (distributing it network-wide); any node's admin
	// panel GETs it to sign with the admin password.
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
			// Push it to ADMITTED peers immediately (keepalive gossip keeps
			// re-flooding). Unapproved devices never receive the sealed key.
			sendToAdmittedPeers(buildSealedKeyFrame())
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
		// Seed it to every established peer right away.
		if frame := buildAdminSeed(); frame != nil {
			for _, addr := range GlobalSessions.EstablishedAddrs() {
				if s := GlobalSessions.GetByAddr(addr); s != nil && s.Established() {
					_ = sendPacket(GlobalConn, addr, s, frame)
				}
			}
		}
		log.Printf("[admin] admin public key set locally and seeded to peers")
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	})

	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Printf("[control] admin control socket listening at %s", socketPath)
	if err := srv.Serve(ln); err != nil {
		log.Printf("[control] server stopped: %v", err)
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// topN returns at most the first n entries of s (for keeping the join QR small).
func topN(s []string, n int) []string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
