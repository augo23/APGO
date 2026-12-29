package overlaymobile

// ztcore.go is ZERO-TRUST MODE: short-lived device certificates, delegated
// admin keys, and admin-signed access rules. It is kept IDENTICAL (apart from
// the package line) between the desktop client and the mobile core
// (ios/core/ztcore.go); the few build-specific hooks it needs are listed in
// zthooks.go of each tree.
//
// WHAT CHANGES WHEN IT IS ON
//
//   - Admission requires a valid DEVICE CERTIFICATE: an admin-signed record
//     binding a device's static key to its overlay address, its tags, whether
//     it may be an exit node, and an expiry (default 7 days). Approvals alone
//     no longer admit anyone, and enforcement is on from the first packet.
//   - The certificate's address is the ONLY address that key may use; claims,
//     derivation and learning no longer count.
//   - If an access-rule set (ACL) has been published, traffic between nodes is
//     default-deny and each node enforces the rules on what it RECEIVES, with
//     connection tracking so replies to its own connections come back.
//   - Trust-on-first-use of the admin key is off, the password-sealed admin
//     key is no longer gossiped, and public exits are not used or served.
//   - An unadmitted peer may only exchange self-verifying signed records and
//     the post-quantum negotiation with this node — nothing else.
//
// ADMIN KEYS
//
// The existing network admin key becomes the ROOT key. It can certify other
// ML-DSA-65 keys — one per admin device — as DELEGATES ("delegations"), and
// revoke them. A delegate signs everything day to day (approvals, revocations,
// address assignments, policy, node config, certificates, ACLs), so the root
// key can live offline. Root-only, whatever signs it: delegations themselves,
// the zero-trust mode switch, network name/PSK rotation, and network shares.
//
// A delegate-signed record carries an ENVELOPE in its existing "sig" field:
// "OVLYDLG1" + SHA-256(delegate public key) + the delegate's signature. Every
// existing record type therefore accepts delegate signatures with no format
// change, and nodes that predate this file simply fail to verify them.
//
// TURNING IT ON
//
// The mode record carries an enforce-after time. Before it, nodes log what
// they WOULD drop, so an admin can issue certificates to every device and
// watch for gaps before anything is cut off. Mixed networks work: enforcement
// is receiver-side, and a node too old to know about certificates can still
// be certified (its key is what is certified) and talk to enforcing nodes.

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cloudflare/circl/sign"
)

// ztFrame is the control-frame letter for every zero-trust record; the byte
// after it says which kind.
const ztFrame = 'J'

const (
	ztKindDelegation = 'd'
	ztKindCert       = 'c'
	ztKindMode       = 'm'
	ztKindACL        = 'a'
)

// ztSigEnvelope prefixes a delegate signature (see the file comment).
var ztSigEnvelope = []byte("OVLYDLG1")

// ztClockSkew is how far a certificate or delegation may be outside its
// validity window and still count, to absorb unsynchronised device clocks.
const ztClockSkew = 5 * time.Minute

// ztDefaultCertLifetime is used by renewers when the mode record names none.
const ztDefaultCertLifetime = 7 * 24 * time.Hour

// --- records ----------------------------------------------------------------

// SignedDelegation certifies (or revokes) an admin device's key. ROOT-signed.
type SignedDelegation struct {
	Action      string `json:"action"`       // "grant" | "revoke"
	DelegatePub string `json:"delegate_pub"` // base64(std) ML-DSA-65 public key
	Name        string `json:"name"`
	NotBefore   int64  `json:"not_before"` // unix seconds
	NotAfter    int64  `json:"not_after"`  // unix seconds
	Serial      int64  `json:"serial"`     // higher wins (wall-clock ns at signing)
	Net         string `json:"net"`        // network tag (netbind.go): valid only on that network
	Sig         string `json:"sig"`
}

// SignedDeviceCert binds a device's static key to its address and rights.
type SignedDeviceCert struct {
	PubKey    string   `json:"pubkey"` // base64(std) 32-byte X25519 static key
	OverlayIP string   `json:"overlay_ip"`
	Name      string   `json:"name"`
	Tags      []string `json:"tags"`
	Exit      bool     `json:"exit"` // may act as an exit node
	NotBefore int64    `json:"not_before"`
	NotAfter  int64    `json:"not_after"`
	Serial    int64    `json:"serial"`
	Net       string   `json:"net"` // network tag (netbind.go): valid only on that network
	Sig       string   `json:"sig"`
}

// SignedZTMode is the network-wide switch. ROOT-signed.
type SignedZTMode struct {
	Enabled      bool   `json:"enabled"`
	EnforceAfter int64  `json:"enforce_after"` // unix seconds; before it, warn only
	CertLifetime int64  `json:"cert_lifetime"` // seconds; guidance for renewers
	Epoch        int64  `json:"epoch"`
	Ts           int64  `json:"ts"`
	Net          string `json:"net"` // network tag (netbind.go): valid only on that network
	Sig          string `json:"sig"`
}

// ACLRule allows traffic FROM peers matching From TO nodes matching To.
//
//	From: "*" | "tag:<tag>" | "ip:<overlay IPv4>"
//	To:   "*" | "tag:<tag>" | "ip:<overlay IPv4>" | "internet" (via an exit)
//	Proto: "*" | "tcp" | "udp" | "icmp"
//	Ports: "*" | "22" | "22,443,8000-8100" (destination ports; tcp/udp only)
type ACLRule struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Proto string `json:"proto"`
	Ports string `json:"ports"`
}

// SignedACL is the network's access-rule set. Absent = every certified device
// may reach every other; present = default-deny plus these rules.
type SignedACL struct {
	Rules []ACLRule `json:"rules"`
	Epoch int64     `json:"epoch"`
	Ts    int64     `json:"ts"`
	Net   string    `json:"net"` // network tag (netbind.go): valid only on that network
	Sig   string    `json:"sig"`
}

// --- canonical signing strings (MUST match admin/desktop ztsign.go) ---------

// ztField escapes free text so it cannot forge a field boundary.
func ztField(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "%", "%25"), "|", "%7C")
}

func canonicalDelegation(d SignedDelegation) string {
	return fmt.Sprintf("OVLYDELEG2|%s|%s|%s|%s|%d|%d|%d",
		d.Net, d.Action, d.DelegatePub, ztField(d.Name), d.NotBefore, d.NotAfter, d.Serial)
}

func canonicalDeviceCert(c SignedDeviceCert) string {
	exit := 0
	if c.Exit {
		exit = 1
	}
	return fmt.Sprintf("OVLYCERT2|%s|%s|%s|%s|%s|%d|%d|%d|%d",
		c.Net, c.PubKey, c.OverlayIP, ztField(c.Name), strings.Join(normalizeTags(c.Tags), ","),
		exit, c.NotBefore, c.NotAfter, c.Serial)
}

func canonicalZTMode(m SignedZTMode) string {
	return fmt.Sprintf("OVLYZTMODE2|%s|%t|%d|%d|%d|%d", m.Net, m.Enabled, m.EnforceAfter, m.CertLifetime, m.Epoch, m.Ts)
}

func canonicalACL(a SignedACL) string {
	parts := make([]string, 0, len(a.Rules))
	for _, r := range a.Rules {
		parts = append(parts, r.From+">"+r.To+">"+r.Proto+">"+r.Ports)
	}
	return fmt.Sprintf("OVLYACL2|%s|%d|%d|%s", a.Net, a.Epoch, a.Ts, strings.Join(parts, ";"))
}

// normalizeTags lowercases, drops invalid and duplicate tags, and sorts. A tag
// is 1-32 chars of [a-z0-9._-].
func normalizeTags(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, t := range in {
		t = strings.ToLower(strings.TrimSpace(t))
		if !validTag(t) || seen[t] {
			continue
		}
		seen[t] = true
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

func validTag(t string) bool {
	if t == "" || len(t) > 32 {
		return false
	}
	for _, c := range t {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// validACLRule checks a rule's syntax (which also guarantees it cannot
// contain the canonical string's delimiters).
func validACLRule(r ACLRule) error {
	sel := func(s string, allowInternet bool) bool {
		switch {
		case s == "*":
			return true
		case s == "internet":
			return allowInternet
		case strings.HasPrefix(s, "tag:"):
			return validTag(s[4:])
		case strings.HasPrefix(s, "ip:"):
			ip := net.ParseIP(s[3:])
			return ip != nil && ip.To4() != nil && ip.To4().String() == s[3:]
		}
		return false
	}
	if !sel(r.From, false) {
		return fmt.Errorf("bad 'from' %q (use *, tag:NAME or ip:A.B.C.D)", r.From)
	}
	if !sel(r.To, true) {
		return fmt.Errorf("bad 'to' %q (use *, tag:NAME, ip:A.B.C.D or internet)", r.To)
	}
	switch r.Proto {
	case "*", "tcp", "udp", "icmp":
	default:
		return fmt.Errorf("bad protocol %q (use *, tcp, udp or icmp)", r.Proto)
	}
	if _, err := parsePortSet(r.Ports); err != nil {
		return err
	}
	return nil
}

type portRange struct{ lo, hi uint16 }

// parsePortSet parses "*" (nil = any) or "22,443,8000-8100".
func parsePortSet(s string) ([]portRange, error) {
	if s == "*" {
		return nil, nil
	}
	if s == "" {
		return nil, errors.New("empty port list (use * for any)")
	}
	var out []portRange
	for _, p := range strings.Split(s, ",") {
		lo, hi, isRange := strings.Cut(p, "-")
		a, err := strconv.ParseUint(lo, 10, 16)
		if err != nil || a == 0 {
			return nil, fmt.Errorf("bad port %q", p)
		}
		b := a
		if isRange {
			if b, err = strconv.ParseUint(hi, 10, 16); err != nil || b < a {
				return nil, fmt.Errorf("bad port range %q", p)
			}
		}
		out = append(out, portRange{uint16(a), uint16(b)})
	}
	return out, nil
}

// --- signature envelope -----------------------------------------------------

// ztDelegateFP is the 32-byte identifier of a delegate key.
func ztDelegateFP(raw []byte) [32]byte { return sha256.Sum256(raw) }

// ztSplitEnvelope returns the delegate fingerprint and inner signature if sig
// is a delegate envelope.
func ztSplitEnvelope(sig []byte) (fp [32]byte, inner []byte, ok bool) {
	n := len(ztSigEnvelope)
	if len(sig) <= n+32 || !bytes.HasPrefix(sig, ztSigEnvelope) {
		return fp, nil, false
	}
	copy(fp[:], sig[n:n+32])
	return fp, sig[n+32:], true
}

// ztIsEnvelope reports whether a decoded signature is a delegate envelope.
func ztIsEnvelope(sig []byte) bool {
	_, _, ok := ztSplitEnvelope(sig)
	return ok
}

// ztVerifyDelegated verifies a delegate-envelope signature: the delegate must
// hold a current, unrevoked delegation from the root key.
func ztVerifyDelegated(msg, sig []byte) bool {
	fp, inner, ok := ztSplitEnvelope(sig)
	if !ok {
		return false
	}
	zt.mu.RLock()
	d, have := zt.delegations[fp]
	zt.mu.RUnlock()
	if !have || !d.validAt(time.Now()) {
		return false
	}
	return sigVerify(d.pk, msg, inner)
}

// ztSignerOf returns the delegate that produced sig (zero = the root key).
func ztSignerOf(sig []byte) [32]byte {
	fp, _, _ := ztSplitEnvelope(sig)
	return fp
}

// --- state ------------------------------------------------------------------

type ztDelegation struct {
	rec SignedDelegation
	pk  sign.PublicKey
}

func (d ztDelegation) validAt(now time.Time) bool {
	if d.rec.Action != "grant" {
		return false
	}
	u := now.Unix()
	skew := int64(ztClockSkew / time.Second)
	return u+skew >= d.rec.NotBefore && u-skew <= d.rec.NotAfter
}

type ztCert struct {
	rec    SignedDeviceCert
	pub    [32]byte
	tags   map[string]bool
	signer [32]byte // zero = root
}

type ztACL struct {
	rec   SignedACL
	rules []ztRule
}

type ztRule struct {
	ACLRule
	ports []portRange
}

type ztState struct {
	mu          sync.RWMutex
	delegations map[[32]byte]ztDelegation
	certs       map[[32]byte]ztCert
	mode        *SignedZTMode
	acl         *ztACL
	path        string
}

var zt = &ztState{
	delegations: map[[32]byte]ztDelegation{},
	certs:       map[[32]byte]ztCert{},
}

// ztLocalRequired is set by local configuration (zero_trust in the config or
// join QR, ZERO_TRUST=1, or a trust directory): this node behaves as if the
// network had switched zero-trust on, from its first packet, and never falls
// back to trust-on-first-use.
var ztLocalRequired atomic.Bool

// resetZTState forgets every zero-trust record (profile switch on mobile,
// factory reset, tests).
func resetZTState() {
	zt.mu.Lock()
	zt.delegations = map[[32]byte]ztDelegation{}
	zt.certs = map[[32]byte]ztCert{}
	zt.mode = nil
	zt.acl = nil
	zt.path = ""
	zt.mu.Unlock()
	ztLocalRequired.Store(false)
	ztFlows.reset()
	ztTrialReset()
}

// ztRequired reports whether this node runs under zero-trust rules at all
// (switched on network-wide, even if not yet enforced, or required locally).
// It is what turns off trust-on-first-use and sealed-key gossip.
func ztRequired() bool {
	if ztLocalRequired.Load() {
		return true
	}
	zt.mu.RLock()
	defer zt.mu.RUnlock()
	return zt.mode != nil && zt.mode.Enabled
}

// ztActive reports whether zero-trust rules are ENFORCED right now.
//
// A node that requires them locally enforces from its first packet, before it
// has heard of any mode. Only the root admin key can end that, by switching the
// mode off for the network: certificates are no longer renewed then, so a node
// that went on asking for them would cut itself off from everyone.
func ztActive() bool {
	zt.mu.RLock()
	m := zt.mode
	zt.mu.RUnlock()
	if ztLocalRequired.Load() {
		return m == nil || m.Enabled
	}
	return m != nil && m.Enabled && time.Now().Unix() >= m.EnforceAfter
}

// ztWarnOnly reports whether the mode is on but its enforce-after time has not
// arrived: nodes log what they would drop.
func ztWarnOnly() bool {
	if ztLocalRequired.Load() {
		return false
	}
	return ztRequired() && !ztActive()
}

// ztEnforceAfter is when the network starts enforcing (Unix seconds), or 0 if
// zero trust is not switched on.
func ztEnforceAfter() int64 {
	zt.mu.RLock()
	defer zt.mu.RUnlock()
	if zt.mode == nil || !zt.mode.Enabled {
		return 0
	}
	return zt.mode.EnforceAfter
}

// ztCertFor returns pub's current, valid certificate.
func ztCertFor(pub [32]byte) (ztCert, bool) {
	zt.mu.RLock()
	c, ok := zt.certs[pub]
	var d ztDelegation
	haveD := true
	if ok && c.signer != ([32]byte{}) {
		d, haveD = zt.delegations[c.signer]
	}
	zt.mu.RUnlock()
	if !ok {
		return c, false
	}
	now := time.Now()
	u := now.Unix()
	skew := int64(ztClockSkew / time.Second)
	if u+skew < c.rec.NotBefore || u-skew > c.rec.NotAfter {
		return c, false
	}
	if c.signer != ([32]byte{}) && (!haveD || !d.validAt(now)) {
		return c, false // its delegate was revoked or expired
	}
	if revoked.isRevoked(pub) || revocations.isRevoked(pub) {
		return c, false
	}
	return c, true
}

// ztCertValid reports whether pub holds a valid certificate.
func ztCertValid(pub [32]byte) bool {
	_, ok := ztCertFor(pub)
	return ok
}

// ztAdmitted is admitted() under zero trust.
func ztAdmitted(pub [32]byte) bool {
	if pub == gKP.pub {
		return true
	}
	return ztCertValid(pub)
}

// ztOwnsIP reports whether pub may use overlay address ip: only the address
// its certificate names.
func ztOwnsIP(pub [32]byte, ip string) bool {
	c, ok := ztCertFor(pub)
	return ok && c.rec.OverlayIP == ip
}

// ztMayExit reports whether pub's certificate allows it to be an exit node.
func ztMayExit(pub [32]byte) bool {
	c, ok := ztCertFor(pub)
	return ok && c.rec.Exit
}

// ztControlAllowed decides whether a control frame of type kind from a peer
// is processed. Under zero trust an unadmitted peer gets only the signed,
// self-verifying records (so it can receive its certificate and the admin's
// decisions) and the post-quantum negotiation its session needs.
func ztControlAllowed(kind byte, peer [32]byte, havePeer bool) bool {
	if !ztActive() {
		return true
	}
	switch kind {
	case ztFrame, 'V', 'W', 'Y', 'G', 'D', 'F', 'S', 'M', 'm', pqResetFrame:
		return true
	case 'N':
		return true // only ever a claim, see ztNotePeerName
	case 'P':
		// Admin key seeding is safe only against a pin: the pin is what
		// authenticates the key, so any peer may deliver it. With no pin
		// (trust-on-first-use) it is refused.
		pin := adminKeyPinned()
		return pin != "" && pin != adminKeyPinInvalid
	case 'Q':
		// The sealed admin key never travels under zero trust.
		return false
	}
	return havePeer && ztAdmitted(peer)
}

// ztMayTell reports whether a control frame may be SENT to a peer. A device
// that knows the network key but was not admitted connects like any other, and
// used to be told the names, addresses and settings of every device and where
// services run. It gets what it needs to be admitted, and what is about itself.
func ztMayTell(frame []byte, peer [32]byte) bool {
	n := len(ctlMagic)
	if len(frame) <= n || !bytes.HasPrefix(frame, ctlMagic) || !ztActive() || ztAdmitted(peer) {
		return true
	}
	switch frame[n] {
	case 'N':
		// Our name: a device that is waiting itself says who it is, so that the
		// person who approves it can tell.
		return !ztCertValid(gKP.pub)
	case 'V', 'Y', 'D', 'F':
		// Records about one device. The key is base64 in all of them.
		return bytes.Contains(frame[n:], []byte(base64.StdEncoding.EncodeToString(peer[:])))
	case 'S', 'T', 'E', 'I', pathFrame:
		return false // shares, the directory, exits, service copies, our addresses
	}
	return true
}

// ztWelcome tells a device that has just been admitted what was withheld until
// now, rather than leaving it to the slow periodic refresh.
func ztWelcome(pub [32]byte) {
	if GlobalSessions == nil || GlobalConn == nil || pub == gKP.pub || !ztActive() || !ztCertValid(pub) {
		return
	}
	for _, a := range GlobalSessions.EstablishedAddrs() {
		if s := GlobalSessions.GetByAddr(a); s != nil && s.Established() && s.peerStatic == pub {
			forgetRecordsSent(pub)
			syncAdminStateTo(a)
			return // one route is enough
		}
	}
}

// ztClaimedNames holds what devices that are not admitted call themselves. It
// is shown beside a request to join, and used for nothing else.
var ztClaimedNames = struct {
	sync.Mutex
	m map[[32]byte]string
}{m: map[[32]byte]string{}}

// ztNotePeerName records the name a peer announced.
func ztNotePeerName(pub [32]byte, name string) {
	if !ztActive() || ztAdmitted(pub) {
		setPeerName(pub, name)
		return
	}
	if name = sanitizeName(name); name == "" {
		return
	}
	ztClaimedNames.Lock()
	defer ztClaimedNames.Unlock()
	if len(ztClaimedNames.m) >= 256 {
		clear(ztClaimedNames.m)
	}
	ztClaimedNames.m[pub] = name
}

// ztClaimedName is the name an unadmitted device gave itself, or "".
func ztClaimedName(pub [32]byte) string {
	if ztAdmitted(pub) {
		return ""
	}
	ztClaimedNames.Lock()
	defer ztClaimedNames.Unlock()
	return ztClaimedNames.m[pub]
}

// ztAdmittedName names an admitted device that has not told its name since: it
// repeats that only every few minutes. The name is the one in its certificate, or
// else the one it gave itself before it was admitted.
func ztAdmittedName(pub [32]byte) string {
	c, ok := ztCertFor(pub)
	if !ok || c.rec.Name != "" {
		return c.rec.Name
	}
	ztClaimedNames.Lock()
	defer ztClaimedNames.Unlock()
	return ztClaimedNames.m[pub]
}

// --- verification and storage ----------------------------------------------

func ztDecodeSig(s string) ([]byte, bool) {
	b, err := base64.StdEncoding.DecodeString(s)
	return b, err == nil && len(b) > 0
}

// verifyDelegation checks a ROOT signature over a delegation.
func verifyDelegation(d SignedDelegation) (ztDelegation, bool) {
	if !networkTagAccepted(d.Net) {
		return ztDelegation{}, false // signed for another network
	}
	if d.Action != "grant" && d.Action != "revoke" {
		return ztDelegation{}, false
	}
	raw, err := base64.StdEncoding.DecodeString(d.DelegatePub)
	if err != nil || !adminPubValid(raw) {
		return ztDelegation{}, false
	}
	sig, ok := ztDecodeSig(d.Sig)
	if !ok || !adminVerifyRoot([]byte(canonicalDelegation(d)), sig) {
		return ztDelegation{}, false
	}
	pk, err := adminSig.UnmarshalBinaryPublicKey(raw)
	if err != nil {
		return ztDelegation{}, false
	}
	return ztDelegation{rec: d, pk: pk}, true
}

func verifyDeviceCert(c SignedDeviceCert) (ztCert, bool) {
	if !networkTagAccepted(c.Net) {
		return ztCert{}, false // signed for another network
	}
	raw, err := base64.StdEncoding.DecodeString(c.PubKey)
	if err != nil || len(raw) != 32 {
		return ztCert{}, false
	}
	ip := net.ParseIP(c.OverlayIP)
	if ip == nil || ip.To4() == nil || ip.To4().String() != c.OverlayIP {
		return ztCert{}, false
	}
	if c.NotAfter <= c.NotBefore {
		return ztCert{}, false
	}
	sig, ok := ztDecodeSig(c.Sig)
	if !ok || !adminVerify([]byte(canonicalDeviceCert(c)), sig) {
		return ztCert{}, false
	}
	out := ztCert{rec: c, tags: map[string]bool{}, signer: ztSignerOf(sig)}
	copy(out.pub[:], raw)
	out.rec.Tags = normalizeTags(c.Tags)
	for _, t := range out.rec.Tags {
		out.tags[t] = true
	}
	return out, true
}

func verifyZTMode(m SignedZTMode) bool {
	if !networkTagAccepted(m.Net) {
		return false // signed for another network
	}
	sig, ok := ztDecodeSig(m.Sig)
	return ok && adminVerifyRoot([]byte(canonicalZTMode(m)), sig)
}

func verifyACL(a SignedACL) (*ztACL, bool) {
	if !networkTagAccepted(a.Net) {
		return nil, false // signed for another network
	}
	out := &ztACL{rec: a}
	for _, r := range a.Rules {
		if validACLRule(r) != nil {
			return nil, false
		}
		ports, _ := parsePortSet(r.Ports)
		out.rules = append(out.rules, ztRule{ACLRule: r, ports: ports})
	}
	sig, ok := ztDecodeSig(a.Sig)
	if !ok || !adminVerify([]byte(canonicalACL(a)), sig) {
		return nil, false
	}
	return out, true
}

// applyZTRecord verifies one record (kind + JSON) and stores it if it is new.
// It reports whether the stored state changed.
// errZTOtherNetwork: the record names a network this node is not on.
var errZTOtherNetwork = errors.New("signed for a different network (or by a panel whose client predates network binding)")

func applyZTRecord(kind byte, payload []byte) (bool, error) {
	if !adminKeySet() {
		return false, errors.New("no network admin key is trusted yet")
	}
	changed := false
	switch kind {
	case ztKindDelegation:
		var d SignedDelegation
		if json.Unmarshal(payload, &d) != nil {
			return false, errors.New("malformed delegation")
		}
		if !networkTagAccepted(d.Net) {
			return false, errZTOtherNetwork
		}
		v, ok := verifyDelegation(d)
		if !ok {
			return false, errors.New("delegation is not signed by the root admin key")
		}
		fp := ztDelegateFP(mustB64(d.DelegatePub))
		zt.mu.Lock()
		if cur, have := zt.delegations[fp]; !have || d.Serial > cur.rec.Serial {
			zt.delegations[fp] = v
			changed = true
		}
		zt.mu.Unlock()
		if changed {
			log.Printf("[zt] delegation %s for admin device %q (%s)", d.Action, d.Name, shortFP(fp[:]))
		}
	case ztKindCert:
		var c SignedDeviceCert
		if json.Unmarshal(payload, &c) != nil {
			return false, errors.New("malformed certificate")
		}
		if !networkTagAccepted(c.Net) {
			return false, errZTOtherNetwork
		}
		v, ok := verifyDeviceCert(c)
		if !ok {
			return false, errors.New("certificate is malformed or not signed by an admin key")
		}
		zt.mu.Lock()
		if cur, have := zt.certs[v.pub]; !have || c.Serial > cur.rec.Serial {
			zt.certs[v.pub] = v
			changed = true
		}
		zt.mu.Unlock()
		if changed {
			ipBindings.ForgetVerdicts() // cached ownership verdicts predate this cert
			go ztWelcome(v.pub)
		}
	case ztKindMode:
		var m SignedZTMode
		if json.Unmarshal(payload, &m) != nil {
			return false, errors.New("malformed mode record")
		}
		if !networkTagAccepted(m.Net) {
			return false, errZTOtherNetwork
		}
		if !verifyZTMode(m) {
			return false, errors.New("zero-trust mode must be signed by the root admin key")
		}
		zt.mu.Lock()
		if zt.mode == nil || m.Epoch > zt.mode.Epoch {
			mm := m
			zt.mode = &mm
			changed = true
		}
		zt.mu.Unlock()
		if changed {
			if m.Enabled {
				log.Printf("[zt] zero-trust mode ON network-wide (enforced from %s)", time.Unix(m.EnforceAfter, 0).Format(time.RFC3339))
			} else {
				log.Printf("[zt] zero-trust mode switched OFF network-wide")
			}
			ipBindings.ForgetVerdicts()
		}
	case ztKindACL:
		var a SignedACL
		if json.Unmarshal(payload, &a) != nil {
			return false, errors.New("malformed access rules")
		}
		if !networkTagAccepted(a.Net) {
			return false, errZTOtherNetwork
		}
		v, ok := verifyACL(a)
		if !ok {
			return false, errors.New("access rules are malformed or not signed by an admin key")
		}
		zt.mu.Lock()
		if zt.acl == nil || a.Epoch > zt.acl.rec.Epoch {
			zt.acl = v
			changed = true
		}
		zt.mu.Unlock()
		if changed {
			log.Printf("[zt] access rules updated (%d rule(s))", len(a.Rules))
		}
	default:
		return false, fmt.Errorf("unknown zero-trust record kind %q", kind)
	}
	if changed {
		zt.save()
	}
	return changed, nil
}

func mustB64(s string) []byte {
	b, _ := base64.StdEncoding.DecodeString(s)
	return b
}

func shortFP(b []byte) string {
	if len(b) < 6 {
		return ""
	}
	return fmt.Sprintf("%x", b[:6])
}

// --- persistence ------------------------------------------------------------

type ztFile struct {
	Delegations []SignedDelegation `json:"delegations"`
	Certs       []SignedDeviceCert `json:"certs"`
	Mode        *SignedZTMode      `json:"mode,omitempty"`
	ACL         *SignedACL         `json:"acl,omitempty"`
}

// ztStatePath picks where zero-trust records persist: ZT_STATE_FILE, else
// the trust directory, else beside the approvals file.
func ztStatePath() string {
	if p := os.Getenv("ZT_STATE_FILE"); p != "" {
		return p
	}
	if d := ztTrustDir(); d != "" {
		return filepath.Join(d, "zt-state.json")
	}
	if a := os.Getenv("APPROVALS_FILE"); a != "" {
		return filepath.Join(filepath.Dir(a), "zt-state.json")
	}
	return ""
}

func (s *ztState) snapshot() ztFile {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var f ztFile
	for _, d := range s.delegations {
		f.Delegations = append(f.Delegations, d.rec)
	}
	for _, c := range s.certs {
		f.Certs = append(f.Certs, c.rec)
	}
	if s.mode != nil {
		m := *s.mode
		f.Mode = &m
	}
	if s.acl != nil {
		a := s.acl.rec
		f.ACL = &a
	}
	sort.Slice(f.Delegations, func(i, j int) bool { return f.Delegations[i].Serial < f.Delegations[j].Serial })
	sort.Slice(f.Certs, func(i, j int) bool { return f.Certs[i].PubKey < f.Certs[j].PubKey })
	return f
}

func (s *ztState) save() {
	s.mu.RLock()
	path := s.path
	s.mu.RUnlock()
	if path == "" {
		return
	}
	data, err := json.MarshalIndent(s.snapshot(), "", "  ")
	if err != nil {
		return
	}
	tmp := path + ".tmp"
	if writeFileNoFollow(tmp, data, 0o644) == nil {
		_ = os.Rename(tmp, path)
	}
}

// loadZTState reads persisted records, re-verifying every one against the
// trusted admin key (delegations first, since certificates and rules may be
// signed by a delegate). Call after the admin key is loaded, and again when a
// key is adopted later.
func loadZTState() {
	path := ztStatePath()
	zt.mu.Lock()
	zt.path = path
	zt.mu.Unlock()
	if path == "" {
		return
	}
	data, err := readStateFile(path)
	if os.IsNotExist(err) && ztTrustDir() != "" {
		// First start with a trust directory: take the records over from beside
		// the approvals file. Every one is verified below, wherever it is from.
		if a := os.Getenv("APPROVALS_FILE"); a != "" {
			data, err = readStateFile(filepath.Join(filepath.Dir(a), "zt-state.json"))
		}
	}
	if err != nil {
		return
	}
	var f ztFile
	if json.Unmarshal(data, &f) != nil {
		log.Printf("[zt] %s is not valid JSON; ignoring it", path)
		return
	}
	n := 0
	apply := func(kind byte, v any) {
		b, err := json.Marshal(v)
		if err != nil {
			return
		}
		if _, err := applyZTRecord(kind, b); err == nil {
			n++
		}
	}
	for _, d := range f.Delegations {
		apply(ztKindDelegation, d)
	}
	if f.Mode != nil {
		apply(ztKindMode, *f.Mode)
	}
	if f.ACL != nil {
		apply(ztKindACL, *f.ACL)
	}
	for _, c := range f.Certs {
		apply(ztKindCert, c)
	}
	if n > 0 {
		log.Printf("[zt] loaded %d zero-trust record(s) from %s", n, path)
	}
}

// --- gossip -----------------------------------------------------------------

func buildZTFrame(kind byte, v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	out := append([]byte(nil), ctlMagic...)
	out = append(out, ztFrame, kind)
	return append(out, b...)
}

// ztFrames returns every stored record as gossip frames, delegations first.
func ztFrames() [][]byte { return ztFramesFor(nil) }

// ztFramesFor returns the records a given peer may receive (nil = all).
//
// Under zero trust an UNADMITTED peer gets only what it needs to become
// admitted — the delegations, the mode switch and its OWN certificate — not
// the rest of the network's certificates (every device's name, address and
// tags) or its access rules.
func ztFramesFor(peer *[32]byte) [][]byte {
	f := zt.snapshot()
	restricted := peer != nil && ztRequired() && !ztAdmitted(*peer)
	own := ""
	if peer != nil {
		own = base64.StdEncoding.EncodeToString(peer[:])
	}
	var out [][]byte
	for _, d := range f.Delegations {
		out = append(out, buildZTFrame(ztKindDelegation, d))
	}
	if f.Mode != nil {
		out = append(out, buildZTFrame(ztKindMode, *f.Mode))
	}
	if f.ACL != nil && !restricted {
		out = append(out, buildZTFrame(ztKindACL, *f.ACL))
	}
	for _, c := range f.Certs {
		if !restricted || c.PubKey == own {
			out = append(out, buildZTFrame(ztKindCert, c))
		}
	}
	return out
}

// ztFlood sends frames to every established peer. A certificate or rule set
// only goes to peers allowed to see it (see ztFramesFor).
func ztFlood(frames [][]byte) {
	if GlobalSessions != nil {
		ztFloodTo(GlobalSessions.EstablishedAddrs(), frames, false)
	}
}

// ztFloodTo sends frames to targets. repeat marks the periodic refresh, which
// leaves out what a peer already has (recordsync.go).
func ztFloodTo(targets peerAddrs, frames [][]byte, repeat bool) {
	if GlobalSessions == nil || GlobalConn == nil || len(frames) == 0 {
		return
	}
	for _, addr := range targets {
		s := GlobalSessions.GetByAddr(addr)
		if s == nil || !s.Established() {
			continue
		}
		restricted := ztRequired() && !ztAdmitted(s.peerStatic)
		for _, f := range frames {
			if f == nil || (restricted && !ztFrameForStranger(f, s.peerStatic)) {
				continue
			}
			if repeat {
				sendRecord(addr, s, f)
			} else {
				_ = sendPacket(GlobalConn, addr, s, f)
			}
		}
	}
}

// ztFrameForStranger reports whether a 'J' frame may go to an unadmitted peer.
func ztFrameForStranger(frame []byte, peer [32]byte) bool {
	n := len(ctlMagic) + 1
	if len(frame) <= n {
		return false
	}
	switch frame[n] {
	case ztKindDelegation, ztKindMode:
		return true
	case ztKindCert:
		var c SignedDeviceCert
		return json.Unmarshal(frame[n+1:], &c) == nil && c.PubKey == base64.StdEncoding.EncodeToString(peer[:])
	}
	return false
}

// gossipZT re-floods every record (periodic safety net).
func gossipZT(targets peerAddrs) { ztFloodTo(targets, ztFrames(), true) }

// handleZTGossip processes a 'J' frame body (after the 'J').
func handleZTGossip(body []byte) {
	if len(body) < 2 {
		return
	}
	changed, err := applyZTRecord(body[0], body[1:])
	if err == nil && changed {
		// Re-flood at once: a delegation revocation or a new certificate
		// should not wait for the slow periodic gossip.
		ztFlood([][]byte{append(append(append([]byte(nil), ctlMagic...), ztFrame), body...)})
	}
}

// submitZTRecord is the local (control API / mobile signer) entry point:
// verify, store, and flood.
func submitZTRecord(kind byte, payload []byte) error {
	if _, err := applyZTRecord(kind, payload); err != nil {
		return err
	}
	frame := append(append(append([]byte(nil), ctlMagic...), ztFrame, kind), payload...)
	go ztFlood([][]byte{frame})
	return nil
}

// --- status (control API / mobile UI) ---------------------------------------

type ztCertInfo struct {
	SignedDeviceCert
	KeyFP     string `json:"key_fp"`
	SignedBy  string `json:"signed_by"` // "root" or the delegate's name
	Valid     bool   `json:"valid"`
	Revoked   bool   `json:"revoked"`    // the key is revoked: never renew it
	ExpiresIn int64  `json:"expires_in"` // seconds; negative = expired
}

type ztDelegationInfo struct {
	SignedDelegation
	FP    string `json:"fp"`
	Valid bool   `json:"valid"`
}

// ztStatus is what GET /api/zt returns.
func ztStatus() map[string]any {
	f := zt.snapshot()
	now := time.Now()
	zt.mu.RLock()
	names := map[[32]byte]string{}
	for fp, d := range zt.delegations {
		names[fp] = d.rec.Name
	}
	zt.mu.RUnlock()

	certs := make([]ztCertInfo, 0, len(f.Certs))
	for _, c := range f.Certs {
		raw := mustB64(c.PubKey)
		var pub [32]byte
		copy(pub[:], raw)
		info := ztCertInfo{SignedDeviceCert: c, KeyFP: peerKeyFingerprint(raw), SignedBy: "root",
			Valid: ztCertValid(pub), ExpiresIn: c.NotAfter - now.Unix(),
			Revoked: revoked.isRevoked(pub) || revocations.isRevoked(pub)}
		if sig, ok := ztDecodeSig(c.Sig); ok {
			if fp := ztSignerOf(sig); fp != ([32]byte{}) {
				info.SignedBy = names[fp]
				if info.SignedBy == "" {
					info.SignedBy = "delegate " + shortFP(fp[:])
				}
			}
		}
		certs = append(certs, info)
	}
	dels := make([]ztDelegationInfo, 0, len(f.Delegations))
	for _, d := range f.Delegations {
		fp := ztDelegateFP(mustB64(d.DelegatePub))
		dels = append(dels, ztDelegationInfo{SignedDelegation: d, FP: fmt.Sprintf("%x", fp[:]),
			Valid: ztDelegation{rec: d}.validAt(now)})
	}
	var self *ztCertInfo
	for i := range certs {
		if certs[i].PubKey == base64.StdEncoding.EncodeToString(gKP.pub[:]) {
			self = &certs[i]
		}
	}
	return map[string]any{
		"active":         ztActive(),
		"required":       ztRequired(),
		"warn_only":      ztWarnOnly(),
		"local_required": ztLocalRequired.Load(),
		"trust_dir":      ztTrustDir() != "",
		"mode":           f.Mode,
		"acl":            f.ACL,
		"certs":          certs,
		"delegations":    dels,
		"self_cert":      self,
		"self_pubkey":    base64.StdEncoding.EncodeToString(gKP.pub[:]),
		"drops":          ztDropCount.Load(),
		"trial":          ztTrialNotes(),
	}
}

// ztOwnerOf returns the key whose valid certificate names ip.
func ztOwnerOf(ip string) ([32]byte, bool) {
	zt.mu.RLock()
	var cands [][32]byte
	for pub, c := range zt.certs {
		if c.rec.OverlayIP == ip {
			cands = append(cands, pub)
		}
	}
	zt.mu.RUnlock()
	var owner [32]byte
	n := 0
	for _, pub := range cands {
		if ztCertValid(pub) {
			owner = pub
			n++
		}
	}
	// Two valid certificates for one address is an admin mistake; refuse to
	// guess which device gets the traffic.
	return owner, n == 1
}

// ztKindByName maps the control API's record names to frame kinds.
func ztKindByName(name string) (byte, bool) {
	switch name {
	case "delegation":
		return ztKindDelegation, true
	case "cert":
		return ztKindCert, true
	case "mode":
		return ztKindMode, true
	case "acl":
		return ztKindACL, true
	}
	return 0, false
}

// ztDeviceAddress is the overlay address a certificate for pub should name:
// the admin-assigned one if there is a provision, else the one derived from
// the key. Never the address the device itself claims.
func ztDeviceAddress(pub [32]byte) string {
	provisions.mu.Lock()
	rec, ok := provisions.recs[pub]
	provisions.mu.Unlock()
	if ok {
		if ip := provAddrIP(rec); ip != "" {
			return ip
		}
	}
	if overlayCIDR == "" {
		return ""
	}
	ip, err := deriveOverlayIP(overlayCIDR, pub)
	if err != nil {
		return ""
	}
	if i := strings.IndexByte(ip, '/'); i >= 0 {
		ip = ip[:i]
	}
	return ip
}
