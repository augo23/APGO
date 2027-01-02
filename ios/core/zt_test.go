package overlaymobile

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign"
)

// ztTestEnv sets up a trusted root admin key, a node identity, and the
// overlay subnet, and clears zero-trust state afterwards.
type ztTestEnv struct {
	t        *testing.T
	rootPriv sign.PrivateKey
	rootPub  []byte
}

func newZTTestEnv(t *testing.T) *ztTestEnv {
	t.Helper()
	resetAdminState(t)
	resetZTState()
	t.Cleanup(resetZTState)
	setCurrentNetwork("zt-test-net")
	t.Cleanup(func() { setCurrentNetwork("") })
	ztOlderNetwork()
	_, n, _ := net.ParseCIDR("10.99.0.0/24")
	oldNet := overlayNet
	overlayNet = n
	t.Cleanup(func() { overlayNet = oldNet })
	oldKP := gKP
	gKP.pub = [32]byte{0xAA, 1}
	t.Cleanup(func() { gKP = oldKP })
	t.Setenv("ZT_STATE_FILE", "")
	t.Setenv("APPROVALS_FILE", "")
	priv, raw := newTestAdminKey(t)
	if !setAdminPubBytes(raw) {
		t.Fatal("root key rejected")
	}
	return &ztTestEnv{t: t, rootPriv: priv, rootPub: raw}
}

// ztOlderNetwork puts this node into the move period, on a network from before
// zero trust. Without it a node blocks from the start.
func ztOlderNetwork() {
	end := time.Now().Add(ztMoveFor).Unix()
	ztMove.Lock()
	defer ztMove.Unlock()
	ztMove.path, ztMove.nets = "", map[string]int64{currentNetworkTag(): end}
	ztMoveEnds.Store(end)
}

// olderNetwork is the same for a test about what holds only then: admission by
// approval, and addresses by derivation or first use.
func olderNetwork(t *testing.T) {
	t.Helper()
	ztOlderNetwork()
	t.Cleanup(resetZTState)
}

func (e *ztTestEnv) rootSign(msg string) string {
	return base64.StdEncoding.EncodeToString(adminSig.Sign(e.rootPriv, []byte(msg), nil))
}

func testDelegateSign(priv sign.PrivateKey, pub []byte, msg string) string {
	fp := ztDelegateFP(pub)
	env := append(append(append([]byte(nil), ztSigEnvelope...), fp[:]...), adminSig.Sign(priv, []byte(msg), nil)...)
	return base64.StdEncoding.EncodeToString(env)
}

func (e *ztTestEnv) submit(kind byte, v any) error {
	b, _ := json.Marshal(v)
	_, err := applyZTRecord(kind, b)
	return err
}

func (e *ztTestEnv) grant(name string) (sign.PrivateKey, []byte) {
	priv, pub := newTestAdminKey(e.t)
	d := SignedDelegation{Net: currentNetworkTag(), Action: "grant", DelegatePub: base64.StdEncoding.EncodeToString(pub), Name: name,
		NotBefore: time.Now().Add(-time.Hour).Unix(), NotAfter: time.Now().Add(24 * time.Hour).Unix(), Serial: time.Now().UnixNano()}
	d.Sig = e.rootSign(canonicalDelegation(d))
	if err := e.submit(ztKindDelegation, d); err != nil {
		e.t.Fatalf("grant: %v", err)
	}
	return priv, pub
}

func certFor(pub [32]byte, ip string, tags []string, exit bool) SignedDeviceCert {
	return SignedDeviceCert{Net: currentNetworkTag(), PubKey: base64.StdEncoding.EncodeToString(pub[:]), OverlayIP: ip, Name: "dev|ice",
		Tags: tags, Exit: exit, NotBefore: time.Now().Add(-time.Minute).Unix(),
		NotAfter: time.Now().Add(time.Hour).Unix(), Serial: time.Now().UnixNano()}
}

func (e *ztTestEnv) enable() {
	m := SignedZTMode{Net: currentNetworkTag(), Enabled: true, EnforceAfter: time.Now().Add(-time.Second).Unix(), CertLifetime: 3600,
		Epoch: time.Now().UnixNano(), Ts: time.Now().Unix()}
	m.Sig = e.rootSign(canonicalZTMode(m))
	if err := e.submit(ztKindMode, m); err != nil {
		e.t.Fatalf("mode: %v", err)
	}
}

// ipv4 builds a minimal IPv4 packet with a TCP/UDP/ICMP header.
func ipv4(proto byte, src, dst string, sport, dport uint16) []byte {
	p := make([]byte, 28)
	p[0] = 0x45
	p[9] = proto
	copy(p[12:16], net.ParseIP(src).To4())
	copy(p[16:20], net.ParseIP(dst).To4())
	binary.BigEndian.PutUint16(p[20:22], sport)
	binary.BigEndian.PutUint16(p[22:24], dport)
	if proto == ztProtoICMP {
		p[20] = byte(sport) // type
		p[21] = 0
		binary.BigEndian.PutUint16(p[24:26], dport) // echo id
	}
	return p
}

func TestZTDelegatedCertificateAdmits(t *testing.T) {
	e := newZTTestEnv(t)
	dPriv, dPub := e.grant("laptop")
	peer := [32]byte{0xBB, 2}

	if ztActive() {
		t.Fatal("zero trust must be off until the mode record arrives")
	}
	e.enable()
	if !ztActive() || !admissionEnforced() {
		t.Fatal("mode record did not switch zero trust on")
	}
	if admitted(peer) {
		t.Fatal("an uncertified peer was admitted")
	}
	c := certFor(peer, "10.99.0.7", []string{"Phone", "bad tag!"}, false)
	c.Sig = testDelegateSign(dPriv, dPub, canonicalDeviceCert(c))
	if err := e.submit(ztKindCert, c); err != nil {
		t.Fatalf("delegate-signed cert refused: %v", err)
	}
	if !admitted(peer) {
		t.Fatal("certified peer not admitted")
	}
	if !ipBindings.OwnedBy(peer, "10.99.0.7", true) || ipBindings.OwnedBy(peer, "10.99.0.8", true) {
		t.Fatal("ownership must be exactly the certificate's address")
	}
	if owner, ok := ipBindings.OwnerOf("10.99.0.7"); !ok || owner != peer {
		t.Fatal("OwnerOf must resolve the certificate holder")
	}
	if isKnownExit(peer) {
		t.Fatal("a certificate without exit rights made a node an exit")
	}

	// The delegate cannot do root-only things.
	m := SignedZTMode{Net: currentNetworkTag(), Enabled: false, Epoch: time.Now().UnixNano() + 1, Ts: time.Now().Unix()}
	m.Sig = testDelegateSign(dPriv, dPub, canonicalZTMode(m))
	if e.submit(ztKindMode, m) == nil {
		t.Fatal("a delegate switched zero trust off")
	}
	nc := SignedNetworkConfig{NetworkName: "x", PSK: "y", Epoch: 9, Ts: 1}
	nc.Sig = testDelegateSign(dPriv, dPub, canonicalNetConfig(nc.NetworkName, nc.PSK, nc.Epoch, nc.Ts))
	if verifyNetConfig(nc) {
		t.Fatal("a delegate rotated the network PSK")
	}
	_, otherPub := newTestAdminKey(t)
	d2 := SignedDelegation{Net: currentNetworkTag(), Action: "grant", DelegatePub: base64.StdEncoding.EncodeToString(otherPub), Name: "x",
		NotBefore: 0, NotAfter: time.Now().Add(time.Hour).Unix(), Serial: 1}
	d2.Sig = testDelegateSign(dPriv, dPub, canonicalDelegation(d2))
	if e.submit(ztKindDelegation, d2) == nil {
		t.Fatal("a delegate created another delegate")
	}

	// Delegate-signed legacy records verify too (same envelope everywhere).
	a := SignedApproval{Action: "approve", PubKey: c.PubKey, Seq: 1, Ts: 1, Net: currentNetworkTag()}
	a.Sig = testDelegateSign(dPriv, dPub, canonicalApprovalNet(a.Net, a.Action, a.PubKey, a.Seq, a.Ts))
	if _, ok := verifyApproval(a); !ok {
		t.Fatal("delegate-signed approval refused")
	}

	// Revoking the delegate invalidates what it signed.
	rv := SignedDelegation{Net: currentNetworkTag(), Action: "revoke", DelegatePub: base64.StdEncoding.EncodeToString(dPub), Name: "laptop",
		NotBefore: 0, NotAfter: 0, Serial: time.Now().UnixNano()}
	rv.Sig = e.rootSign(canonicalDelegation(rv))
	if err := e.submit(ztKindDelegation, rv); err != nil {
		t.Fatal(err)
	}
	if admitted(peer) {
		t.Fatal("a cert from a revoked delegate still admits")
	}
}

func TestZTExpiredCertAndRevocation(t *testing.T) {
	e := newZTTestEnv(t)
	e.enable()
	peer := [32]byte{0xCC, 3}
	c := certFor(peer, "10.99.0.9", nil, true)
	c.NotBefore = time.Now().Add(-3 * time.Hour).Unix()
	c.NotAfter = time.Now().Add(-time.Hour).Unix()
	c.Sig = e.rootSign(canonicalDeviceCert(c))
	if err := e.submit(ztKindCert, c); err != nil {
		t.Fatal(err)
	}
	if admitted(peer) {
		t.Fatal("expired certificate admitted")
	}
	c2 := certFor(peer, "10.99.0.9", nil, true)
	c2.Sig = e.rootSign(canonicalDeviceCert(c2))
	if err := e.submit(ztKindCert, c2); err != nil {
		t.Fatal(err)
	}
	if !admitted(peer) || !ztMayExit(peer) {
		t.Fatal("renewed exit certificate not honoured")
	}
	// An older serial never replaces a newer one.
	old := c
	old.Serial = c2.Serial - 1
	old.Sig = e.rootSign(canonicalDeviceCert(old))
	_ = e.submit(ztKindCert, old)
	if !admitted(peer) {
		t.Fatal("an older certificate replaced a newer one")
	}
	revocations.applyLocal(peer, "revoke")
	t.Cleanup(func() { revocations.removeLocal(peer) })
	if admitted(peer) {
		t.Fatal("revoked key still admitted by its certificate")
	}
}

func TestZTAccessRulesAndConntrack(t *testing.T) {
	e := newZTTestEnv(t)
	e.enable()
	phone := [32]byte{0xDD, 4}
	server := [32]byte{0xEE, 5}
	for _, x := range []struct {
		pub  [32]byte
		ip   string
		tags []string
	}{{gKP.pub, "10.99.0.1", []string{"server"}}, {phone, "10.99.0.20", []string{"phone"}}, {server, "10.99.0.30", []string{"server"}}} {
		c := certFor(x.pub, x.ip, x.tags, false)
		c.Sig = e.rootSign(canonicalDeviceCert(c))
		if err := e.submit(ztKindCert, c); err != nil {
			t.Fatal(err)
		}
	}
	// No rules published: certified peers may talk.
	if !ztIngressAllowed(phone, ipv4(ztProtoTCP, "10.99.0.20", "10.99.0.1", 5000, 3306)) {
		t.Fatal("without an ACL, certified traffic must pass")
	}
	acl := SignedACL{Net: currentNetworkTag(), Rules: []ACLRule{
		{From: "tag:phone", To: "tag:server", Proto: "tcp", Ports: "22,443"},
		{From: "*", To: "*", Proto: "icmp", Ports: "*"},
	}, Epoch: time.Now().UnixNano(), Ts: time.Now().Unix()}
	acl.Sig = e.rootSign(canonicalACL(acl))
	if err := e.submit(ztKindACL, acl); err != nil {
		t.Fatal(err)
	}
	if !ztIngressAllowed(phone, ipv4(ztProtoTCP, "10.99.0.20", "10.99.0.1", 5000, 443)) {
		t.Fatal("allowed rule refused")
	}
	if ztIngressAllowed(phone, ipv4(ztProtoTCP, "10.99.0.20", "10.99.0.1", 5000, 3306)) {
		t.Fatal("port outside the rule allowed")
	}
	if ztIngressAllowed(server, ipv4(ztProtoTCP, "10.99.0.30", "10.99.0.1", 5000, 22)) {
		t.Fatal("server -> server allowed with no rule for it")
	}
	if !ztIngressAllowed(server, ipv4(ztProtoICMP, "10.99.0.30", "10.99.0.1", 8, 77)) {
		t.Fatal("icmp rule refused")
	}
	// A reply to a connection WE opened passes without a rule.
	ztNoteEgress(ipv4(ztProtoTCP, "10.99.0.1", "10.99.0.30", 40000, 5432))
	if !ztIngressAllowed(server, ipv4(ztProtoTCP, "10.99.0.30", "10.99.0.1", 5432, 40000)) {
		t.Fatal("reply to our own connection refused")
	}
	if ztIngressAllowed(server, ipv4(ztProtoTCP, "10.99.0.30", "10.99.0.1", 5432, 40001)) {
		t.Fatal("conntrack matched the wrong port")
	}
	// Internet-sourced packets with rules published must be replies.
	if ztIngressAllowed(server, ipv4(ztProtoTCP, "8.8.8.8", "10.99.0.1", 443, 50000)) {
		t.Fatal("unsolicited internet traffic allowed")
	}
	ztNoteEgress(ipv4(ztProtoTCP, "10.99.0.1", "8.8.8.8", 50000, 443))
	if !ztIngressAllowed(server, ipv4(ztProtoTCP, "8.8.8.8", "10.99.0.1", 443, 50000)) {
		t.Fatal("internet reply refused")
	}
	// Exit duty requires this node's own certificate to allow it.
	if ztExitForwardAllowed(phone, ipv4(ztProtoTCP, "10.99.0.20", "1.1.1.1", 5000, 443)) {
		t.Fatal("exit forwarding allowed without exit rights")
	}
	// Malformed rules never verify.
	bad := SignedACL{Net: currentNetworkTag(), Rules: []ACLRule{{From: "tag:a>b", To: "*", Proto: "tcp", Ports: "*"}}, Epoch: acl.Epoch + 1}
	bad.Sig = e.rootSign(canonicalACL(bad))
	if e.submit(ztKindACL, bad) == nil {
		t.Fatal("malformed rule accepted")
	}
}

func TestZTControlFrameGate(t *testing.T) {
	e := newZTTestEnv(t)
	e.enable()
	stranger := [32]byte{0x11}
	for _, k := range []byte{'J', 'Y', 'W', 'M', 'V'} {
		if !ztControlAllowed(k, stranger, true) {
			t.Fatalf("signed/PQ frame %q refused from an unadmitted peer", k)
		}
	}
	for _, k := range []byte{'X', 'T', 'A', 'R', 'C', 'E'} {
		if ztControlAllowed(k, stranger, true) {
			t.Fatalf("frame %q accepted from an unadmitted peer", k)
		}
	}
	if ztControlAllowed('Q', gKP.pub, true) {
		t.Fatal("the sealed admin key must be refused")
	}
	// Any peer may name an admin key. Without a pin a person has to confirm it.
	resetAdminState(t)
	_, named := newTestAdminKey(t)
	if !ztControlAllowed('P', stranger, true) {
		t.Fatal("a device without an admin can never learn who it is")
	}
	adoptSeededAdminPub(base64.StdEncoding.EncodeToString(named), "test")
	if adminKeySet() || len(pendingAdminOffers()) != 1 {
		t.Fatal("a key a peer named must wait for a person")
	}
}

func TestZTWarnOnlyBeforeEnforceAfter(t *testing.T) {
	e := newZTTestEnv(t)
	m := SignedZTMode{Net: currentNetworkTag(), Enabled: true, EnforceAfter: time.Now().Add(time.Hour).Unix(), Epoch: 1, Ts: 1}
	m.Sig = e.rootSign(canonicalZTMode(m))
	if err := e.submit(ztKindMode, m); err != nil {
		t.Fatal(err)
	}
	if ztActive() || !ztWarnOnly() {
		t.Fatal("before enforce_after an older network must be warn-only")
	}
}

func ztModeRecord(e *ztTestEnv, enabled bool, enforce time.Time) SignedZTMode {
	m := SignedZTMode{Net: currentNetworkTag(), Enabled: enabled, EnforceAfter: enforce.Unix(), CertLifetime: 3600,
		Epoch: time.Now().UnixNano(), Ts: time.Now().Unix()}
	m.Sig = e.rootSign(canonicalZTMode(m))
	return m
}

// A device that is not told anything lets nobody in, whether its network has an
// admin or not.
func TestZTClosedFromTheStart(t *testing.T) {
	resetAdminState(t)
	resetZTState()
	t.Cleanup(resetZTState)
	setCurrentNetwork("new-net")
	t.Cleanup(func() { setCurrentNetwork("") })
	peer := [32]byte{0x31}
	if ztMoveStart(t.TempDir(), false) || !ztActive() || admissionOK(peer, "test") {
		t.Fatal("a new network without an admin let a device in")
	}
	_, raw := newTestAdminKey(t)
	setAdminPubBytes(raw)
	approvals.mu.Lock()
	approvals.recs[peer] = storedApproval{Action: "approve", Seq: 1}
	approvals.mu.Unlock()
	t.Cleanup(func() {
		approvals.mu.Lock()
		delete(approvals.recs, peer)
		approvals.mu.Unlock()
	})
	if admissionOK(peer, "test") {
		t.Fatal("an approval without a certificate let a device in")
	}
}

// Nothing the root key signs opens a device that blocks.
func TestZTCannotBeSwitchedOff(t *testing.T) {
	e := newZTTestEnv(t)
	for name, start := range map[string]func(){
		"moving": func() {}, "closed": func() { ztMoveSkip() },
	} {
		start()
		was := ztActive()
		if err := e.submit(ztKindMode, ztModeRecord(e, false, time.Now())); err == nil {
			t.Fatalf("%s: a record that switches zero trust off was taken", name)
		}
		if ztActive() != was {
			t.Fatalf("%s: a refused record changed something", name)
		}
	}
	if err := e.submit(ztKindMode, ztModeRecord(e, true, time.Now().Add(10*365*24*time.Hour))); err != nil {
		t.Fatal(err)
	}
	if !ztActive() || ztWarnOnly() {
		t.Fatal("a date far in the future opened a device that blocks")
	}
}

// The admin's date brings the end forward, and back again up to the device's own
// limit, for as long as the device is open.
func TestZTMoveFollowsTheAdmin(t *testing.T) {
	e := newZTTestEnv(t)
	limit := ztEnforceAfter()
	if ztActive() || limit < time.Now().Add(ztMoveFor-time.Minute).Unix() {
		t.Fatalf("not in the move period (ends %d)", limit)
	}
	day := time.Now().Add(24 * time.Hour)
	if err := e.submit(ztKindMode, ztModeRecord(e, true, day)); err != nil || ztEnforceAfter() != day.Unix() {
		t.Fatalf("ends %d, want the admin's %d (%v)", ztEnforceAfter(), day.Unix(), err)
	}
	time.Sleep(time.Millisecond)
	if err := e.submit(ztKindMode, ztModeRecord(e, true, time.Now().Add(365*24*time.Hour))); err != nil || ztEnforceAfter() > limit {
		t.Fatalf("ends %d, after the device's own limit %d (%v)", ztEnforceAfter(), limit, err)
	}
	if ztActive() {
		t.Fatal("blocks although more time was given")
	}
	time.Sleep(time.Millisecond)
	e.enable()
	time.Sleep(time.Millisecond)
	if !ztActive() {
		t.Fatal("open after the admin's date")
	}
	if err := e.submit(ztKindMode, ztModeRecord(e, true, time.Now().Add(time.Hour))); err != nil || !ztActive() {
		t.Fatalf("a later date opened it again (%v)", err)
	}
}

// The move period is given once per device and network, and it survives neither a
// restart after it ended nor a file that is changed to a later date.
func TestZTMovePeriodIsGivenOnce(t *testing.T) {
	newZTTestEnv(t)
	dir := t.TempDir()
	file := filepath.Join(dir, ztMoveFile)
	restart := func(network string, older bool) bool {
		resetZTState()
		setCurrentNetwork(network)
		return ztMoveStart(dir, older)
	}
	if !restart("move-home", true) || ztActive() {
		t.Fatal("an older network was cut off by the update")
	}
	first := ztEnforceAfter()
	if restart("move-home", true) || ztActive() || ztEnforceAfter() != first {
		t.Fatal("the period started again with a restart")
	}
	// A network joined since then is new, even if this device has older state.
	if restart("move-work", true) || !ztActive() {
		t.Fatal("a network joined after the update is open")
	}
	// Someone writes a later date: no more than the usual period.
	if err := os.WriteFile(file, []byte(`{"`+networkTag("move-home")+`":99999999999}`), 0o644); err != nil {
		t.Fatal(err)
	}
	restart("move-home", true)
	if ztEnforceAfter() > time.Now().Add(ztMoveFor+time.Minute).Unix() {
		t.Fatalf("ends %d: a changed file gave more time", ztEnforceAfter())
	}
	// It is over.
	if err := os.WriteFile(file, []byte(`{"`+networkTag("move-home")+`":1000}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if restart("move-home", true); !ztActive() {
		t.Fatal("open after the end")
	}
	if b, err := os.ReadFile(file); err != nil || string(b) != "{}" {
		t.Fatalf("the end was not kept: %q, %v", b, err)
	}
	if restart("move-home", true); !ztActive() {
		t.Fatal("open again after a restart")
	}
	// Nowhere to keep it, or something else in its place: closed.
	resetZTState()
	if ztMoveStart(filepath.Join(dir, "missing"), true); !ztActive() {
		t.Fatal("open although the decision cannot be kept: every restart would start it again")
	}
	if err := os.WriteFile(file, []byte("nonsense"), 0o644); err != nil {
		t.Fatal(err)
	}
	if restart("move-home", true); !ztActive() {
		t.Fatal("an unreadable decision left the device open")
	}
}

// The period ends by itself while the node runs.
func TestZTMoveEndsByItself(t *testing.T) {
	newZTTestEnv(t)
	dir := t.TempDir()
	ztMoveStart(dir, true)
	if ztActive() {
		t.Fatal("not in the move period")
	}
	ztMoveEnds.Store(time.Now().Add(-time.Second).Unix())
	if !ztActive() || !ztActive() {
		t.Fatal("still open after the end")
	}
	for i := 0; ; i++ {
		if b, _ := os.ReadFile(filepath.Join(dir, ztMoveFile)); string(b) == "{}" {
			break
		} else if i > 200 {
			t.Fatalf("the end was not written down: %q", b)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestZTMoveSurvivesARename(t *testing.T) {
	newZTTestEnv(t)
	t.Setenv("NETCONFIG_FILE", filepath.Join(t.TempDir(), "netconfig.json"))
	dir := t.TempDir()
	setCurrentNetwork("before")
	ztMoveStart(dir, true)
	end := ztEnforceAfter()
	notePastNetwork("before")
	setCurrentNetwork("after")
	if ztMoveStart(dir, true); ztActive() || ztEnforceAfter() != end {
		t.Fatal("a rename the admin signed cut the network off")
	}
}

func TestZTStatePersistsAndReverifies(t *testing.T) {
	e := newZTTestEnv(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "zt-state.json")
	t.Setenv("ZT_STATE_FILE", path)
	loadZTState()
	dPriv, dPub := e.grant("phone-admin")
	e.enable()
	peer := [32]byte{0x22, 9}
	c := certFor(peer, "10.99.0.40", []string{"phone"}, false)
	c.Sig = testDelegateSign(dPriv, dPub, canonicalDeviceCert(c))
	if err := e.submit(ztKindCert, c); err != nil {
		t.Fatal(err)
	}
	resetZTState()
	if admitted(peer) {
		t.Fatal("reset did not clear state")
	}
	loadZTState()
	if !ztActive() || !admitted(peer) {
		t.Fatal("persisted delegation/cert/mode not restored")
	}
	// A tampered file is re-verified, not trusted.
	data, _ := os.ReadFile(path)
	var f ztFile
	_ = json.Unmarshal(data, &f)
	f.Certs[0].OverlayIP = "10.99.0.41"
	b, _ := json.Marshal(f)
	_ = os.WriteFile(path, b, 0o644)
	resetZTState()
	loadZTState()
	if ipBindings.OwnedBy(peer, "10.99.0.41", false) {
		t.Fatal("tampered certificate trusted after reload")
	}
}

func TestZTCanonicalVectors(t *testing.T) {
	// These strings are what admin/desktop ztsign.go and the mobile core sign.
	// If one changes, every signer must change with it.
	c := SignedDeviceCert{Net: "NT", PubKey: "PK", OverlayIP: "10.0.0.1", Name: "a|b%", Tags: []string{"b", "A", "a"},
		Exit: true, NotBefore: 1, NotAfter: 2, Serial: 3}
	if got, want := canonicalDeviceCert(c), "OVLYCERT2|NT|PK|10.0.0.1|a%7Cb%25|a,b|1|1|2|3"; got != want {
		t.Fatalf("cert canonical %q, want %q", got, want)
	}
	d := SignedDelegation{Net: "NT", Action: "grant", DelegatePub: "DP", Name: "n", NotBefore: 1, NotAfter: 2, Serial: 3}
	if got, want := canonicalDelegation(d), "OVLYDELEG2|NT|grant|DP|n|1|2|3"; got != want {
		t.Fatalf("delegation canonical %q, want %q", got, want)
	}
	m := SignedZTMode{Net: "NT", Enabled: true, EnforceAfter: 5, CertLifetime: 6, Epoch: 7, Ts: 8}
	if got, want := canonicalZTMode(m), "OVLYZTMODE2|NT|true|5|6|7|8"; got != want {
		t.Fatalf("mode canonical %q, want %q", got, want)
	}
	a := SignedACL{Net: "NT", Rules: []ACLRule{{From: "tag:p", To: "*", Proto: "tcp", Ports: "22"}}, Epoch: 1, Ts: 2}
	if got, want := canonicalACL(a), "OVLYACL2|NT|1|2|tag:p>*>tcp>22"; got != want {
		t.Fatalf("acl canonical %q, want %q", got, want)
	}
}

func TestZTStrangersOnlyGetTheirOwnCert(t *testing.T) {
	e := newZTTestEnv(t)
	e.enable()
	a, b := [32]byte{0x31}, [32]byte{0x32}
	for i, p := range [][32]byte{a, b} {
		c := certFor(p, "10.99.0."+string(rune('5'+i)), nil, false)
		c.Sig = e.rootSign(canonicalDeviceCert(c))
		if err := e.submit(ztKindCert, c); err != nil {
			t.Fatal(err)
		}
	}
	stranger := [32]byte{0x33}
	certs := 0
	for _, f := range ztFramesFor(&stranger) {
		if f[len(ctlMagic)+1] == ztKindCert {
			certs++
		}
	}
	if certs != 0 {
		t.Fatalf("an unadmitted peer was sent %d other devices' certificates", certs)
	}
	got := 0
	for _, f := range ztFramesFor(&a) {
		if f[len(ctlMagic)+1] == ztKindCert {
			got++
		}
	}
	if got != 2 {
		t.Fatalf("an admitted peer got %d certificates, want 2", got)
	}
	_ = time.Now
}
