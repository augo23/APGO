//go:build !windows

package main

import (
	"encoding/base64"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/flynn/noise"
)

// Moving a network to zero trust, and starting one in it.

func b64Key(pub [32]byte) string { return base64.StdEncoding.EncodeToString(pub[:]) }

// A node that knows which admin key to expect, but has not received it, must
// not treat the network as one without an admin.
func TestClosedUntilPinnedAdminKeyArrives(t *testing.T) {
	resetAdminState(t)
	resetZTState()
	t.Cleanup(resetZTState)
	_, raw := newTestAdminKey(t)
	peer := [32]byte{7}
	if !admissionOK(peer, "test") {
		t.Fatal("a network without an admin key and without a pin gates nobody")
	}
	applyAdminKeyPin(adminKeyFingerprint(raw))
	if admissionOK(peer, "test") {
		t.Fatal("a pinned node let an unknown device in before it knew its admin key")
	}
	setAdminPubBytes(raw)
	if admitted(peer) {
		t.Fatal("unapproved device counted as approved")
	}
}

// Switching zero trust off works on nodes that require it themselves, too.
func TestSignedOffEndsLocalRequirement(t *testing.T) {
	e := newZTTestEnv(t)
	ztLocalRequired.Store(true)
	if !ztActive() || ztWarnOnly() {
		t.Fatal("a node that requires zero trust enforces before it has heard of a mode")
	}
	// A trial for the others does not open this one.
	if err := e.submit(ztKindMode, e.mode(true, time.Now().Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
	if !ztActive() {
		t.Fatal("the network's trial opened a node that requires zero trust")
	}
	if err := e.submit(ztKindMode, e.mode(false, time.Now())); err != nil {
		t.Fatal(err)
	}
	if ztActive() {
		t.Fatal("still demanding certificates after the root key switched the mode off")
	}
}

func TestTrialNotes(t *testing.T) {
	e := newZTTestEnv(t)
	good, moved, stranger := [32]byte{1}, [32]byte{2}, [32]byte{3}
	e.cert(good, "10.99.0.1", false)
	e.cert(moved, "10.99.0.2", false)
	ztNoteUncertified(stranger, "ingress")
	if n := ztTrialNotes(); len(n) != 0 {
		t.Fatalf("notes outside a trial: %+v", n)
	}
	if err := e.submit(ztKindMode, e.mode(true, time.Now().Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
	for _, p := range [][32]byte{good, stranger} {
		if !admissionOK(p, "ingress") {
			t.Fatal("the trial blocked a device")
		}
	}
	ztNoteTrial(moved, "it uses 10.99.0.9, but its certificate is for 10.99.0.2")
	notes := ztTrialNotes()
	if len(notes) != 2 {
		t.Fatalf("want the stranger and the moved device, got %+v", notes)
	}
	for _, n := range notes {
		if n.PubKey == b64Key(good) {
			t.Fatal("a device in order is listed")
		}
	}
	// Certified since: gone from the list at once.
	e.cert(stranger, "10.99.0.3", false)
	if n := ztTrialNotes(); len(n) != 1 || n[0].PubKey != b64Key(moved) {
		t.Fatalf("a device certified in the meantime is still listed: %+v", n)
	}
}

func TestModeHolders(t *testing.T) {
	e := newZTTestEnv(t)
	oldS := GlobalSessions
	t.Cleanup(func() { GlobalSessions = oldS })
	GlobalSessions = NewSessionTable(nil)
	add := func(id byte, addr string) *net.UDPAddr {
		a, _ := net.ResolveUDPAddr("udp", addr)
		GlobalSessions.set(a, &session{addr: a, send: &noise.CipherState{}, recv: &noise.CipherState{},
			established: true, lastSeen: time.Now(), peerStatic: [32]byte{id}, createdAt: time.Now()})
		return a
	}
	a1, _ := add(11, "192.0.2.11:1"), add(12, "192.0.2.12:1")
	if len(ztModeHolders()) != 0 {
		t.Fatal("holders without a mode")
	}
	m := e.mode(true, time.Now().Add(time.Hour))
	if err := e.submit(ztKindMode, m); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(m)
	noteZTModeFrom(a1, append([]byte{ztKindMode}, b...))
	got := strings.Join(ztModeHolders(), " ")
	if !strings.Contains(got, b64Key([32]byte{11})) || strings.Contains(got, b64Key([32]byte{12})) {
		t.Fatalf("holders = %s", got)
	}
	if ztUncertifiedPeers() != 2 {
		t.Fatalf("uncertified = %d, want 2", ztUncertifiedPeers())
	}
	e.cert([32]byte{11}, "10.99.0.11", false)
	if ztUncertifiedPeers() != 1 {
		t.Fatal("a certified device is still counted")
	}
	// A newer mode: everyone has to confirm again.
	time.Sleep(time.Millisecond)
	if err := e.submit(ztKindMode, e.mode(true, time.Now())); err != nil {
		t.Fatal(err)
	}
	if len(ztModeHolders()) != 1 {
		t.Fatal("an old mode counts as the new one")
	}
}

func TestDeviceCode(t *testing.T) {
	pub := make([]byte, 32)
	code := peerKeyCode(pub)
	if len(code) != 24 || !strings.HasPrefix(strings.ReplaceAll(code, "-", ""), peerKeyFingerprint(pub)) {
		t.Fatalf("code %q must be 80 bits and start with the fingerprint %q", code, peerKeyFingerprint(pub))
	}
}

// The trust directory of a network that is only being moved: anchors protected,
// blocking left to the network. And what the node knew before is carried over.
func TestTrustDirFollowsNetwork(t *testing.T) {
	e := newZTTestEnv(t)
	t.Cleanup(func() { ztTrustDirPath = "" })
	base := t.TempDir()
	_ = os.Chmod(base, 0o755)
	dir := filepath.Join(base, "trust")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(p, s string) {
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// What the node had in the user's folder so far.
	user := t.TempDir()
	t.Setenv("APPROVALS_FILE", filepath.Join(user, "approvals.json"))
	t.Setenv("ADMIN_PUBKEY_FILE", filepath.Join(user, "admin-pubkey"))
	t.Setenv("ADMIN_PUBLIC_KEY", "")
	peer := [32]byte{5}
	loadZTState() // sets the path, no file yet
	e.cert(peer, "10.99.0.5", false)
	if err := e.submit(ztKindMode, e.mode(true, time.Now().Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(user, "admin-pubkey"), base64.StdEncoding.EncodeToString(e.rootPub))

	// Now it starts with a trust directory.
	write(filepath.Join(dir, "admin_key_fp"), adminKeyFingerprint(e.rootPub)+"\n")
	write(filepath.Join(dir, "follow_network"), "")
	t.Setenv("APGO_TRUST_DIR", dir)
	resetZTState()
	clearAdminPub()
	applyAdminKeyPin("")
	if ztRequired() {
		t.Fatal("follow_network must leave zero trust to the network")
	}
	loadAdminPublicKey()
	if !adminSameKey(e.rootPub) {
		t.Fatal("the pinned admin key was not carried over")
	}
	loadZTState()
	if !ztCertValid(peer) || !ztWarnOnly() || ztActive() {
		t.Fatalf("records not carried over, or blocking during the trial (warn=%v active=%v)", ztWarnOnly(), ztActive())
	}
	if _, err := os.Stat(filepath.Join(dir, "zt-state.json")); err != nil {
		t.Fatal("records were not stored in the trust directory")
	}

	// Another admin's key in the user's folder is not carried over.
	_, evil := newTestAdminKey(t)
	write(filepath.Join(user, "admin-pubkey"), base64.StdEncoding.EncodeToString(evil))
	_ = os.Remove(filepath.Join(dir, "admin-pubkey"))
	clearAdminPub()
	loadAdminPublicKey()
	if adminKeySet() {
		t.Fatal("a key that is not the pinned one was carried over")
	}

	// Without the marker the node requires zero trust from its first packet.
	_ = os.Remove(filepath.Join(dir, "follow_network"))
	applyAdminKeyPin("")
	if !ztRequired() {
		t.Fatal("a trust directory without the marker must require zero trust")
	}
}

// A network created in the panel comes up closed: name, key and admin key pin
// arrive together.
func TestSetupFileCreatesZeroTrustNode(t *testing.T) {
	_, raw := newTestAdminKey(t)
	fp := adminKeyFingerprint(raw)
	p := filepath.Join(t.TempDir(), "setup.json")
	t.Setenv("SETUP_FILE", p)
	b, _ := json.Marshal(setupData{Version: 2, NetworkName: "new", PSK: "base64:x", AdminKeyFP: fp, ZeroTrust: true})
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	var cfg ClientConfig
	applySetupFile(&cfg)
	if cfg.AdminKeyFP != fp || !cfg.ZeroTrust {
		t.Fatalf("pin %q, zero trust %v", cfg.AdminKeyFP, cfg.ZeroTrust)
	}
	// Not for a node whose config file has since named another network.
	other := ClientConfig{NetworkName: "other", PSK: "base64:y"}
	applySetupFile(&other)
	if other.AdminKeyFP != "" || other.ZeroTrust {
		t.Fatal("another network took over the pin")
	}
}

func TestGuestNetworkKeepsOwnZeroTrustState(t *testing.T) {
	resetAdminState(t)
	base := t.TempDir()
	t.Setenv("APGO_NETWORKS_DIR", base)
	t.Setenv("ZERO_TRUST", "1")
	t.Setenv("ZT_STATE_FILE", "/state/zt-state.json")
	t.Setenv("APGO_TRUST_DIR", "/trust")
	t.Setenv("APGO_TRUST_BASE", "/trust")
	cmd, err := buildChildCmd(&ClientConfig{NetworkName: "main", PSK: "base64:x"}, SecondaryNetwork{NetworkName: "guest", PSK: "base64:y"})
	if err != nil {
		t.Fatal(err)
	}
	for _, kv := range cmd.Env {
		if strings.HasPrefix(kv, "ZERO_TRUST=") || strings.HasPrefix(kv, "APGO_TRUST_") || kv == "ZT_STATE_FILE=/state/zt-state.json" {
			t.Fatalf("the guest network inherited %s", kv)
		}
	}
}
