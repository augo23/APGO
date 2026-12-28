package overlaymobile

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign"
)

// newTestAdminKey returns a fresh ML-DSA admin keypair and its marshaled public key.
func newTestAdminKey(t *testing.T) (sign.PrivateKey, []byte) {
	t.Helper()
	seed := make([]byte, adminSig.SeedSize())
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	pub, priv := adminSig.DeriveKey(seed)
	raw, err := pub.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return priv, raw
}

// resetAdminState clears every piece of admin-trust state these tests touch.
func resetAdminState(t *testing.T) {
	t.Helper()
	clear := func() {
		adminPub, adminPubParsed = nil, nil
		adminPinMu.Lock()
		adminPin = ""
		adminPinMu.Unlock()
		sealedMu.Lock()
		sealedBlob, sealedEpoch, sealedSigned, sealedKeyFile = nil, 0, false, ""
		sealedMu.Unlock()
		adminPubFile = ""
		clearAdminOffers()
	}
	clear()
	t.Setenv("ADMIN_TOFU", "")
	t.Setenv("REVOCATIONS_FILE", "")
	t.Cleanup(clear)
}

func makeBlob(t *testing.T, priv sign.PrivateKey, raw []byte, epoch int64, signIt bool, sealed string) []byte {
	t.Helper()
	f := sealedBlobFields{
		Version: 1, PublicKey: base64.StdEncoding.EncodeToString(raw),
		Salt: "c2FsdA==", Iter: 600000, Nonce: "bm9uY2U=", Sealed: sealed, Epoch: epoch,
	}
	if signIt {
		f.Sig = base64.StdEncoding.EncodeToString(adminSig.Sign(priv, []byte(canonicalSealedBlob(f)), nil))
	}
	b, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func heldSealed() (string, bool) {
	sealedMu.Lock()
	defer sealedMu.Unlock()
	var f sealedBlobFields
	_ = json.Unmarshal(sealedBlob, &f)
	return f.Sealed, sealedSigned
}

func TestNormalizeAdminKeyFP(t *testing.T) {
	_, raw := newTestAdminKey(t)
	fp := adminKeyFingerprint(raw)
	bare := fp[len(adminKeyFPPrefix):]
	digest, _ := base64.RawURLEncoding.DecodeString(bare)
	for _, in := range []string{fp, bare, " " + fp + "\n", base64.StdEncoding.EncodeToString(digest), fmt.Sprintf("%x", digest)} {
		if got := normalizeAdminKeyFP(in); got != fp {
			t.Errorf("normalize(%q) = %q, want %q", in, got, fp)
		}
	}
	for _, bad := range []string{"", "sha256:", "nonsense", "sha256:AAAA"} {
		if got := normalizeAdminKeyFP(bad); got != "" {
			t.Errorf("normalize(%q) = %q, want empty", bad, got)
		}
	}
}

// The core fix: a pinned node refuses a seeded admin key that doesn't match.
func TestSeededAdminKeyRespectsPin(t *testing.T) {
	resetAdminState(t)
	_, real := newTestAdminKey(t)
	_, rogue := newTestAdminKey(t)
	t.Setenv("ADMIN_KEY_FP", adminKeyFingerprint(real))
	applyAdminKeyPin("")

	adoptSeededAdminPub(base64.StdEncoding.EncodeToString(rogue), "test-rogue")
	if adminKeySet() {
		t.Fatal("pinned node adopted a rogue admin key")
	}
	adoptSeededAdminPub(base64.StdEncoding.EncodeToString(real), "test-real")
	if !adminSameKey(real) {
		t.Fatal("pinned node refused the matching admin key")
	}
}

// By default a key a peer names is only noted: nobody but a person at this node,
// a join code or configuration decides who its admin is.
func TestSeededAdminKeyIsNotTrustedByDefault(t *testing.T) {
	for _, v := range []string{"", "0", "nonsense"} {
		resetAdminState(t)
		t.Setenv("ADMIN_TOFU", v)
		priv, k := newTestAdminKey(t)
		adoptSeededAdminPub(base64.StdEncoding.EncodeToString(k), "test")
		if storeSealedAdminKey(makeBlob(t, priv, k, time.Now().UnixNano(), true, "x"), false) || adminKeySet() {
			t.Fatalf("ADMIN_TOFU=%q: an unpinned node trusted a key a peer offered", v)
		}
		if o := pendingAdminOffers(); len(o) != 1 || o[0].Fingerprint != adminKeyFingerprint(k) {
			t.Fatalf("ADMIN_TOFU=%q: offers = %+v, want the one offered key", v, o)
		}
	}
}

func TestSeededAdminKeyTOFUOptIn(t *testing.T) {
	resetAdminState(t)
	t.Setenv("ADMIN_TOFU", "1")
	_, k := newTestAdminKey(t)
	adoptSeededAdminPub(base64.StdEncoding.EncodeToString(k), "test")
	if !adminSameKey(k) {
		t.Fatal("ADMIN_TOFU=1 should keep trust-on-first-use")
	}
}

func TestConfirmOfferedAdminKey(t *testing.T) {
	resetAdminState(t)
	adminPubFile = filepath.Join(t.TempDir(), "admin-pubkey")
	_, real := newTestAdminKey(t)
	_, rogue := newTestAdminKey(t)
	_, never := newTestAdminKey(t)
	adoptSeededAdminPub(base64.StdEncoding.EncodeToString(rogue), "rogue")
	adoptSeededAdminPub(base64.StdEncoding.EncodeToString(real), "real")
	if len(pendingAdminOffers()) != 2 {
		t.Fatal("both offers should be listed, so a person can see they disagree")
	}
	if trustOfferedAdminKey(adminKeyFingerprint(never)) == nil || trustOfferedAdminKey("sha256:junk") == nil || adminKeySet() {
		t.Fatal("trusted a key nobody offered")
	}
	if err := trustOfferedAdminKey(adminKeyFingerprint(real)); err != nil || !adminSameKey(real) {
		t.Fatalf("confirming the offered key failed: %v", err)
	}
	if pendingAdminOffers() != nil {
		t.Fatal("offers should be gone once a key is trusted")
	}
	if trustOfferedAdminKey(adminKeyFingerprint(rogue)) == nil || !adminSameKey(real) {
		t.Fatal("a second confirmation replaced the trusted key")
	}
	// It survives a restart.
	saved := adminPubFile
	adminPub, adminPubParsed = nil, nil
	t.Setenv("ADMIN_PUBKEY_FILE", saved)
	t.Setenv("ADMIN_PUBLIC_KEY", "")
	loadAdminPublicKey()
	if !adminSameKey(real) {
		t.Fatal("the confirmed key was not kept across a restart")
	}
}

// Offers come from anyone with the PSK, so their number is bounded, and a pin
// leaves nothing to confirm.
func TestAdminOffersBoundedAndPinned(t *testing.T) {
	resetAdminState(t)
	for i := 0; i < maxAdminOffers+4; i++ {
		_, k := newTestAdminKey(t)
		adoptSeededAdminPub(base64.StdEncoding.EncodeToString(k), "flood")
	}
	if n := len(pendingAdminOffers()); n != maxAdminOffers {
		t.Fatalf("%d offers kept, want %d", n, maxAdminOffers)
	}
	_, pinned := newTestAdminKey(t)
	applyAdminKeyPin(adminKeyFingerprint(pinned))
	_, other := newTestAdminKey(t)
	adoptSeededAdminPub(base64.StdEncoding.EncodeToString(other), "x")
	if pendingAdminOffers() != nil || trustOfferedAdminKey(adminKeyFingerprint(other)) == nil || adminKeySet() {
		t.Fatal("a pinned node offered a non-matching key for confirmation")
	}
}

// Creating the network's admin key on this node is a local action, not trust
// in a peer: it must work with trust-on-first-use off, or no container could
// ever start a network. A pin still rules.
func TestLocalAdminKeyCreationWithoutTOFU(t *testing.T) {
	resetAdminState(t)
	priv, k := newTestAdminKey(t)
	blob := makeBlob(t, priv, k, time.Now().UnixNano(), true, "mine")
	if !storeSealedAdminKeyForce(blob, false, true) || !adminSameKey(k) {
		t.Fatal("the first admin key could not be created locally")
	}
	resetAdminState(t)
	_, pinned := newTestAdminKey(t)
	applyAdminKeyPin(adminKeyFingerprint(pinned))
	if storeSealedAdminKeyForce(blob, false, true) || adminKeySet() {
		t.Fatal("a local action overrode the pin")
	}
}

// A node upgraded to this version keeps the admin key it already had, even if
// only the sealed blob is left on its disk.
func TestStoredSealedBlobStillLoads(t *testing.T) {
	resetAdminState(t)
	priv, k := newTestAdminKey(t)
	f := filepath.Join(t.TempDir(), "sealed.json")
	if err := os.WriteFile(f, makeBlob(t, priv, k, time.Now().UnixNano(), true, "kept"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SEALED_ADMIN_KEY_FILE", f)
	loadSealedAdminKey()
	if !adminSameKey(k) {
		t.Fatal("the stored admin key was dropped")
	}
}

// A sealed blob is also a way to seed the admin key; the pin must hold there too.
func TestSealedBlobRespectsPin(t *testing.T) {
	resetAdminState(t)
	realPriv, real := newTestAdminKey(t)
	roguePriv, rogue := newTestAdminKey(t)
	applyAdminKeyPin(adminKeyFingerprint(real))
	now := time.Now().UnixNano()
	if storeSealedAdminKey(makeBlob(t, roguePriv, rogue, now, true, "rogue"), false) || adminKeySet() {
		t.Fatal("pinned node adopted a rogue key from a sealed blob")
	}
	if !storeSealedAdminKey(makeBlob(t, realPriv, real, now, true, "real"), false) || !adminSameKey(real) {
		t.Fatal("pinned node refused the matching sealed blob")
	}
}

// The lockout attack: an unsigned max-epoch garbage blob must not replace a
// real one, and a signed blob must replace an unsigned legacy one.
func TestSealedBlobSupersession(t *testing.T) {
	resetAdminState(t)
	t.Setenv("ADMIN_TOFU", "1") // about which blob wins, not about who is trusted
	priv, raw := newTestAdminKey(t)
	now := time.Now().UnixNano()

	// Legacy network: an unsigned blob is accepted when nothing is held.
	if !storeSealedAdminKey(makeBlob(t, nil, raw, now-10, false, "legacy"), false) {
		t.Fatal("first unsigned blob refused")
	}
	// A garbage unsigned blob with a newer epoch must NOT replace it.
	if storeSealedAdminKey(makeBlob(t, nil, raw, now, false, "garbage"), false) {
		t.Fatal("unsigned blob replaced the held blob via gossip")
	}
	// A signed blob replaces the unsigned one even at an older epoch.
	if !storeSealedAdminKey(makeBlob(t, priv, raw, now-20, true, "signed-1"), false) {
		t.Fatal("signed blob did not supersede the unsigned legacy blob")
	}
	if s, signed := heldSealed(); s != "signed-1" || !signed {
		t.Fatalf("held = %q signed=%v", s, signed)
	}
	// Unsigned never replaces signed — not even from the local socket.
	if storeSealedAdminKey(makeBlob(t, nil, raw, now, false, "garbage"), false) ||
		storeSealedAdminKeyForce(makeBlob(t, nil, raw, now, false, "garbage"), false, true) {
		t.Fatal("unsigned blob replaced a signed one")
	}
	// Older signed replays are refused; newer signed blobs (password change) win.
	if storeSealedAdminKey(makeBlob(t, priv, raw, now-30, true, "old"), false) {
		t.Fatal("older signed blob accepted")
	}
	if !storeSealedAdminKey(makeBlob(t, priv, raw, now, true, "signed-2"), false) {
		t.Fatal("newer signed blob refused")
	}
	// A far-future epoch (which could never be superseded) is refused.
	if storeSealedAdminKey(makeBlob(t, priv, raw, math.MaxInt64, true, "wedge"), false) {
		t.Fatal("far-future epoch accepted")
	}
	// A tampered signed blob is refused.
	var f sealedBlobFields
	_ = json.Unmarshal(makeBlob(t, priv, raw, now+1, true, "orig"), &f)
	f.Sealed = "tampered"
	tb, _ := json.Marshal(f)
	if storeSealedAdminKey(tb, false) {
		t.Fatal("tampered blob accepted")
	}
	if s, _ := heldSealed(); s != "signed-2" {
		t.Fatalf("held blob changed to %q", s)
	}
}

// A different admin key never arrives by gossip, and the local socket may only
// replace a STALE bare key — not one backed by a live sealed blob.
func TestSealedBlobKeySwitch(t *testing.T) {
	resetAdminState(t)
	aPriv, a := newTestAdminKey(t)
	bPriv, b := newTestAdminKey(t)
	now := time.Now().UnixNano()

	// Stale bare key (no blob): a local force may replace it.
	setAdminPubBytes(a)
	if !storeSealedAdminKeyForce(makeBlob(t, bPriv, b, now, true, "b"), false, true) || !adminSameKey(b) {
		t.Fatal("local operator could not replace a stale bare admin key")
	}
	// Now a live blob for b is held: neither gossip nor the socket may switch.
	if storeSealedAdminKey(makeBlob(t, aPriv, a, now+1, true, "a"), false) {
		t.Fatal("gossip switched the admin key")
	}
	if storeSealedAdminKeyForce(makeBlob(t, aPriv, a, now+1, true, "a"), false, true) {
		t.Fatal("control socket switched a live admin key")
	}
	if !adminSameKey(b) {
		t.Fatal("trusted key changed")
	}
}

func TestExitForwardAllowed(t *testing.T) {
	oldNet := overlayNet
	t.Cleanup(func() { overlayNet = oldNet })
	_, overlayNet, _ = net.ParseCIDR("10.44.0.0/16")
	t.Setenv("EXIT_ALLOW_LAN", "")
	for dst, want := range map[string]bool{
		"1.1.1.1": true, "10.44.0.9": false, "192.168.1.1": false,
		"169.254.169.254": false, "127.0.0.1": false, "": false,
	} {
		if got := exitForwardAllowed(dst); got != want {
			t.Errorf("exitForwardAllowed(%q) = %v, want %v", dst, got, want)
		}
	}
	t.Setenv("EXIT_ALLOW_LAN", "1")
	if !exitForwardAllowed("192.168.1.1") || exitForwardAllowed("10.44.0.9") {
		t.Error("EXIT_ALLOW_LAN should open private ranges but never the overlay")
	}
}

// The admin and desktop signers produce this exact string (admin/sealsig.go).
func TestCanonicalSealedBlobVector(t *testing.T) {
	f := sealedBlobFields{Version: 1, PublicKey: "PK", Salt: "S", Iter: 600000, Nonce: "N", Sealed: "C", Epoch: 42, Sig: "ignored"}
	if got, want := canonicalSealedBlob(f), "OVLYSEALED1|1|PK|S|600000|N|C|42"; got != want {
		t.Fatalf("canonicalSealedBlob = %q, want %q", got, want)
	}
}

// A malformed pin must fail CLOSED: refuse every seeded key rather than fall
// back to trust-on-first-use.
func TestMalformedPinFailsClosed(t *testing.T) {
	resetAdminState(t)
	t.Setenv("ADMIN_KEY_FP", "sha256:not-a-real-digest")
	applyAdminKeyPin("")
	_, k := newTestAdminKey(t)
	adoptSeededAdminPub(base64.StdEncoding.EncodeToString(k), "test")
	if adminKeySet() {
		t.Fatal("a node with a malformed admin_key_fp adopted a seeded key (fell open into TOFU)")
	}
}

// A second Start() in the same process (a network switch) must not inherit the
// previous network's admin key or the records verified under it.
func TestResetAdminTrustStateForgetsPreviousNetwork(t *testing.T) {
	resetAdminState(t)
	_, k := newTestAdminKey(t)
	if !setAdminPubBytes(k) {
		t.Fatal("setup: could not set admin key")
	}
	var pub [32]byte
	pub[0] = 1
	approvals.mu.Lock()
	approvals.recs[pub] = storedApproval{}
	approvals.mu.Unlock()

	resetAdminTrustState()

	if adminKeySet() || adminPub != nil {
		t.Fatal("previous network's admin key survived the reset")
	}
	approvals.mu.Lock()
	n := len(approvals.recs)
	approvals.mu.Unlock()
	if n != 0 {
		t.Fatal("previous network's approvals survived the reset")
	}
}
