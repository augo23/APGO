//go:build !windows

package main

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestTrustDirAnchors(t *testing.T) {
	resetAdminState(t)
	resetZTState()
	t.Cleanup(resetZTState)
	t.Cleanup(func() { ztTrustDirPath = "" })
	base := t.TempDir()
	_ = os.Chmod(base, 0o755)
	dir := filepath.Join(base, "trust")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	_, good := newTestAdminKey(t)
	_, evil := newTestAdminKey(t)
	if err := os.WriteFile(filepath.Join(dir, "admin_key_fp"), []byte(adminKeyFingerprint(good)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("APGO_TRUST_DIR", dir)
	t.Setenv("ADMIN_KEY_FP", adminKeyFingerprint(evil)) // user-influenced: must lose
	user := t.TempDir()
	t.Setenv("ADMIN_PUBKEY_FILE", filepath.Join(user, "admin-pubkey"))
	// A user-writable TOFU file naming the evil key must be ignored.
	_ = os.WriteFile(filepath.Join(user, "admin-pubkey"), []byte(base64.StdEncoding.EncodeToString(evil)), 0o644)
	t.Setenv("ADMIN_PUBLIC_KEY", base64.StdEncoding.EncodeToString(evil))

	applyAdminKeyPin(adminKeyFingerprint(evil))
	if adminKeyPinned() != adminKeyFingerprint(good) {
		t.Fatalf("pin = %q, want the trust directory's", adminKeyPinned())
	}
	if !ztRequired() || adminTOFUAllowed() {
		t.Fatal("a trust directory must imply zero-trust rules")
	}
	loadAdminPublicKey()
	if adminKeySet() {
		t.Fatal("an admin key from user-controlled sources was trusted")
	}
	// The real key, delivered by a peer, is adopted (it matches the pin) and
	// persisted in the trust directory, with a display mirror for the user.
	if !ztControlAllowed('P', [32]byte{9}, true) {
		t.Fatal("a pinned node must accept admin key seeding from any peer")
	}
	adoptSeededAdminPub(base64.StdEncoding.EncodeToString(evil), "test")
	if adminKeySet() {
		t.Fatal("a seeded key that does not match the pin was adopted")
	}
	adoptSeededAdminPub(base64.StdEncoding.EncodeToString(good), "test")
	if !adminSameKey(good) {
		t.Fatal("pinned key not adopted")
	}
	if _, err := os.Stat(filepath.Join(dir, "admin-pubkey")); err != nil {
		t.Fatal("learned key not stored in the trust directory")
	}

	// An insecure trust directory fails closed.
	_ = os.Chmod(dir, 0o777)
	ztTrustDirPath = ""
	applyAdminKeyPin("")
	if adminKeyPinned() != adminKeyPinInvalid {
		t.Fatal("a world-writable trust directory must refuse every admin key")
	}
}

// APGO_TRUST_BASE: one directory per network, enrolled by the client itself.
func TestTrustBasePerNetwork(t *testing.T) {
	e := newZTTestEnv(t)
	reset := func() { ztTrustDirPath, ztTrustNetDir = "", ""; ztLocalRequired.Store(false) }
	t.Cleanup(reset)
	sys := t.TempDir()
	_ = os.Chmod(sys, 0o755)
	base := filepath.Join(sys, "trust")
	if err := os.Mkdir(base, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("APGO_TRUST_BASE", base)
	t.Setenv("ADMIN_PUBLIC_KEY", "")
	t.Setenv("ADMIN_KEY_FP", "")
	good := adminKeyFingerprint(e.rootPub)
	_, evilPub := newTestAdminKey(t)
	evil := adminKeyFingerprint(evilPub)
	start := func(network, pin string, required bool) {
		reset()
		selectTrustDir(network, pin, required)
		applyAdminKeyPin(pin)
	}

	// An ordinary network is left alone.
	start("home", good, false)
	if ztTrustDir() != "" || adminKeyPinned() != good {
		t.Fatalf("an ordinary network got a trust directory (%q)", ztTrustDir())
	}
	// One that asks for zero trust is enrolled at the first start...
	start("home", good, true)
	home := trustDirFor(base, "home")
	if ztTrustDir() != home || adminKeyPinned() != good || !ztLocalRequired.Load() {
		t.Fatalf("not enrolled: dir=%q pin=%q", ztTrustDir(), adminKeyPinned())
	}
	// ...and from then on the user's config cannot change or drop the pin.
	for _, required := range []bool{true, false} {
		start("home", evil, required)
		if adminKeyPinned() != good || ztTrustDir() != home {
			t.Fatalf("the pin was replaced through the config (required=%v): %q", required, adminKeyPinned())
		}
	}
	// Another network has its own pin.
	start("work", evil, true)
	if adminKeyPinned() != evil || ztTrustDir() == home {
		t.Fatal("two networks share one trust directory")
	}

	// A running network that switches zero trust on enrolls this computer, and
	// the trial stays the network's decision.
	reset()
	clearAdminPub()
	setAdminPubBytes(e.rootPub)
	if tryTrustEnroll(base, "club") {
		t.Fatal("enrolled before zero trust was switched on")
	}
	if err := e.submit(ztKindMode, e.mode(true, time.Now().Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
	if !tryTrustEnroll(base, "club") {
		t.Fatal("not enrolled")
	}
	start("club", "", false)
	if adminKeyPinned() != good || ztLocalRequired.Load() {
		t.Fatalf("pin=%q required=%v", adminKeyPinned(), ztLocalRequired.Load())
	}
	// Renaming the network keeps the anchors.
	trustDirFollowsRename("club-2")
	start("club-2", evil, false)
	if adminKeyPinned() != good || ztLocalRequired.Load() {
		t.Fatalf("after the rename: pin=%q required=%v", adminKeyPinned(), ztLocalRequired.Load())
	}

	// The single directory of earlier versions is taken over by its network only.
	if err := os.WriteFile(filepath.Join(base, "admin_key_fp"), []byte(good+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	start("old", good, false)
	if ztTrustDir() == "" || adminKeyPinned() != good {
		t.Fatal("the earlier trust directory was not taken over")
	}
	start("other", evil, false)
	if ztTrustDir() != "" {
		t.Fatal("another network took over the earlier trust directory")
	}

	// A folder others can write to is never enrolled in, and an enrolled one
	// that became writable fails closed.
	_ = os.Chmod(base, 0o777)
	start("new", good, true)
	if ztTrustDir() != "" || trustHas(trustDirFor(base, "new"), "admin_key_fp") {
		t.Fatal("enrolled in an insecure folder")
	}
	start("home", good, false)
	if adminKeyPinned() != adminKeyPinInvalid {
		t.Fatal("an insecure base must fail closed")
	}
}
