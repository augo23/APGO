//go:build !windows

package main

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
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
