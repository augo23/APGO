package main

// zttrust.go is the TRUST DIRECTORY: where a privileged client keeps the
// things that decide whom it trusts.
//
// On macOS and Windows the client runs as root/SYSTEM but its config and state
// live in the user's ~/.apgo, which any program running as that user can
// rewrite. Signed records there are harmless — they are verified — but the
// TRUST ANCHORS are not: the admin-key pin in client.yaml, the admin public
// key the desktop app passes in from that config, and the admin key the
// client persisted after trust-on-first-use. A user-level program that
// replaced any of them could make the root client obey an admin of its choice.
//
// With APGO_TRUST_DIR set (by the desktop's privileged launcher, to a folder
// only root/SYSTEM can write), the client reads its anchors ONLY from there:
//
//	<dir>/admin_key_fp       the pin (written by the launcher at enrollment)
//	<dir>/admin_public_key   optional explicit admin key
//	<dir>/admin-pubkey       the learned admin key (written by this client)
//	<dir>/zt-state.json      zero-trust records
//
// and ignores admin_key_fp in the user's config and ADMIN_PUBLIC_KEY from the
// environment unless it matches the pin. A trust directory also implies zero
// trust's local rules: no trust-on-first-use, admission enforced from the
// first packet.
//
// If the directory is not secure (wrong owner, writable by others, a link),
// the client fails CLOSED: it refuses every admin key until it is fixed.

import (
	"log"
	"os"
	"path/filepath"
	"strings"
)

var ztTrustDirPath string

// ztTrustDir returns the validated trust directory, or "".
func ztTrustDir() string { return ztTrustDirPath }

// initZTTrustDir validates APGO_TRUST_DIR. It returns the pin found there
// ("" if none) and whether a trust directory is in force at all.
func initZTTrustDir() (pin string, inForce bool) {
	d := strings.TrimSpace(os.Getenv("APGO_TRUST_DIR"))
	if d == "" {
		return "", false
	}
	ztLocalRequired.Store(true)
	if err := pathOwnedSecurely(d); err != nil {
		log.Printf("[trust] APGO_TRUST_DIR is NOT secure (%v) — refusing every admin key until it is fixed", err)
		return adminKeyPinInvalid, true
	}
	if parent := filepath.Dir(d); parent != d {
		if err := pathOwnedSecurely(parent); err != nil {
			log.Printf("[trust] the trust directory's parent is NOT secure (%v) — refusing every admin key until it is fixed", err)
			return adminKeyPinInvalid, true
		}
	}
	ztTrustDirPath = d
	pin = readTrustFile("admin_key_fp")
	if pin == "" {
		log.Printf("[trust] trust directory %s has no admin_key_fp: this node will not trust any admin key until one is enrolled", d)
		return adminKeyPinInvalid, true
	}
	log.Printf("[trust] trust anchors read from %s (user config and environment pins are ignored)", d)
	return pin, true
}

// readTrustFile returns a trust-directory file's trimmed contents, but only if
// the file itself is securely owned.
func readTrustFile(name string) string {
	d := ztTrustDir()
	if d == "" {
		return ""
	}
	p := filepath.Join(d, name)
	if _, err := os.Lstat(p); err != nil {
		return ""
	}
	if err := pathOwnedSecurely(p); err != nil {
		log.Printf("[trust] ignoring %s: %v", p, err)
		return ""
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// envTruthy reports whether an environment value means "on".
func envTruthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}
