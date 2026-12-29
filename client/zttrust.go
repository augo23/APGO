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
// With APGO_TRUST_BASE set (by the desktop's privileged launcher, to a folder
// only root/SYSTEM can write), the client keeps a trust directory per network in
// there and enrolls this computer by itself: when the config asks for zero
// trust, or as soon as the network switches it on. The pin is written ONCE;
// replacing it takes deleting the directory as an administrator.
// APGO_TRUST_DIR names one such directory outright. The client reads its
// anchors ONLY from there:
//
//	<dir>/admin_key_fp       the pin
//	<dir>/admin_public_key   optional explicit admin key
//	<dir>/admin-pubkey       the learned admin key (written by this client)
//	<dir>/zt-state.json      zero-trust records
//
//	<dir>/follow_network     optional marker, see below
//
// and ignores admin_key_fp in the user's config and ADMIN_PUBLIC_KEY from the
// environment unless it matches the pin.
//
// A trust directory also implies zero trust's local rules: no
// trust-on-first-use, admission enforced from the first packet. Except with the
// marker file follow_network, which enrollment writes on a network that is
// only being moved to zero trust: the anchors are protected all the same, but
// when to start blocking is the network's (root-signed) decision. Without it, a
// computer that reconnected during the trial blocked everyone at once.
//
// If the directory is not secure (wrong owner, writable by others, a link),
// the client fails CLOSED: it refuses every admin key until it is fixed.

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var ztTrustDirPath string

// ztTrustDir returns the validated trust directory, or "".
func ztTrustDir() string { return ztTrustDirPath }

// ztTrustNetDir is this network's directory under APGO_TRUST_BASE, once it holds
// a pin; "" otherwise.
var ztTrustNetDir string

const trustFollowMarker = "follow_network"

func trustBase() string { return strings.TrimSpace(os.Getenv("APGO_TRUST_BASE")) }

// trustDirFor names a network's directory. The name is hashed because it may
// hold anything, including path separators.
func trustDirFor(base, network string) string {
	h := sha256.Sum256([]byte("APGOTRUST1|" + network))
	return filepath.Join(base, hex.EncodeToString(h[:8]))
}

func trustHas(dir, name string) bool {
	fi, err := os.Lstat(filepath.Join(dir, name))
	return err == nil && fi.Size() > 0
}

// selectTrustDir picks this network's trust directory, enrolling the computer
// first if the config already asks for zero trust. Call before applyAdminKeyPin.
func selectTrustDir(network, configPin string, required bool) {
	ztTrustNetDir = ""
	base := trustBase()
	if base == "" || network == "" {
		return
	}
	dir := trustDirFor(base, network)
	pin := normalizeAdminKeyFP(configPin)
	if pin == "" {
		if raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(os.Getenv("ADMIN_PUBLIC_KEY"))); err == nil && len(raw) > 0 {
			pin = adminKeyFingerprint(raw)
		}
	}
	if !trustHas(dir, "admin_key_fp") {
		// Before there was a directory per network, the base itself was one.
		if old := normalizeAdminKeyFP(readSecureFile(filepath.Join(base, "admin_key_fp"))); old != "" && (old == pin || pin == "" && required) {
			if err := copyTrustDir(base, dir); err != nil {
				log.Printf("[trust] could not move the trust anchors to %s: %v", dir, err)
			}
		}
	}
	if !trustHas(dir, "admin_key_fp") {
		if !required || pin == "" {
			return // nothing to protect yet; startTrustEnroller looks again later
		}
		if err := enrollTrustDir(dir, pin, false); err != nil {
			log.Printf("[trust] could not enroll this computer: %v", err)
			return
		}
	}
	if required {
		_ = os.Remove(filepath.Join(dir, trustFollowMarker))
	}
	ztTrustNetDir = dir
}

// enrollTrustDir writes the pin into a new trust directory.
func enrollTrustDir(dir, pin string, follow bool) error {
	if pin = normalizeAdminKeyFP(pin); pin == "" {
		return errors.New("no admin key fingerprint to pin")
	}
	if err := makeTrustDir(dir); err != nil {
		return err
	}
	if trustHas(dir, "admin_key_fp") {
		return nil // written once
	}
	if follow {
		if err := writePlainNoFollow(filepath.Join(dir, trustFollowMarker), []byte("1\n"), 0o644); err != nil {
			return err
		}
	}
	// The pin last: it is what makes the directory count.
	if err := writePlainNoFollow(filepath.Join(dir, "admin_key_fp"), []byte(pin+"\n"), 0o644); err != nil {
		return err
	}
	log.Printf("[trust] this computer is enrolled: admin key %s is pinned in %s", pin, dir)
	return nil
}

func makeTrustDir(dir string) error {
	base := filepath.Dir(dir)
	for _, p := range []string{filepath.Dir(base), base} {
		if err := pathOwnedSecurely(p); err != nil {
			return err
		}
	}
	if err := os.Mkdir(dir, 0o755); err != nil && !os.IsExist(err) {
		return err
	}
	return pathOwnedSecurely(dir)
}

// copyTrustDir copies the trust files of one directory to another, the pin last.
func copyTrustDir(from, to string) error {
	if err := makeTrustDir(to); err != nil {
		return err
	}
	for _, n := range []string{"admin_public_key", "admin-pubkey", trustFollowMarker, "admin_key_fp"} {
		v := readSecureFile(filepath.Join(from, n))
		if v == "" {
			continue
		}
		if err := writePlainNoFollow(filepath.Join(to, n), []byte(v+"\n"), 0o644); err != nil {
			return err
		}
	}
	// Read and written through the state-file functions: it is encrypted.
	if data, err := readStateFile(filepath.Join(from, "zt-state.json")); err == nil {
		return writeFileNoFollow(filepath.Join(to, "zt-state.json"), data, 0o644)
	}
	return nil
}

// trustDirFollowsRename gives the network's new name a trust directory of its
// own before the restart that applies it. The rotation is signed by the admin
// key this directory pins; without this the computer would come back with no
// protected anchors.
func trustDirFollowsRename(newName string) {
	if ztTrustNetDir == "" || newName == "" {
		return
	}
	to := trustDirFor(trustBase(), newName)
	if to == ztTrustNetDir || trustHas(to, "admin_key_fp") {
		return
	}
	if err := copyTrustDir(ztTrustNetDir, to); err != nil {
		log.Printf("[trust] could not carry the trust anchors over to the renamed network: %v", err)
	}
}

// startTrustEnroller enrolls this computer once the network switches zero trust
// on. The directory comes into force at the next start; until then the anchors
// this process already holds in memory count.
func startTrustEnroller(network string) {
	base := trustBase()
	if base == "" || network == "" || ztTrustDir() != "" || ztTrustNetDir != "" {
		return
	}
	go func() {
		for {
			if done := tryTrustEnroll(base, network); done {
				return
			}
			time.Sleep(time.Minute)
		}
	}()
}

func tryTrustEnroll(base, network string) (done bool) {
	if !ztRequired() || !adminKeySet() {
		return false
	}
	if err := enrollTrustDir(trustDirFor(base, network), adminKeyFingerprint(adminPubBytes()), !ztLocalRequired.Load()); err != nil {
		log.Printf("[trust] could not enroll this computer: %v", err)
	}
	return true // trying again without a restart would not change the answer
}

// initZTTrustDir validates the trust directory. It returns the pin found there
// ("" if none) and whether a trust directory is in force at all.
func initZTTrustDir() (pin string, inForce bool) {
	d := strings.TrimSpace(os.Getenv("APGO_TRUST_DIR"))
	if d == "" {
		d = ztTrustNetDir
	}
	if d == "" {
		return "", false
	}
	ztLocalRequired.Store(true) // until the directory is known to say otherwise
	if err := pathOwnedSecurely(d); err != nil {
		log.Printf("[trust] the trust directory is NOT secure (%v) — refusing every admin key until it is fixed", err)
		return adminKeyPinInvalid, true
	}
	above := []string{filepath.Dir(d)}
	if d == ztTrustNetDir {
		above = append(above, filepath.Dir(above[0])) // <system dir>/trust/<network>
	}
	for _, p := range above {
		if p == d {
			continue
		}
		if err := pathOwnedSecurely(p); err != nil {
			log.Printf("[trust] a folder above the trust directory is NOT secure (%v) — refusing every admin key until it is fixed", err)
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
	if _, err := os.Lstat(filepath.Join(d, trustFollowMarker)); err == nil {
		ztLocalRequired.Store(false)
		log.Printf("[trust] zero trust follows what the network's admin has switched on")
	}
	return pin, true
}

// readTrustFile returns a trust-directory file's trimmed contents, but only if
// the file itself is securely owned.
func readTrustFile(name string) string {
	d := ztTrustDir()
	if d == "" {
		return ""
	}
	return readSecureFile(filepath.Join(d, name))
}

func readSecureFile(p string) string {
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
