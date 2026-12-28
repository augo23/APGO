package main

// adminkey.go creates and uses the password-encrypted admin key. The key is
// distributed across the mesh (as ciphertext) via the client, so ANY node's
// admin panel can sign — given the admin password — by fetching the sealed blob
// and decrypting it transiently in memory. The seed is never stored or sent
// unencrypted, and is zeroed after each signature.
//
// Signature ordering uses a wall-clock nanosecond "seq" so multiple admin panels
// can sign independently without a shared counter (latest change wins).

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"time"
)

var adminKeyMu sync.Mutex

// genAdminKey creates a new password-encrypted admin signing key and returns its
// public key (base64). Refuses if the network already has one.
func genAdminKey(password string) (string, error) {
	// Block only if a usable SIGNING key already exists here. A bare trusted
	// public key (e.g. a stale one left on the state volume of a fresh network)
	// must not block creating one, or you'd be permanently locked out.
	if adminKeyAvailable() {
		return "", errors.New("an admin key already exists for this network")
	}
	if len(password) < minAdminPasswordLen {
		return "", fmt.Errorf("password must be at least %d characters", minAdminPasswordLen)
	}
	// Post-quantum admin key: a random seed, from which the ML-DSA-65 keypair is
	// derived deterministically. Only the 32-byte seed is encrypted at rest.
	// The key is bound to the network the local client is on (see
	// adminkeybind.go), so that network must be known, and another
	// network's key file must not be overwritten.
	if _, err := currentNetworkID(); err != nil {
		return "", fmt.Errorf("cannot create an admin key: %w", err)
	}
	if err := moveAsideForeignAdminKey(); err != nil {
		return "", err
	}
	seed := make([]byte, adminSignSeedSize())
	if _, err := rand.Read(seed); err != nil {
		return "", err
	}
	pubBytes, err := adminPubFromSeed(seed)
	if err != nil {
		return "", err
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	dk := pbkdf2SHA256([]byte(password), salt, pbkdfIter, 32)
	nonce, sealed, err := aesgcmSeal(dk, seed)
	if err != nil {
		zero(seed)
		return "", err
	}
	akf := adminKeyFile{
		Version:   1,
		PublicKey: base64.StdEncoding.EncodeToString(pubBytes),
		Salt:      base64.StdEncoding.EncodeToString(salt),
		Iter:      pbkdfIter,
		Nonce:     base64.StdEncoding.EncodeToString(nonce),
		Sealed:    base64.StdEncoding.EncodeToString(sealed),
		Epoch:     time.Now().UnixNano(),
	}
	signSealedBlob(&akf, seed)
	zero(seed)
	if err := saveAdminKeyFile(akf); err != nil {
		return "", err
	}
	if err := bindNewAdminKey(); err != nil {
		return "", err
	}
	if err := distributeSealedKey(akf); err != nil {
		// The client may have taken it and only the reply got lost.
		if g, ok := gossipedAdminKeyFile(); !ok || g.PublicKey != akf.PublicKey {
			// Nobody trusts this key, so nothing is lost by dropping it, and
			// keeping it would block creating a working one.
			_ = os.Remove(adminKeyPath())
			_ = os.Remove(adminKeyBindPath())
			return "", fmt.Errorf("no admin key was created: %w", err)
		}
	}
	// Turning on admission control: approve the current members so only NEW
	// devices need approval from here on.
	bootstrapApprovals(password)
	return akf.PublicKey, nil
}

func adminKeyPath() string { return env("ADMIN_KEY_FILE", "/adminkey/admin.key") }

// adminKeyConfigured reports whether THIS node holds the key file locally.
func adminKeyConfigured() bool {
	_, err := os.Stat(adminKeyPath())
	return err == nil
}

// adminKeyAvailable reports whether the network has an admin key this node can
// use to sign — either the local file, or the ciphertext gossiped to our client.
func adminKeyAvailable() bool {
	_, ok := currentAdminKeyFile()
	return ok
}

// networkHasAdminKey reports whether the NETWORK already has an admin key, even
// if the encrypted blob hasn't reached this node yet (the client trusts the
// admin public key). Used to refuse creating a second, conflicting key.
func networkHasAdminKey() bool {
	if adminKeyAvailable() {
		return true
	}
	if code, body, err := ctlGet("/api/info"); err == nil && code == 200 {
		var m struct {
			AdminTrusted bool `json:"admin_trusted"`
		}
		if json.Unmarshal(body, &m) == nil && m.AdminTrusted {
			return true
		}
	}
	return false
}

// currentAdminKeyFile returns the admin key blob, preferring the local file and
// falling back to the sealed blob gossiped to our client.
func currentAdminKeyFile() (adminKeyFile, bool) {
	local, lerr := loadAdminKeyFile()
	haveLocal := lerr == nil && local.PublicKey != ""
	gossiped, haveGossiped := gossipedAdminKeyFile()
	if !haveLocal {
		return gossiped, haveGossiped
	}
	// The local file is a COPY, and the password can be changed from any
	// node. If the network holds a newer blob for the same key, signed by that
	// key, the password was rotated elsewhere: adopt it, or the OLD password
	// would keep unlocking the key on this machine.
	if haveGossiped && gossiped.PublicKey == local.PublicKey &&
		gossiped.Epoch > local.Epoch && sealedBlobSigValid(gossiped) {
		if err := saveAdminKeyFile(gossiped); err != nil {
			log.Printf("[adminkey] could not refresh the local admin key file from the network's newer copy: %v", err)
		} else {
			log.Printf("[adminkey] local admin key file was stale (epoch %d < %d); replaced with the network's copy", local.Epoch, gossiped.Epoch)
		}
		return gossiped, true
	}
	// The reverse: this file is newer than the network's copy, because an
	// earlier password change was saved here but never distributed. Until it
	// is, the old password keeps working on every other node.
	if haveGossiped && gossiped.PublicKey == local.PublicKey &&
		local.Epoch > gossiped.Epoch && sealedBlobSigValid(local) {
		if err := distributeSealedKey(local); err != nil {
			log.Printf("[adminkey] the network still holds an older copy of the admin key (the old password works there): %v", err)
		} else {
			log.Printf("[adminkey] distributed this machine's newer admin key copy (epoch %d > %d)", local.Epoch, gossiped.Epoch)
		}
	}
	return local, true
}

// gossipedAdminKeyFile returns the sealed blob our client holds (gossiped by
// the network), if any.
func gossipedAdminKeyFile() (adminKeyFile, bool) {
	code, body, err := ctlGet("/api/admin-key-sealed")
	if err != nil || code != 200 {
		return adminKeyFile{}, false
	}
	var akf adminKeyFile
	if json.Unmarshal(body, &akf) != nil || akf.PublicKey == "" {
		return adminKeyFile{}, false
	}
	return akf, true
}

// distributeSealedKey hands the ciphertext blob to our client, which stores it
// and gossips it to every node. It reports whether the client accepted it.
func distributeSealedKey(akf adminKeyFile) error {
	blob, err := json.Marshal(akf)
	if err != nil {
		return err
	}
	code, body, err := ctlPost("/api/admin-key-sealed", blob)
	if err != nil {
		return fmt.Errorf("could not reach the local client: %w", err)
	}
	if code != 200 {
		return fmt.Errorf("the local client refused the new admin key blob (HTTP %d): %s", code, strings.TrimSpace(string(body)))
	}
	return nil
}

// loadAdminKeyFileRaw reads the key file with no network check; use
// loadAdminKeyFile (adminkeybind.go) for anything that signs or distributes.
func loadAdminKeyFileRaw() (adminKeyFile, error) {
	var akf adminKeyFile
	data, err := os.ReadFile(adminKeyPath())
	if err != nil {
		return akf, err
	}
	return akf, json.Unmarshal(data, &akf)
}

func saveAdminKeyFile(akf adminKeyFile) error {
	data, err := json.MarshalIndent(akf, "", "  ")
	if err != nil {
		return err
	}
	tmp := adminKeyPath() + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, adminKeyPath())
}

// openSeed derives the key-encryption key from password and opens the sealed
// seed. The caller MUST zero the returned seed after use.
func openSeed(akf adminKeyFile, password string) ([]byte, error) {
	salt, _ := base64.StdEncoding.DecodeString(akf.Salt)
	nonce, _ := base64.StdEncoding.DecodeString(akf.Nonce)
	sealed, _ := base64.StdEncoding.DecodeString(akf.Sealed)
	iter := akf.Iter
	if iter <= 0 {
		iter = pbkdfIter
	}
	dk := pbkdf2SHA256([]byte(password), salt, iter, 32)
	return aesgcmOpen(dk, nonce, sealed)
}

// changeAdminPassword re-encrypts the admin key under a new password (given the
// current one), bumps the epoch, and re-distributes it network-wide.
func changeAdminPassword(oldPw, newPw string) error {
	if len(newPw) < minAdminPasswordLen {
		return fmt.Errorf("new password must be at least %d characters", minAdminPasswordLen)
	}
	adminKeyMu.Lock()
	defer adminKeyMu.Unlock()

	akf, ok := currentAdminKeyFile()
	if !ok {
		return errors.New("no admin key available on this node")
	}
	seed, err := openSeed(akf, oldPw)
	if err != nil {
		return errWrongPassword
	}
	defer zero(seed)

	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	dk := pbkdf2SHA256([]byte(newPw), salt, pbkdfIter, 32)
	nonce, sealed, err := aesgcmSeal(dk, seed)
	if err != nil {
		return err
	}
	akf.Salt = base64.StdEncoding.EncodeToString(salt)
	akf.Nonce = base64.StdEncoding.EncodeToString(nonce)
	akf.Sealed = base64.StdEncoding.EncodeToString(sealed)
	akf.Iter = pbkdfIter
	akf.Epoch = time.Now().UnixNano()
	signSealedBlob(&akf, seed)

	// The network's copy first, this machine's file second. The other way
	// round, a failure in between left the new password here and the OLD one
	// valid everywhere else, and a retry with the old password was refused.
	if err := distributeSealedKey(akf); err != nil {
		// The client may have taken it and only the reply got lost.
		if g, ok := gossipedAdminKeyFile(); !ok || g.PublicKey != akf.PublicKey || g.Epoch != akf.Epoch {
			return fmt.Errorf("password NOT changed, the old one is still valid: %w", err)
		}
	}
	if localAdminKeyIs(akf.PublicKey) {
		if err := saveAdminKeyFile(akf); err != nil {
			// Not a failure: the client's newer copy wins over a stale file
			// (currentAdminKeyFile), which also retries this save.
			log.Printf("[adminkey] password changed, but the admin key file could not be updated: %v", err)
		}
	}
	return nil
}

// signRevocation decrypts the admin key with password and signs a revoke/restore
// for targetPubB64. Uses a wall-clock nanosecond seq (distributed-safe).
func signRevocation(password, targetPubB64, action string) (SignedRevocation, error) {
	adminKeyMu.Lock()
	defer adminKeyMu.Unlock()

	seq := time.Now().UnixNano()
	ts := time.Now().Unix()
	sig, err := adminSignB64(password, []byte(canonicalRevocation(action, targetPubB64, seq, ts)), false)
	if err != nil {
		return SignedRevocation{}, err
	}

	return SignedRevocation{
		Action: action,
		PubKey: targetPubB64,
		Seq:    seq,
		Ts:     ts,
		Sig:    sig,
	}, nil
}

// signProvision decrypts the admin key with password and signs an overlay-address
// / friendly-name assignment for targetPubB64.
func signProvision(password, targetPubB64, address, name string) (SignedProvision, error) {
	adminKeyMu.Lock()
	defer adminKeyMu.Unlock()

	seq := time.Now().UnixNano()
	ts := time.Now().Unix()
	sig, err := adminSignB64(password, []byte(canonicalProvision(targetPubB64, address, name, seq, ts)), false)
	if err != nil {
		return SignedProvision{}, err
	}

	return SignedProvision{
		PubKey:  targetPubB64,
		Address: address,
		Name:    name,
		Seq:     seq,
		Ts:      ts,
		Sig:     sig,
	}, nil
}

// signApproval signs an admission approve/deny for a device static key.
// signApproval signs an approval for the main network.
func signApproval(password, targetPubB64, action string) (SignedApproval, error) {
	return signApprovalBound(password, targetPubB64, action, networkTagOn(mainCtlSocket()))
}

// signNetworkConfig signs a new network name + PSK rotation with a fresh epoch.
func signNetworkConfig(password, name, psk string) (SignedNetworkConfig, error) {
	adminKeyMu.Lock()
	defer adminKeyMu.Unlock()

	epoch := time.Now().UnixNano()
	ts := time.Now().Unix()
	sig, err := adminSignB64(password, []byte(canonicalNetConfig(name, psk, epoch, ts)), true)
	if err != nil {
		return SignedNetworkConfig{}, err
	}

	return SignedNetworkConfig{NetworkName: name, PSK: psk, Epoch: epoch, Ts: ts,
		Sig: sig}, nil
}

// signNetworkPolicy signs a post-quantum on/off policy for a specific node
// (targetPubB64) or the whole network (targetPubB64 == "").
func signNetworkPolicy(password, targetPubB64 string, postQuantum bool) (SignedPolicy, error) {
	adminKeyMu.Lock()
	defer adminKeyMu.Unlock()
	epoch := time.Now().UnixNano()
	ts := time.Now().Unix()
	sig, err := adminSignB64(password, []byte(canonicalPolicy(targetPubB64, postQuantum, epoch, ts)), false)
	if err != nil {
		return SignedPolicy{}, err
	}
	return SignedPolicy{PubKey: targetPubB64, PostQuantum: postQuantum, Epoch: epoch, Ts: ts,
		Sig: sig}, nil
}

// bootstrapApprovals is called right after an admin key is created: it approves
// THIS node and every currently-connected peer, so admission control only gates
// devices that connect from now on (existing members aren't suddenly locked out).
func bootstrapApprovals(password string) {
	pubs := map[string]bool{}
	// Our own node key.
	if _, body, err := ctlGet("/api/info"); err == nil {
		var m struct {
			PubKey string `json:"public_key"`
		}
		if json.Unmarshal(body, &m) == nil && m.PubKey != "" {
			pubs[m.PubKey] = true
		}
	}
	// Every current session.
	if _, body, err := ctlGet("/api/sessions"); err == nil {
		var sess []struct {
			PubKey string `json:"pubkey"`
		}
		if json.Unmarshal(body, &sess) == nil {
			for _, s := range sess {
				if s.PubKey != "" {
					pubs[s.PubKey] = true
				}
			}
		}
	}
	for pub := range pubs {
		if rec, err := signApproval(password, pub, "approve"); err == nil {
			if blob, err := json.Marshal(rec); err == nil {
				_, _, _ = ctlPost("/api/approve-signed", blob)
			}
		}
	}
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// signNodeConfig signs a per-node (or network-wide) runtime config record.
// Same shape as signNetworkPolicy: unseal with the network admin password,
// sign the canonical string, wipe the seed.
func signNodeConfig(password string, c SignedNodeConfig) (SignedNodeConfig, error) {
	adminKeyMu.Lock()
	defer adminKeyMu.Unlock()
	c.Epoch = time.Now().UnixNano()
	c.Ts = time.Now().Unix()
	sig, err := adminSignB64(password, []byte(canonicalNodeConfig(c)), false)
	if err != nil {
		return SignedNodeConfig{}, err
	}
	c.Sig = sig
	return c, nil
}
