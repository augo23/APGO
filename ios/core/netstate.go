package overlaymobile

// Per-network admin state on mobile.
//
// The iOS and Android apps keep every network profile's state in ONE
// directory (the one holding node.key). resetAdminTrustState clears the
// in-memory trust when the process switches profiles, but the files were
// shared too: network B's run loaded network A's persisted admin key
// (admin-pubkey) and the approvals, provisions, policy, node config and
// name/PSK rotation A's admin had signed. With no pin on B, A's admin key was
// trusted on B, so A's admin could sign control records B's node would accept.
//
// Everything a network's admin signs, or that names its admin, now lives in a
// subdirectory owned by that network. The node key, the user-managed tracker
// list and the DHT routing table are not admin-signed and stay shared.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
)

// networkScopedStateFiles are the files that belong to one network's admin.
var networkScopedStateFiles = []string{
	"provisions.json",
	"admin-pubkey",
	"approvals.json",
	"netconfig.json",
	"policy.json",
	"nodeconfig.json",
	"revocations.json",
	"admin-key-sealed.json",
	"zt-state.json",
	"delegate.key",
	ztMoveFile,
}

// legacyStateMigrated marks that the pre-per-network files were moved out of
// the shared directory, so they are handed to one network only.
const legacyStateMigrated = ".netstate-migrated"

// networkStateID names a network's state directory. It is derived from the
// name AND the PSK the app was configured with (before any admin-signed
// rotation, which netconfig.json applies later), so two networks that share a
// name never share admin state.
func networkStateID(name, psk string) string {
	h := sha256.Sum256([]byte("apgo-netstate-v1\x00" + name + "\x00" + psk))
	return hex.EncodeToString(h[:12])
}

// networkStateKnown reports whether this device was on the network before this
// start (ztmove.go). Call it before networkStateDir, which creates the directory.
func networkStateKnown(base, name, psk string) bool {
	if _, err := os.Lstat(filepath.Join(base, "net-"+networkStateID(name, psk))); err == nil {
		return true
	}
	if _, err := os.Stat(filepath.Join(base, legacyStateMigrated)); err == nil {
		return false
	}
	return ztOlderState(base) // from before there was a directory per network
}

// networkStateDir returns (and creates) the network's admin-state directory
// under the shared state dir. On first use after an upgrade it moves the old
// shared files into this network: they were written by whichever network ran
// last, which is almost always the one being started.
func networkStateDir(base, name, psk string) (string, error) {
	dir := filepath.Join(base, "net-"+networkStateID(name, psk))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	if fi, err := os.Lstat(dir); err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("network state dir is not a plain directory")
	}
	marker := filepath.Join(base, legacyStateMigrated)
	if _, err := os.Stat(marker); errors.Is(err, os.ErrNotExist) {
		for _, f := range networkScopedStateFiles {
			src, dst := filepath.Join(base, f), filepath.Join(dir, f)
			if _, err := os.Lstat(dst); err == nil {
				_ = os.Remove(src) // this network already has its own copy
				continue
			}
			_ = os.Rename(src, dst)
		}
		_ = os.WriteFile(marker, []byte("1"), 0o600)
	}
	return dir, nil
}

// removeNetworkStateDirs deletes every network's admin-state directory (the
// full wipe the app requests when a network is deleted).
func removeNetworkStateDirs(base string) {
	matches, _ := filepath.Glob(filepath.Join(base, "net-*"))
	for _, m := range matches {
		if fi, err := os.Lstat(m); err == nil && fi.IsDir() {
			_ = os.RemoveAll(m)
		}
	}
}
