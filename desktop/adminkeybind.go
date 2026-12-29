package main

// adminkeybind.go ties this machine's admin key file to the network it
// belongs to.
//
// The key file outlives the network it was made for: it sits on a volume or
// in the app folder, and the same panel can later be pointed at a different
// overlay (a new PSK and network name, a reused state volume, another network
// profile). Without a binding the panel would hand that key to the new
// network's client at startup and sign with it there. Nodes that still trust
// the first admin key they hear would then adopt it, and the holder of an
// unrelated network's admin password would become this network's admin.
//
// So the file is bound to a network ID: a hash of the network name and the
// PSK, read from the local client and stored next to the key as
// admin.key.network. The key file is used only if:
//
//   - its binding matches the network the local client is on; or
//   - that network already trusts exactly this admin key (its pinned or
//     learned fingerprint matches). Then the binding is written or updated.
//     This covers key files from before bindings existed, and PSK rotations,
//     which change the ID but not the key.
//
// Anything else is a key from another network. It is not distributed, not
// signed with, and not overwritten: creating a key for this network moves it
// aside first, and it is put back when the client is on its network again. To
// use it here anyway, the operator binds it by entering its password, which
// proves they hold it.

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var errAdminKeyOtherNetwork = errors.New("the admin key file on this machine belongs to a different network, so it is not used here")

// adminKeyFileMu guards swapping key files in and out.
var adminKeyFileMu sync.Mutex

func adminKeyBindPath() string { return adminKeyPath() + ".network" }

var netIDCache struct {
	sync.Mutex
	id string
	at time.Time
}

// currentNetworkID identifies the network the local client is on.
func currentNetworkID() (string, error) {
	netIDCache.Lock()
	defer netIDCache.Unlock()
	if netIDCache.id != "" && time.Since(netIDCache.at) < 10*time.Second {
		return netIDCache.id, nil
	}
	code, body, err := ztCtl(http.MethodGet, "/api/join-info", nil)
	if err != nil {
		return "", fmt.Errorf("the local client is not reachable: %w", err)
	}
	if code != http.StatusOK {
		return "", fmt.Errorf("the local client answered HTTP %d", code)
	}
	var m struct {
		Name string `json:"network_name"`
		PSK  string `json:"psk"`
	}
	if json.Unmarshal(body, &m) != nil || m.Name == "" || m.PSK == "" {
		return "", errors.New("the local client did not report its network")
	}
	netIDCache.id, netIDCache.at = networkIDOf(m.Name, m.PSK), time.Now()
	return netIDCache.id, nil
}

// networkTrustedAdminFP is the admin key fingerprint the local client trusts
// (pinned or learned), or "".
func networkTrustedAdminFP() string {
	code, body, err := ztCtl(http.MethodGet, "/api/info", nil)
	if err != nil || code != http.StatusOK {
		return ""
	}
	var m struct {
		FP string `json:"admin_key_fp"`
	}
	_ = json.Unmarshal(body, &m)
	return m.FP
}

func readAdminKeyBinding() string {
	b, err := readAppFile(adminKeyBindPath())
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func writeAdminKeyBinding(id string) error {
	return writeAppFile(adminKeyBindPath(), []byte(id+"\n"), 0o600)
}

var otherNetLog struct {
	sync.Mutex
	at time.Time
}

// checkAdminKeyBinding reports whether akf may be used on the current network,
// binding it when the network already trusts it.
func checkAdminKeyBinding(akf adminKeyFile) error {
	id, err := currentNetworkID()
	if err != nil {
		return fmt.Errorf("cannot confirm which network the admin key belongs to: %w", err)
	}
	bound := readAdminKeyBinding()
	if bound == id {
		return nil
	}
	if fp := networkTrustedAdminFP(); fp != "" && fp == adminKeyFingerprintB64(akf.PublicKey) {
		if err := writeAdminKeyBinding(id); err != nil {
			return fmt.Errorf("could not record the admin key's network: %w", err)
		}
		if bound == "" {
			log.Printf("[adminkey] bound the admin key file to this network (the network trusts this key)")
		} else {
			log.Printf("[adminkey] re-bound the admin key file to this network after a network change (the network still trusts this key)")
		}
		return nil
	}
	otherNetLog.Lock()
	if time.Since(otherNetLog.at) > time.Minute {
		otherNetLog.at = time.Now()
		log.Printf("[adminkey] %v (%s): it is ignored. Create a new key for this network, or bind this one with its password on the admin key page.",
			errAdminKeyOtherNetwork, adminKeyPath())
	}
	otherNetLog.Unlock()
	return errAdminKeyOtherNetwork
}

// loadAdminKeyFile returns this machine's admin key file, but only if it
// belongs to the network the local client is on.
func loadAdminKeyFile() (adminKeyFile, error) {
	load := func() (adminKeyFile, error) {
		akf, err := loadAdminKeyFileRaw()
		if err != nil || akf.PublicKey == "" {
			return akf, err
		}
		if err := checkAdminKeyBinding(akf); err != nil {
			return adminKeyFile{}, err
		}
		return akf, nil
	}
	akf, err := load()
	if (errors.Is(err, os.ErrNotExist) || errors.Is(err, errAdminKeyOtherNetwork)) && restoreAdminKey() {
		return load()
	}
	return akf, err
}

// foreignAdminKeyFile reports whether a key file exists here that is
// refused as another network's.
func foreignAdminKeyFile() bool {
	akf, err := loadAdminKeyFileRaw()
	if err != nil || akf.PublicKey == "" {
		return false
	}
	return errors.Is(checkAdminKeyBinding(akf), errAdminKeyOtherNetwork)
}

// moveAsideForeignAdminKey renames another network's key file out of the way
// before a new key is written in its place. It is kept, never deleted.
func moveAsideForeignAdminKey() error {
	if !foreignAdminKeyFile() {
		return nil
	}
	adminKeyFileMu.Lock()
	defer adminKeyFileMu.Unlock()
	_, err := setAsideAdminKey()
	return err
}

// setAsideAdminKey renames the key file, if there is one, out of the way. The
// new name, which it returns, ends in the ID of its network, by which
// restoreAdminKey finds it. The caller holds adminKeyFileMu.
func setAsideAdminKey() (string, error) {
	if _, err := os.Lstat(adminKeyPath()); os.IsNotExist(err) {
		return "", nil
	}
	dst := adminKeyPath() + ".other-network-" + time.Now().UTC().Format("20060102T150405Z")
	if b := readAdminKeyBinding(); isNetworkID(b) {
		dst += "-" + b
	}
	for i, base := 2, dst; ; i++ { // two within a second
		if _, err := os.Lstat(dst); os.IsNotExist(err) {
			break
		}
		dst = fmt.Sprintf("%s-%d", base, i)
	}
	if err := os.Rename(adminKeyPath(), dst); err != nil {
		return "", fmt.Errorf("could not move the other network's admin key aside: %w", err)
	}
	_ = os.Remove(adminKeyBindPath())
	log.Printf("[adminkey] moved the other network's admin key file to %s", dst)
	return dst, nil
}

func isNetworkID(s string) bool {
	return len(s) == 32 && strings.Trim(s, "0123456789abcdef") == ""
}

// restoreAdminKey puts back the key file that was set aside for the network the
// client is on now, and sets the present one aside in turn. Under zero trust no
// other device holds a copy, so without this a computer that switches between
// two networks could manage only the last one created.
func restoreAdminKey() bool {
	id, err := currentNetworkID()
	if err != nil {
		return false
	}
	adminKeyFileMu.Lock()
	defer adminKeyFileMu.Unlock()
	if readAdminKeyBinding() == id {
		return true // done by another request just now
	}
	found, _ := filepath.Glob(adminKeyPath() + ".other-network-*-" + id)
	if len(found) == 0 {
		return false
	}
	src := found[len(found)-1] // the names sort by time: the newest
	if _, err := setAsideAdminKey(); err != nil {
		log.Printf("[adminkey] %v", err)
		return false
	}
	if err := os.Rename(src, adminKeyPath()); err != nil {
		log.Printf("[adminkey] could not put back this network's admin key: %v", err)
		return false
	}
	if err := writeAdminKeyBinding(id); err != nil {
		log.Printf("[adminkey] could not record the admin key's network: %v", err)
	}
	log.Printf("[adminkey] put back this network's admin key file (%s)", filepath.Base(src))
	return true
}

// bindForeignAdminKey binds another network's key file to this network once
// its password opens it, then distributes it here.
func bindForeignAdminKey(password string) error {
	akf, err := loadAdminKeyFileRaw()
	if err != nil || akf.PublicKey == "" {
		return errors.New("there is no admin key file on this machine")
	}
	seed, err := openSeed(akf, password)
	if err != nil {
		return errors.New("wrong password for that admin key")
	}
	zero(seed)
	id, err := currentNetworkID()
	if err != nil {
		return err
	}
	if err := writeAdminKeyBinding(id); err != nil {
		return err
	}
	log.Printf("[adminkey] the operator bound the admin key file to this network with its password")
	return distributeSealedKey(akf)
}

// localAdminKeyIs reports whether this machine's key file holds the key
// pubB64, so saving a new copy of that key over it loses nothing. Another
// network's key file is never overwritten.
func localAdminKeyIs(pubB64 string) bool {
	akf, err := loadAdminKeyFileRaw()
	return err == nil && akf.PublicKey != "" && akf.PublicKey == pubB64
}

// bindNewAdminKey records the network a freshly created key belongs to.
func bindNewAdminKey() error {
	id, err := currentNetworkID()
	if err != nil {
		return fmt.Errorf("cannot create an admin key: %w", err)
	}
	return writeAdminKeyBinding(id)
}
