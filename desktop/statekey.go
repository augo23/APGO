package main

// statekey.go encrypts what this app keeps in ~/.apgo (sealfile.go): the
// network keys above all, but also the dashboard login, the admin key files and
// every saved network.
//
// The key is shared with the client, which runs as root / SYSTEM and encrypts
// its own files with it. Each side keeps its copy where only it can read it:
// this app in the login Keychain (DPAPI on Windows, the desktop's keyring on
// Linux), the client in its protected folder (client/statekey.go). They meet
// over the control socket, which only this user and root can open:
//
//   - normally the client made the key, and this app fetches it once;
//   - on a fresh install this app may save a network before the client ever ran.
//     It then makes the key itself, and the client asks for it when it starts.
//
// Whichever side is behind catches up, so the two cannot stay apart.

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// userKeyStore is the login Keychain, DPAPI or the desktop's keyring. load returns os.ErrNotExist
// when it holds no key.
type userKeyStore interface {
	load() (*sealKey, error)
	save(*sealKey) error
}

var (
	appKeyMu   sync.Mutex // guards appKey and appKeyRead
	appKey     *sealKey
	appKeyRead bool

	appFileMu sync.Mutex // one writer at a time in ~/.apgo

	appKeySynced atomic.Bool // this run has taken over the client's key
	syncMu       sync.Mutex

	// Changed in tests.
	openUserKeyStore = newUserKeyStore
	clientKeyIDPath  = func() string { return filepath.Join(sysDir(), "state.key.id") }
	bootClientExists = bootStartEnabled
)

// currentAppKey is this app's copy of the key, or nil.
func currentAppKey() *sealKey {
	appKeyMu.Lock()
	defer appKeyMu.Unlock()
	if !appKeyRead {
		k, err := openUserKeyStore().load()
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Printf("[seal] could not read this app's key: %v", err)
			return nil // try again next time: the Keychain may be locked
		}
		appKey, appKeyRead = k, true
	}
	return appKey
}

// keepAppKey stores k and makes it current, but only once it can be read back:
// files encrypted with a key that was not kept are lost.
func keepAppKey(k *sealKey) error {
	appKeyMu.Lock()
	defer appKeyMu.Unlock()
	s := openUserKeyStore()
	if err := s.save(k); err != nil {
		return err
	}
	back, err := s.load()
	if err != nil {
		return err
	}
	if !back.same(k) {
		return errors.New("the stored key does not match")
	}
	appKey, appKeyRead = k, true
	return nil
}

// fetchClientKey asks the running client for the key. nil if there is no client,
// it is older than this feature, or it keeps no key.
func fetchClientKey() *sealKey {
	code, b, err := ctlDo("GET", "/api/state-key", nil)
	if err != nil || code != http.StatusOK {
		return nil
	}
	var r struct {
		Key string `json:"key"`
	}
	if json.Unmarshal(b, &r) != nil {
		return nil
	}
	k, err := parseSealKey([]byte(r.Key))
	if err != nil {
		return nil
	}
	return k
}

// writeKey is the key to encrypt a file with now, or nil to leave it readable.
//
// The one case for nil: an older client that cannot open encrypted files may
// still read ours. That is a client running right now, or one the system starts
// at boot, from its own copy, before the next Connect replaces it.
func writeKey() *sealKey {
	k := currentAppKey()
	if b, err := os.ReadFile(clientKeyIDPath()); err != nil || len(strings.TrimSpace(string(b))) == 0 {
		if bootClientExists() {
			return nil
		}
		if code, _, err := ctlDo("GET", "/api/info", nil); err == nil && code == http.StatusOK && fetchClientKey() == nil {
			return nil
		}
	}
	if k != nil {
		return k
	}
	if k = fetchClientKey(); k == nil {
		var err error
		if k, err = generateSealKey(); err != nil {
			return nil
		}
	}
	if err := keepAppKey(k); err != nil {
		log.Printf("[seal] could not store this app's key, so files stay unencrypted: %v", err)
		return nil
	}
	return k
}

// onlyClientHasKey: the settings are encrypted with the client's key, and this
// account does not have it. That happens after a change of desktop, because each
// has its own keyring. Once the client runs, the app gets the key from it.
func onlyClientHasKey() bool {
	b, err := os.ReadFile(configPath())
	if err != nil || !isSealed(b) {
		return false
	}
	if k := currentAppKey(); k != nil && k.ID() == sealedWith(b) {
		return false
	}
	id, err := os.ReadFile(clientKeyIDPath())
	return err == nil && strings.TrimSpace(string(id)) == sealedWith(b)
}

// readAppFile reads one of this app's files, encrypted or not.
func readAppFile(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil || !isSealed(b) {
		return b, err
	}
	k := currentAppKey()
	if k == nil || k.ID() != sealedWith(b) {
		if f := fetchClientKey(); f != nil && f.ID() == sealedWith(b) {
			if err := keepAppKey(f); err != nil {
				log.Printf("[seal] could not store this app's key: %v", err)
			}
			k = f
		}
	}
	if k == nil {
		return nil, fmt.Errorf("%s: %w and its key is not in this account's key store", path, errSealed)
	}
	return k.open(path, b)
}

// writeAppFile replaces one of this app's files. An encrypted file that this
// account cannot open is moved aside, never overwritten.
func writeAppFile(path string, data []byte, perm os.FileMode) error {
	k := writeKey()
	appFileMu.Lock()
	defer appFileMu.Unlock()
	if old, err := os.ReadFile(path); err == nil && isSealed(old) {
		if k == nil || k.ID() != sealedWith(old) {
			if cur := currentAppKey(); cur == nil || cur.ID() != sealedWith(old) {
				aside := fmt.Sprintf("%s.unreadable-%d", path, time.Now().Unix())
				if err := os.Rename(path, aside); err != nil {
					return err
				}
				log.Printf("[seal] moved %s to %s: it is encrypted with a key this account does not have", path, aside)
			}
		}
	}
	return putAppFile(path, data, perm, k)
}

func putAppFile(path string, data []byte, perm os.FileMode, k *sealKey) error {
	if k != nil {
		var err error
		if data, err = k.seal(path, data); err != nil {
			return err
		}
	}
	tmp := path + ".tmp"
	if err := os.Remove(tmp); err != nil && !os.IsNotExist(err) {
		return err
	}
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// ownFiles are the files this app writes, including the copies of client.yaml
// that older versions and hand edits left behind.
func ownFiles() []string {
	out := []string{configPath(), credsPath(), adminKeyPath(), adminKeyBindPath(), delegateKeyFile(), trackersPath()}
	for _, pat := range []string{filepath.Join(appDir(), "client.yaml.*"), filepath.Join(networksDir(), "*.yaml"),
		filepath.Join(networksDir(), "*.yaml.*")} {
		m, _ := filepath.Glob(pat)
		out = append(out, m...)
	}
	return out
}

// sealAppFiles encrypts every file of ours that is not, or that still uses the
// key before k.
func sealAppFiles(k, before *sealKey) {
	appFileMu.Lock()
	defer appFileMu.Unlock()
	n := 0
	for _, p := range ownFiles() {
		fi, err := os.Lstat(p)
		if err != nil || !fi.Mode().IsRegular() || strings.HasSuffix(p, ".tmp") {
			continue
		}
		b, err := os.ReadFile(p)
		if err != nil || len(b) == 0 || sealedWith(b) == k.ID() {
			continue // not ours to read, or done
		}
		if isSealed(b) {
			if before == nil || sealedWith(b) != before.ID() {
				continue
			}
			if b, err = before.open(p, b); err != nil {
				log.Printf("[seal] %v", err)
				continue
			}
		}
		if err := putAppFile(p, b, 0o600, k); err != nil {
			log.Printf("[seal] could not encrypt %s: %v", p, err)
			continue
		}
		n++
	}
	if n > 0 {
		log.Printf("[seal] encrypted %d file(s) in %s", n, appDir())
	}
}

// syncStateKey takes over the running client's key and encrypts this app's
// files with it. Called while connected until it has worked once.
func syncStateKey() {
	if !syncMu.TryLock() {
		return
	}
	defer syncMu.Unlock()
	if appKeySynced.Load() {
		return
	}
	k := fetchClientKey()
	if k == nil {
		return
	}
	before := currentAppKey()
	if !k.same(before) {
		if err := keepAppKey(k); err != nil {
			log.Printf("[seal] could not store this app's key, so its files stay as they are: %v", err)
			return
		}
	}
	sealAppFiles(k, before)
	appKeySynced.Store(true)
}

// unlockClient hands a waiting client the key it asks for by id.
func unlockClient(id string) bool {
	k := currentAppKey()
	if k == nil || k.ID() != id {
		return false
	}
	b, _ := json.Marshal(map[string]string{"key": k.String()})
	code, _, err := ctlDo("POST", "/api/state-key", b)
	return err == nil && code == http.StatusOK
}

// startOverWithoutKey tells a waiting client to set aside the files nobody can
// open. Used when the user sets the network up again.
func startOverWithoutKey() {
	b, _ := json.Marshal(map[string]bool{"forget": true})
	_, _, _ = ctlDo("POST", "/api/state-key", b)
}

// lockedHelp says what to do when the settings are here but not their key.
func lockedHelp() string {
	const again = "open Settings and join the network again; the old files are kept next to the new ones."
	switch {
	case runtime.GOOS != "linux":
		return "This computer's APGO files are encrypted and their key is missing from this account. " +
			strings.ToUpper(again[:1]) + again[1:]
	case !clientLocked.Load() && onlyClientHasKey():
		return "APGO's settings are encrypted, and their key in the desktop's keyring is out of reach here. " +
			"Connect works all the same, and the settings can be read again while connected."
	}
	return "APGO's settings are encrypted, and their key is in the desktop's keyring, which is locked or out of reach here. " +
		"Unlock it, or use APGO from the desktop. Only if the key is gone for good, " + again
}

// settingsLocked: this device is on a network, but its settings cannot be read.
func settingsLocked() bool {
	_, err := readAppFile(configPath())
	return errors.Is(err, errSealed)
}

// canConnect: there is a network to connect to. On Linux the client can do that
// with settings that only it can read (platform_linux.go).
func canConnect() bool {
	if runtime.GOOS == "linux" && onlyClientHasKey() {
		return true
	}
	c := loadConfig()
	return c.NetworkName != "" && c.PSK != ""
}
