package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// Tests never touch the real Keychain or this computer's own client, and never
// show a notification.
func init() {
	useTestKeyStore()
	sealedNotice.Do(func() {})
}

type memUserStore struct {
	mu   sync.Mutex
	k    *sealKey
	fail bool
}

func (s *memUserStore) load() (*sealKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.k == nil {
		return nil, os.ErrNotExist
	}
	return s.k, nil
}

func (s *memUserStore) save(k *sealKey) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fail {
		return errors.New("locked")
	}
	s.k = k
	return nil
}

func useTestKeyStore() *memUserStore {
	s := &memUserStore{}
	openUserKeyStore = func() userKeyStore { return s }
	clientKeyIDPath = func() string { return filepath.Join(os.TempDir(), "apgo-test-no-such-file") }
	bootClientExists = func() bool { return false }
	forgetAppKey()
	return s
}

// forgetAppKey is what a restart of the app does.
func forgetAppKey() {
	appKeyMu.Lock()
	appKey, appKeyRead = nil, false
	appKeyMu.Unlock()
	appKeySynced.Store(false)
}

func sealTestHome(t *testing.T) *memUserStore {
	t.Helper()
	h, err := os.MkdirTemp("/tmp", "apgo") // the socket path must stay short
	if err != nil {
		t.Skip(err)
	}
	t.Cleanup(func() { os.RemoveAll(h); useTestKeyStore() })
	t.Setenv("HOME", h)
	return useTestKeyStore()
}

// keyClient is a client that shares its key, or waits for one.
type keyClient struct {
	mu     sync.Mutex
	key    *sealKey
	wants  string
	forgot bool
}

func (c *keyClient) serve(t *testing.T) {
	t.Helper()
	old := testControlSocket
	testControlSocket = filepath.Join(appDir(), "control.sock")
	ln, err := net.Listen("unix", controlSocket())
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/info", func(w http.ResponseWriter, r *http.Request) {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.wants != "" {
			_ = json.NewEncoder(w).Encode(map[string]any{"needs_state_key": c.wants})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"public_key": "x"})
	})
	mux.HandleFunc("/api/state-key", func(w http.ResponseWriter, r *http.Request) {
		c.mu.Lock()
		defer c.mu.Unlock()
		if r.Method == http.MethodPost {
			var req struct {
				Key    string
				Forget bool
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req.Forget {
				c.forgot, c.wants = true, ""
				c.key, _ = generateSealKey() // as the real one does next
				return
			}
			k, err := parseSealKey([]byte(req.Key))
			if err != nil || k.ID() != c.wants {
				http.Error(w, "no", http.StatusBadRequest)
				return
			}
			c.key, c.wants = k, ""
			return
		}
		if c.key == nil || c.wants != "" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"key": c.key.String(), "id": c.key.ID()})
	})
	srv := &http.Server{Handler: mux}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close(); testControlSocket = old })
}

const testPSK = "base64:VEhFLVBTSy1JUy1IRVJF"

func onDisk(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func noSecretOnDisk(t *testing.T) {
	t.Helper()
	_ = filepath.Walk(appDir(), func(p string, fi os.FileInfo, err error) error {
		if err == nil && fi.Mode().IsRegular() {
			if b := onDisk(t, p); bytes.Contains(b, []byte("VEhFLVBTSy1JUy1IRVJF")) {
				t.Errorf("%s still shows the network key", p)
			}
		}
		return nil
	})
}

// A new installation never writes the network key in the clear, not even
// before the client has run for the first time.
func TestFreshInstallIsEncryptedFromTheFirstSave(t *testing.T) {
	store := sealTestHome(t)
	if err := saveConfig(mConfig{NetworkName: "home", PSK: testPSK}); err != nil {
		t.Fatal(err)
	}
	if _, err := registerCurrentProfile(); err != nil {
		t.Fatal(err)
	}
	noSecretOnDisk(t)
	forgetAppKey()
	if c := loadConfig(); c.PSK != testPSK {
		t.Fatalf("after a restart: %+v", c)
	}
	// The client starts, finds the encrypted config, and asks.
	c := &keyClient{wants: sealedWith(onDisk(t, configPath()))}
	c.serve(t)
	if _, ok := fetchInfo(); !ok || !c.key.same(store.k) {
		t.Fatal("the client did not get the key")
	}
}

// An upgrade: nothing is encrypted while an old client may still have to read
// it. Once the new client runs, everything is, old copies included.
func TestUpgradeEncryptsOnceTheClientCanRead(t *testing.T) {
	store := sealTestHome(t)
	bootClientExists = func() bool { return true }
	if err := saveConfig(mConfig{NetworkName: "home", PSK: testPSK}); err != nil {
		t.Fatal(err)
	}
	if isSealed(onDisk(t, configPath())) {
		t.Fatal("an old client started at boot could not read this")
	}
	bak := configPath() + ".bak-1788448143"
	prof := filepath.Join(networksDir(), "work.yaml")
	for _, p := range []string{bak, prof} {
		if err := os.WriteFile(p, []byte("network_name: work\npsk: "+testPSK+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := saveCreds(webCreds{Username: "me", Hash: "h", Salt: "s", Iter: 1}); err != nil {
		t.Fatal(err)
	}

	c := &keyClient{key: testSealKey(t)}
	c.serve(t)
	syncStateKey()
	noSecretOnDisk(t)
	if !store.k.same(c.key) {
		t.Fatal("the app did not take over the client's key")
	}
	for _, p := range []string{configPath(), bak, prof, credsPath()} {
		if !isSealed(onDisk(t, p)) {
			t.Errorf("%s is not encrypted", p)
		}
	}
	if got := listProfiles(); len(got) != 1 || got[0] != "work" {
		t.Fatalf("profiles: %v", got)
	}
	if cr, ok := loadCreds(); !ok || cr.Username != "me" {
		t.Fatal("the dashboard login was lost")
	}
}

// App and client made different keys: the client's wins and nothing is lost.
func TestAppAdoptsTheClientsKey(t *testing.T) {
	sealTestHome(t)
	if err := saveConfig(mConfig{NetworkName: "home", PSK: testPSK}); err != nil {
		t.Fatal(err)
	}
	c := &keyClient{key: testSealKey(t)}
	c.serve(t)
	syncStateKey()
	if sealedWith(onDisk(t, configPath())) != c.key.ID() {
		t.Fatal("still encrypted with the app's old key")
	}
	if loadConfig().PSK != testPSK {
		t.Fatal("the config did not survive the change of key")
	}
}

// A key store that refuses must cost encryption, never the settings.
func TestNoKeyStoreMeansNoEncryption(t *testing.T) {
	store := sealTestHome(t)
	store.fail = true
	if err := saveConfig(mConfig{NetworkName: "home", PSK: testPSK}); err != nil {
		t.Fatal(err)
	}
	if isSealed(onDisk(t, configPath())) {
		t.Fatal("encrypted with a key nobody kept")
	}
}

// The key is gone on both sides. Joining again works, and the old file is kept.
func TestLostKeyKeepsTheOldFile(t *testing.T) {
	sealTestHome(t)
	if err := saveConfig(mConfig{NetworkName: "home", PSK: testPSK}); err != nil {
		t.Fatal(err)
	}
	was := onDisk(t, configPath())
	useTestKeyStore()
	c := &keyClient{wants: sealedWith(was)}
	c.serve(t)
	if _, ok := fetchInfo(); ok || !clientLocked.Load() {
		t.Fatal("a client waiting for a lost key must show as locked")
	}
	if c := loadConfig(); c.PSK != "" {
		t.Fatalf("read a config without its key: %+v", c)
	}
	if err := saveConfig(mConfig{NetworkName: "again", PSK: testPSK}); err != nil {
		t.Fatal(err)
	}
	if !c.forgot {
		t.Fatal("the client still waits for the lost key")
	}
	if loadConfig().NetworkName != "again" {
		t.Fatal("the new settings were not kept")
	}
	m, _ := filepath.Glob(configPath() + ".unreadable-*")
	if len(m) != 1 || !bytes.Equal(onDisk(t, m[0]), was) {
		t.Fatalf("the old file was not kept: %v", m)
	}
	if strings.Contains(string(onDisk(t, configPath())), "again") {
		t.Fatal("the new settings are not encrypted")
	}
}
