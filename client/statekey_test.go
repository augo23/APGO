package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type memKeyStore struct{ k *sealKey }

func (s *memKeyStore) load() (*sealKey, error) {
	if s.k == nil {
		return nil, os.ErrNotExist
	}
	return s.k, nil
}
func (s *memKeyStore) save(k *sealKey) error { s.k = k; return nil }

// stateDir points every state file at a temporary directory and gives this
// "computer" an empty key store.
func stateDir(t *testing.T) (string, *memKeyStore) {
	t.Helper()
	d := t.TempDir()
	for e, f := range map[string]string{"CLIENT_CONFIG": "client.yaml", "NETCONFIG_FILE": "netconfig.json",
		"NODE_CONFIG_FILE": "nodeconfig.json", "POLICY_FILE": "policy.json", "SETUP_FILE": "setup.json",
		"TRACKERS_FILE": "trackers.txt", "REVOCATIONS_FILE": "revocations.json"} {
		t.Setenv(e, filepath.Join(d, f))
	}
	for _, e := range []string{"APGO_STATE_KEY_FILE", "CREDENTIALS_DIRECTORY", "APGO_NET_CHILD", "CONTROL_SOCKET"} {
		t.Setenv(e, "")
	}
	s := &memKeyStore{}
	old, oldKey, oldShared := openKeyStore, stateSeal.Load(), stateKeyShared.Load()
	openKeyStore = func() keyStore { return s }
	forget := func() { stateSeal.Store(nil); stateKeyShared.Store(false) }
	forget()
	t.Cleanup(func() { openKeyStore = old; stateSeal.Store(oldKey); stateKeyShared.Store(oldShared) })
	return d, s
}

func raw(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// An upgrade: the first start makes a key, and every file is encrypted the
// first time it is read. The node key must survive, or the node would come back
// as a different device.
func TestStateIsEncryptedAfterUpgrade(t *testing.T) {
	d, store := stateDir(t)
	nk := filepath.Join(d, "node.key")
	before, err := loadOrCreateKey(nk)
	if err != nil {
		t.Fatal(err)
	}
	rev := filepath.Join(d, "revocations.json")
	if err := os.WriteFile(rev, []byte(`[{"pubkey":"SECRETISH"}]`), 0o640); err != nil {
		t.Fatal(err)
	}
	if isSealed(raw(t, nk)) {
		t.Fatal("no key yet: the file should be plain")
	}

	initStateKey()
	if store.k == nil || stateSeal.Load() == nil {
		t.Fatal("no key was created")
	}
	for i := 0; i < 2; i++ { // the upgrade, then a restart
		after, err := loadOrCreateKey(nk)
		if err != nil || after != before {
			t.Fatalf("start %d: the node key changed (%v)", i, err)
		}
		if b, err := readStateFile(rev); err != nil || !bytes.Contains(b, []byte("SECRETISH")) {
			t.Fatalf("start %d: %q %v", i, b, err)
		}
		if b := raw(t, nk); !isSealed(b) || bytes.Contains(b, before.priv[:]) {
			t.Fatal("the node key is still readable on disk")
		}
		if b := raw(t, rev); !isSealed(b) || bytes.Contains(b, []byte("SECRETISH")) {
			t.Fatal("the revocations are still readable on disk")
		}
		stateSeal.Store(nil)
		initStateKey()
	}
	if fi, _ := os.Stat(rev); fi.Mode().Perm() != 0o640 {
		t.Fatalf("permissions changed to %v", fi.Mode())
	}
	if _, err := os.Stat(rev + ".tmp"); !os.IsNotExist(err) {
		t.Fatal("a temporary file was left behind")
	}
}

// Without its key a node must neither read an encrypted file as missing nor
// replace it.
func TestEncryptedStateIsNeverOverwrittenWithoutItsKey(t *testing.T) {
	d, _ := stateDir(t)
	initStateKey()
	p := filepath.Join(d, "node.key")
	if _, err := loadOrCreateKey(p); err != nil {
		t.Fatal(err)
	}
	was := raw(t, p)
	other, _ := generateSealKey()
	for _, k := range []*sealKey{nil, other} {
		stateSeal.Store(k)
		if _, err := loadOrCreateKey(p); !errors.Is(err, errSealed) {
			t.Fatalf("want errSealed, got %v", err)
		}
		if err := writeFileNoFollow(p, []byte("x"), 0o600); !errors.Is(err, errSealed) {
			t.Fatalf("overwrote it: %v", err)
		}
		if err := writeFileNoFollow(p+".tmp", []byte("x"), 0o600); !errors.Is(err, errSealed) {
			t.Fatalf("would have renamed over it: %v", err)
		}
	}
	if !bytes.Equal(raw(t, p), was) {
		t.Fatal("the file changed")
	}
}

// A fresh install: the app encrypted its settings before the client ever ran.
// The client waits, takes only the key that opens them, and keeps it.
func TestClientGetsItsKeyFromTheApp(t *testing.T) {
	d, store := stateDir(t)
	appKey, _ := generateSealKey()
	sealed, _ := appKey.seal("client.yaml", []byte("network_name: home\npsk: base64:AAAA\n"))
	if err := os.WriteFile(filepath.Join(d, "client.yaml"), sealed, 0o600); err != nil {
		t.Fatal(err)
	}
	sd, err := os.MkdirTemp("/tmp", "apgo") // socket paths are short
	if err != nil {
		t.Skip(err)
	}
	defer os.RemoveAll(sd)
	sock := filepath.Join(sd, "s")
	t.Setenv("CONTROL_SOCKET", sock)
	done := make(chan struct{})
	go func() { initStateKey(); close(done) }()

	cl := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		}}}
	var info map[string]any
	for i := 0; ; i++ {
		if r, err := cl.Get("http://x/api/info"); err == nil {
			_ = json.NewDecoder(r.Body).Decode(&info)
			r.Body.Close()
			break
		}
		if i > 300 {
			t.Fatal("the client never asked for its key")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if info["needs_state_key"] != appKey.ID() {
		t.Fatalf("asks for the wrong key: %v", info)
	}
	if anotherClientIsLive(sock) {
		t.Fatal("a waiting client must not count as a running one")
	}
	post := func(k *sealKey) int {
		b, _ := json.Marshal(map[string]string{"key": k.String()})
		r, err := cl.Post("http://x/api/state-key", "application/json", bytes.NewReader(b))
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		return r.StatusCode
	}
	wrong, _ := generateSealKey()
	if c := post(wrong); c != http.StatusBadRequest {
		t.Fatalf("a key that opens nothing was answered with %d", c)
	}
	if c := post(appKey); c != http.StatusOK {
		t.Fatalf("the right key was answered with %d", c)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("still waiting")
	}
	if !store.k.same(appKey) {
		t.Fatal("the key was not kept for the next start")
	}
	cfg, err := loadConfig()
	if err != nil || cfg.NetworkName != "home" {
		t.Fatalf("config: %+v %v", cfg, err)
	}
}

// A key an operator mounted encrypts the state, is never handed out, and the
// config file they deploy is left as they wrote it.
func TestOperatorKey(t *testing.T) {
	d, store := stateDir(t)
	k, _ := generateSealKey()
	kf := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(kf, []byte(k.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("APGO_STATE_KEY_FILE", kf)
	conf := filepath.Join(d, "client.yaml")
	if err := os.WriteFile(conf, []byte("network_name: k8s\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	initStateKey()
	if !stateSeal.Load().same(k) || store.k != nil {
		t.Fatal("the mounted key is not the one in use")
	}
	if _, err := loadConfig(); err != nil {
		t.Fatal(err)
	}
	if isSealed(raw(t, conf)) {
		t.Fatal("rewrote the operator's config file")
	}
	w := httptest.NewRecorder()
	handleStateKeyGet(w, httptest.NewRequest("GET", "/api/state-key", nil))
	if w.Code != http.StatusNotFound || strings.Contains(w.Body.String(), k.String()) {
		t.Fatalf("handed out the operator's key: %d", w.Code)
	}
}

// An unchanged file keeps its bytes (a snapshot job compares them); a changed
// one is encrypted anew.
func TestUnchangedStateKeepsItsBytes(t *testing.T) {
	d, _ := stateDir(t)
	k, err := generateSealKey()
	if err != nil {
		t.Fatal(err)
	}
	stateSeal.Store(k)
	p := filepath.Join(d, "policy.json")
	save := func(s string) []byte {
		t.Helper()
		if err := writeFileNoFollow(p+".tmp", []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(p+".tmp", p); err != nil {
			t.Fatal(err)
		}
		if got, err := readStateFile(p); err != nil || string(got) != s {
			t.Fatalf("read back %q, %v; want %q", got, err, s)
		}
		return raw(t, p)
	}
	one := save("one")
	if !bytes.Equal(one, save("one")) {
		t.Fatal("an unchanged file was encrypted again")
	}
	if two := save("two"); bytes.Equal(one, two) || !isSealed(two) {
		t.Fatal("a changed file was not encrypted anew")
	}
}
