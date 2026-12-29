package main

import (
	"encoding/base64"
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

// fakeClient is a local overlay client on a unix socket whose network (and
// trusted admin key) the test switches.
type fakeClient struct {
	mu        sync.Mutex
	name, psk string
	trustedFP string
	unbound   []map[string]string // approvals the client holds without a tag
	posted    []SignedApproval    // approvals the panel submitted
}

func (f *fakeClient) set(name, psk, fp string) {
	f.mu.Lock()
	f.name, f.psk, f.trustedFP = name, psk, fp
	f.mu.Unlock()
	netIDCache.Lock()
	netIDCache.id = ""
	netIDCache.Unlock()
}

func (f *fakeClient) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.URL.Path {
	case "/api/join-info":
		_ = json.NewEncoder(w).Encode(map[string]string{"network_name": f.name, "psk": f.psk})
	case "/api/info":
		_ = json.NewEncoder(w).Encode(map[string]any{"admin_key_fp": f.trustedFP, "admin_trusted": f.trustedFP != "",
			"network_tag": "tag-" + f.name})
	case "/api/approvals-unbound":
		_ = json.NewEncoder(w).Encode(f.unbound)
	case "/api/approve-signed":
		var rec SignedApproval
		_ = json.NewDecoder(r.Body).Decode(&rec)
		f.posted = append(f.posted, rec)
		w.WriteHeader(http.StatusOK)
	case "/api/admin-key-sealed":
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusOK)
			return
		}
		http.NotFound(w, r)
	default:
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("{}"))
	}
}

// An admin key made for one network is not used, distributed or overwritten
// on another, unless that network already trusts it or its password is given.
func TestAdminKeyBoundToItsNetwork(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "akb") // short: unix socket path limit
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "c.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	fc := &fakeClient{}
	srv := &http.Server{Handler: fc}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	oldSock := controlSocket
	controlSocket = sock
	t.Cleanup(func() { controlSocket = oldSock })
	t.Setenv("ADMIN_KEY_FILE", filepath.Join(dir, "admin.key"))

	const pwA = "network-a-password"
	fc.set("net-a", "base64:AAAA", "")
	pubA, err := genAdminKey(pwA)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := loadAdminKeyFile(); err != nil {
		t.Fatalf("own network's key refused: %v", err)
	}
	fpA := adminKeyFingerprintB64(pubA)

	// The panel is now attached to an unrelated network.
	fc.set("net-b", "base64:BBBB", "")
	if _, err := loadAdminKeyFile(); !errors.Is(err, errAdminKeyOtherNetwork) {
		t.Fatalf("another network's key was accepted: %v", err)
	}
	if _, ok := currentAdminKeyFile(); ok {
		t.Fatal("another network's key is offered for signing")
	}
	if !foreignAdminKeyFile() {
		t.Fatal("foreign key not reported")
	}
	// Same network name, different PSK: still a different network.
	fc.set("net-a", "base64:CCCC", "")
	if _, err := loadAdminKeyFile(); !errors.Is(err, errAdminKeyOtherNetwork) {
		t.Fatal("a reused network name with another PSK accepted the key")
	}

	// PSK rotated, and the network still trusts this key: re-bound.
	fc.set("net-a", "base64:DDDD", fpA)
	if _, err := loadAdminKeyFile(); err != nil {
		t.Fatalf("key refused on its own network after a PSK change: %v", err)
	}
	fc.set("net-a", "base64:DDDD", "")
	if _, err := loadAdminKeyFile(); err != nil {
		t.Fatalf("re-binding did not stick: %v", err)
	}

	// Binding to another network needs the key's password.
	fc.set("net-e", "base64:EEEE", "")
	if err := bindForeignAdminKey("wrong-password-here"); err == nil {
		t.Fatal("bound with a wrong password")
	}
	if err := bindForeignAdminKey(pwA); err != nil {
		t.Fatalf("bind with the right password failed: %v", err)
	}
	if _, err := loadAdminKeyFile(); err != nil {
		t.Fatalf("bound key refused: %v", err)
	}

	// Creating a key on yet another network keeps the old one, moved aside.
	fc.set("net-f", "base64:FFFF", "")
	pubF, err := genAdminKey("network-f-password")
	if err != nil {
		t.Fatalf("could not create a key next to a foreign one: %v", err)
	}
	if pubF == pubA {
		t.Fatal("no new key was made")
	}
	entries, _ := os.ReadDir(dir)
	kept := false
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "admin.key.other-network-") && !strings.HasSuffix(e.Name(), ".network") {
			b, _ := os.ReadFile(filepath.Join(dir, e.Name()))
			kept = strings.Contains(string(b), pubA)
		}
	}
	if !kept {
		t.Fatal("the other network's key file was not kept")
	}

	// A legacy file with no binding, on a network that trusts nothing, is
	// refused (it could be any network's key).
	os.Remove(adminKeyBindPath())
	if _, err := loadAdminKeyFile(); !errors.Is(err, errAdminKeyOtherNetwork) {
		t.Fatalf("unbound key accepted on a network that does not trust it: %v", err)
	}

	// No local client: fail closed.
	fc.set("", "", "")
	if _, err := loadAdminKeyFile(); err == nil {
		t.Fatal("key used with no way to tell which network this is")
	}
}

// After an approval, the panel re-signs the network's unbound approvals bound
// to that network, with valid signatures and the same actions.
func TestResignUnboundApprovals(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "rsa")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "c.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	fc := &fakeClient{}
	srv := &http.Server{Handler: fc}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	oldSock := controlSocket
	controlSocket = sock
	t.Cleanup(func() { controlSocket = oldSock })
	t.Setenv("ADMIN_KEY_FILE", filepath.Join(dir, "admin.key"))

	const pw = "resign-test-password"
	fc.set("net-r", "base64:RRRR", "")
	pub, err := genAdminKey(pw)
	if err != nil {
		t.Fatal(err)
	}
	fc.mu.Lock()
	fc.posted = nil // bootstrapApprovals' own submissions
	fc.unbound = []map[string]string{{"pubkey": "QUFB", "action": "approve"}, {"pubkey": "QkJC", "action": "deny"}}
	fc.mu.Unlock()

	tag := networkTagOn(controlSocket)
	if tag != "tag-net-r" {
		t.Fatalf("network tag %q", tag)
	}
	resignUnboundApprovals(pw, controlSocket, tag, false)
	fc.mu.Lock()
	defer fc.mu.Unlock()
	if len(fc.posted) != 2 {
		t.Fatalf("re-signed %d approvals, want 2", len(fc.posted))
	}
	raw, _ := base64.StdEncoding.DecodeString(pub)
	for i, rec := range fc.posted {
		if rec.Net != tag || rec.Action != fc.unbound[i]["action"] || rec.PubKey != fc.unbound[i]["pubkey"] {
			t.Fatalf("re-signed record %d wrong: %+v", i, rec)
		}
		sig, _ := base64.StdEncoding.DecodeString(rec.Sig)
		if !adminVerifyWith(raw, []byte(canonicalApprovalNet(rec.Net, rec.Action, rec.PubKey, rec.Seq, rec.Ts)), sig) {
			t.Fatalf("re-signed record %d does not verify as a bound approval", i)
		}
	}
}

func adminVerifyWith(pub, msg, sig []byte) bool {
	pk, err := adminSig.UnmarshalBinaryPublicKey(pub)
	if err != nil {
		return false
	}
	return adminSig.Verify(pk, msg, sig, nil)
}
