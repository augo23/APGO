package main

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// ztFakeClient stores what the panel submits, as the local client would, and
// records the order it came in. (The signatures themselves are pinned by
// zt_canonical_test.go and verified by the client's own tests.)
type ztFakeClient struct {
	mu         sync.Mutex
	peers      []map[string]any
	selfExit   bool
	rejectCert bool
	sealed     []byte
	certs      []SignedDeviceCert
	dels       []SignedDelegation
	mode       *SignedZTMode
	order      []string

	revoked    map[string]bool
	holders    []string
	trial      []map[string]any
	provisions []SignedProvision
	nodeConfig map[string]SignedNodeConfig
	trustedFP  string

	netName, netPSK string // the network the client is on
	localRequired   bool
}

func (f *ztFakeClient) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	put := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	switch r.URL.Path {
	case "/api/join-info":
		name, psk := f.netName, f.netPSK
		if name == "" {
			name, psk = "new-net", "base64:AAAA"
		}
		put(map[string]string{"network_name": name, "psk": psk})
	case "/api/admin-key-sealed":
		if r.Method == http.MethodPost {
			f.sealed, _ = io.ReadAll(r.Body)
			f.order = append(f.order, "sealed")
			put(map[string]bool{"ok": true})
			return
		}
		if f.sealed == nil {
			http.Error(w, "none", http.StatusNotFound)
			return
		}
		_, _ = w.Write(f.sealed)
	case "/api/info":
		put(map[string]any{"public_key": testKeyB64(1), "overlay_ip": "10.9.0.1", "friendly_name": "self",
			"exit_node": f.selfExit, "network_tag": "tag", "admin_key_fp": f.trustedFP})
	case "/api/sessions":
		put(f.peers)
	case "/api/zt":
		if r.Method == http.MethodPost {
			var req struct {
				Kind   string          `json:"kind"`
				Record json.RawMessage `json:"record"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			f.order = append(f.order, req.Kind)
			switch req.Kind {
			case "cert":
				var c SignedDeviceCert
				_ = json.Unmarshal(req.Record, &c)
				f.certs = append(f.certs, c)
			case "delegation":
				var d SignedDelegation
				_ = json.Unmarshal(req.Record, &d)
				f.dels = append(f.dels, d)
			case "mode":
				f.mode = new(SignedZTMode)
				_ = json.Unmarshal(req.Record, f.mode)
			}
			put(map[string]bool{"ok": true})
			return
		}
		z := ztRemote{Mode: f.mode, Required: f.mode != nil && f.mode.Enabled, SelfPubKey: testKeyB64(1), ModeHolders: f.holders,
			LocalRequired: f.localRequired}
		if z.Required {
			z.Active = f.mode.EnforceAfter <= time.Now().Unix()
			z.WarnOnly = !z.Active
		}
		b, _ := json.Marshal(f.trial)
		_ = json.Unmarshal(b, &z.Trial)
		newest := map[string]int{}
		for i, c := range f.certs {
			newest[c.PubKey] = i // as the real client: one per device, the latest
		}
		for i, c := range f.certs {
			if newest[c.PubKey] != i {
				continue
			}
			gone := f.revoked[c.PubKey]
			z.Certs = append(z.Certs, ztRemoteCert{SignedDeviceCert: c, Valid: !f.rejectCert && !gone, Revoked: gone, ExpiresIn: c.NotAfter - time.Now().Unix()})
		}
		for _, d := range f.dels {
			z.Delegations = append(z.Delegations, ztRemoteDelegation{SignedDelegation: d, FP: delegateFPHex(d.DelegatePub), Valid: true})
		}
		put(z)
	case "/api/provision-signed":
		var p SignedProvision
		_ = json.NewDecoder(r.Body).Decode(&p)
		f.provisions = append(f.provisions, p)
		put(map[string]bool{"ok": true})
	case "/api/node-config-record":
		put(f.nodeConfig[r.URL.Query().Get("pubkey")])
	default:
		put(map[string]any{})
	}
}

// testKeyB64 is a 32-byte device key filled with b.
func testKeyB64(b byte) string {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = b
	}
	out, _ := json.Marshal(raw)
	return strings.Trim(string(out), `"`)
}

func newZTFake(t *testing.T) *ztFakeClient {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "ztd") // short: unix socket path limit
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "c.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	f := &ztFakeClient{}
	srv := &http.Server{Handler: f}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	useTestClient(t, dir, sock)
	testDelegateKeyFile = filepath.Join(dir, "delegate-key.json")
	netIDCache.Lock()
	netIDCache.id = ""
	netIDCache.Unlock()
	ztCertifiedCache.invalidate()
	ztRenewedAt.Store(time.Now().Unix()) // no background renewal in these tests
	t.Cleanup(func() {
		testDelegateKeyFile = ""
		ztCertifiedCache.invalidate()
		ztRenewedAt.Store(0)
	})
	return f
}

const ztTestPassword = "a new network's password"

// A new network with one node enforces zero trust from the start.
func TestNewNetworkIsZeroTrust(t *testing.T) {
	f := newZTFake(t)
	f.selfExit = true
	if _, err := genAdminKey(ztTestPassword); err != nil {
		t.Fatal(err)
	}
	msg := newNetworkZTMessage(ztTestPassword)
	if f.mode == nil || !f.mode.Enabled || f.mode.EnforceAfter > time.Now().Unix() {
		t.Fatalf("mode %+v (%s)", f.mode, msg)
	}
	if f.mode.CertLifetime != ztNewNetworkCertDays*86400 {
		t.Fatalf("certificate lifetime %d", f.mode.CertLifetime)
	}
	if f.order[len(f.order)-1] != "mode" {
		t.Fatalf("published in order %v; the mode must come last", f.order)
	}
	if len(f.certs) != 1 || f.certs[0].OverlayIP != "10.9.0.1" || !f.certs[0].Exit {
		t.Fatalf("certificates %+v: want this node, with the exit right it is using", f.certs)
	}
	// Whoever renews unattended needs a key that signs without a password.
	if delegateKeyEncrypted {
		if len(f.dels) != 0 {
			t.Fatal("a desktop created an admin device key nobody asked for")
		}
	} else if len(f.dels) != 1 || passwordNeeded(false) {
		t.Fatal("this node cannot renew certificates by itself")
	}
	if _, err := enableZTForNewNetwork(ztTestPassword); err == nil {
		t.Fatal("an existing zero-trust setting was replaced")
	}
}

// With other devices connected they are certified too, and nothing is blocked
// for a day.
func TestNewNetworkWithPeersWarnsFirst(t *testing.T) {
	f := newZTFake(t)
	f.peers = []map[string]any{
		{"pubkey": testKeyB64(2), "overlay_ip": "10.9.0.2", "name": "nas", "exit": true, "approved": true},
		{"pubkey": testKeyB64(3), "overlay_ip": "10.9.0.3", "name": "phone", "approved": true},
	}
	if _, err := genAdminKey(ztTestPassword); err != nil {
		t.Fatal(err)
	}
	if _, err := enableZTForNewNetwork(ztTestPassword); err != nil {
		t.Fatal(err)
	}
	if wait := time.Until(time.Unix(f.mode.EnforceAfter, 0)); wait < 23*time.Hour {
		t.Fatalf("enforced after %v, want a day's warning", wait)
	}
	exit := map[string]bool{}
	for _, c := range f.certs {
		exit[c.OverlayIP] = c.Exit
	}
	if len(exit) != 3 || !exit["10.9.0.2"] || exit["10.9.0.3"] || exit["10.9.0.1"] {
		t.Fatalf("exit rights by address: %v", exit)
	}
}

// If this node's certificate does not hold, the network must stay as it was.
func TestNewNetworkNotLockedOut(t *testing.T) {
	f := newZTFake(t)
	f.rejectCert = true
	if _, err := genAdminKey(ztTestPassword); err != nil {
		t.Fatal(err)
	}
	if msg := newNetworkZTMessage(ztTestPassword); f.mode != nil || !strings.Contains(msg, "OFF") {
		t.Fatalf("mode %+v, message %q", f.mode, msg)
	}
}

func TestExpiryWarning(t *testing.T) {
	now := time.Now()
	z := ztRemote{Required: true, Mode: &SignedZTMode{Enabled: true, CertLifetime: 90 * 86400}}
	cert := func(left time.Duration, revoked bool) ztRemoteCert {
		return ztRemoteCert{SignedDeviceCert: SignedDeviceCert{NotAfter: now.Add(left).Unix()}, Revoked: revoked}
	}
	z.Certs = []ztRemoteCert{cert(60*24*time.Hour, false), cert(24*time.Hour, true), cert(-time.Hour, false)}
	if msg := ztExpiryWarning(z, "me", now); msg != "" {
		t.Fatalf("warned about nothing: %s", msg)
	}
	z.Certs = append(z.Certs, cert(10*24*time.Hour, false))
	if msg := ztExpiryWarning(z, "me", now); !strings.HasPrefix(msg, "1 device") {
		t.Fatalf("got %q", msg)
	}
	z.Delegations = []ztRemoteDelegation{{SignedDelegation: SignedDelegation{NotAfter: now.Add(48 * time.Hour).Unix()}, FP: "me", Valid: true}}
	if msg := ztExpiryWarning(z, "me", now); !strings.Contains(msg, "own key") {
		t.Fatalf("got %q", msg)
	}
	z.Required = false
	if ztExpiryWarning(z, "me", now) != "" {
		t.Fatal("warned on a network without zero trust")
	}
}
