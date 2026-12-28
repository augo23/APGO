package main

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
)

const testJoinFP = "sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

func postSettings(t *testing.T, form url.Values) error {
	t.Helper()
	r := httptest.NewRequest("POST", "/settings", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	_, err := saveSettingsForm(r)
	return err
}

func joinTestHome(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	isolateControlSocket(t)
}

func TestSettingsJoinCode(t *testing.T) {
	joinTestHome(t)
	off := false
	payload, _ := json.Marshal(joinPayload{Kind: "apgo-join", NetworkName: "home", PSK: "base64:eA==", OverlayCIDR: "10.50.0.0/24",
		RendezvousServers: []string{"https://rv.example.com"}, RendezvousAuth: "user:pa:ss", Cipher: "chacha",
		PostQuantum: &off, PQAuth: &off, AdminKeyFP: testJoinFP, ZeroTrust: true})

	// This computer was on another network, with that network's admin key.
	if err := saveConfig(mConfig{NetworkName: "old", PSK: "base64:b2xk", AdminPublicKey: "b2xkLWFkbWlu", Cipher: "aesgcm", PostQuantum: true}); err != nil {
		t.Fatal(err)
	}
	// The code wins over whatever the rest of the form still shows.
	form := url.Values{"join_code": {encodeJoinCode(payload)}, "network_name": {"old"}, "psk": {"base64:b2xk"},
		"last_octet": {"77"}, "friendly_name": {"laptop"}, "discovery_switches": {"1"}, "trackers_enabled": {"on"}}
	if err := postSettings(t, form); err != nil {
		t.Fatal(err)
	}
	c := loadConfig()
	if c.NetworkName != "home" || c.PSK != "base64:eA==" || c.OverlayCIDR != "10.50.0.0/24" || c.AdminKeyFP != testJoinFP ||
		!c.ZeroTrust || c.Cipher != "chacha" || c.PostQuantum || c.PQAuth == nil || *c.PQAuth ||
		c.RendezvousAuth != "user:pa:ss" || c.FriendlyName != "laptop" || c.Tun.AddressCIDR != "" {
		t.Fatalf("join code not fully applied: %+v", c)
	}
	if c.AdminPublicKey != "" {
		t.Fatal("the previous network's admin key is still configured on the new network")
	}

	form.Set("join_code", encodeJoinCode(payload)[:50])
	if postSettings(t, form) == nil {
		t.Fatal("a damaged join code was accepted")
	}
	if loadConfig().NetworkName != "home" {
		t.Fatal("a damaged join code changed the settings")
	}
}

// Typing in another network's name by hand must not carry the admin key along.
func TestSettingsNetworkChangeDropsAdminKey(t *testing.T) {
	joinTestHome(t)
	if err := saveConfig(mConfig{NetworkName: "old", PSK: "base64:b2xk", AdminPublicKey: "b2xk", PostQuantum: true}); err != nil {
		t.Fatal(err)
	}
	form := url.Values{"network_name": {"old"}, "psk": {"base64:b2xk"}, "discovery_switches": {"1"}, "trackers_enabled": {"on"}}
	if err := postSettings(t, form); err != nil || loadConfig().AdminPublicKey != "b2xk" {
		t.Fatalf("an ordinary save lost the admin key (%v)", err)
	}
	form.Set("network_name", "new")
	if err := postSettings(t, form); err != nil || loadConfig().AdminPublicKey != "" {
		t.Fatalf("the old network's admin key followed to the new one (%v)", err)
	}
}

func TestTrustOfferedKeyPinsIt(t *testing.T) {
	joinTestHome(t)
	ln, err := net.Listen("unix", controlSocket())
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	trusted := ""
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch r.URL.Path {
		case "/api/trust-admin-key":
			var q struct{ Fingerprint string }
			_ = json.NewDecoder(r.Body).Decode(&q)
			if q.Fingerprint != testJoinFP {
				http.Error(w, "no connected device is offering that admin key any more", http.StatusConflict)
				return
			}
			trusted = q.Fingerprint
		case "/api/info":
			_, _ = w.Write([]byte(`{"admin_key_offers":[{"fingerprint":"` + testJoinFP + `","from":"1.2.3.4:5 (\"<b>nas</b>\")"}]}`))
		}
	})}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close(); os.Remove(controlSocket()) })

	page := adminKeyPageHTML("")
	if !strings.Contains(page, testJoinFP) || strings.Contains(page, "<b>nas</b>") {
		t.Fatal("the page must show the fingerprint and escape what the peer calls itself")
	}
	if msg := trustOfferedKey("sha256:other"); !strings.Contains(msg, "no connected device") || loadConfig().AdminKeyFP != "" {
		t.Fatalf("a refused confirmation was saved: %q", msg)
	}
	trustOfferedKey(testJoinFP)
	mu.Lock()
	defer mu.Unlock()
	if trusted != testJoinFP || loadConfig().AdminKeyFP != testJoinFP {
		t.Fatal("the confirmed key was not trusted and pinned")
	}
}
