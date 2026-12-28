package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	testJoinPSK = "base64:MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE="
	testJoinFP  = "sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
)

func testJoin(t *testing.T, edit func(*joinPayload)) (joinPayload, string) {
	t.Helper()
	off := false
	jp := joinPayload{Kind: "apgo-join", NetworkName: "home", PSK: testJoinPSK, OverlayCIDR: "10.50.0.0/24",
		RendezvousServers: []string{"https://rv.example.com"}, RendezvousAuth: "u:p",
		Trackers: []string{"udp://t.example.com:6969/announce"}, Cipher: "aesgcm", PostQuantum: &off,
		AdminKeyFP: testJoinFP, ZeroTrust: true}
	if edit != nil {
		edit(&jp)
	}
	b, err := json.Marshal(jp)
	if err != nil {
		t.Fatal(err)
	}
	return jp, encodeJoinCode(b)
}

func TestJoinCodeRoundTrip(t *testing.T) {
	jp, code := testJoin(t, nil)
	raw, _ := json.Marshal(jp)
	// As typed, wrapped by a mail program, and as the QR's own JSON.
	for _, in := range []string{code, "  " + code[:30] + "\r\n " + code[30:] + "\n", string(raw)} {
		got, err := parseJoinCode(in)
		if err != nil || got.AdminKeyFP != testJoinFP || !got.ZeroTrust || got.PSK != testJoinPSK || got.OverlayCIDR != "10.50.0.0/24" {
			t.Fatalf("parse(%.40q) = %+v, %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "hello", code[:len(code)-9], joinCodePrefix, strings.Repeat("a", maxJoinCodeLen+1)} {
		if _, err := parseJoinCode(bad); err == nil {
			t.Errorf("accepted %.40q", bad)
		}
	}
}

// Nothing damaged may parse as a weaker code.
func TestJoinCodeFailsClosed(t *testing.T) {
	for name, edit := range map[string]func(*joinPayload){
		"short fingerprint":      func(j *joinPayload) { j.AdminKeyFP = "sha256:AAAA" },
		"zero trust, no admin":   func(j *joinPayload) { j.AdminKeyFP = "" },
		"no psk":                 func(j *joinPayload) { j.PSK = "" },
		"no name":                func(j *joinPayload) { j.NetworkName = " " },
		"bad subnet":             func(j *joinPayload) { j.OverlayCIDR = "10.50.0.0" },
		"unknown cipher":         func(j *joinPayload) { j.Cipher = "rot13" },
		"another kind of a code": func(j *joinPayload) { j.Kind = "other" },
	} {
		_, code := testJoin(t, edit)
		if _, err := parseJoinCode(code); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// loadConfigForTest loads a config with only the given environment.
func loadConfigForTest(t *testing.T, yaml, setup string, env map[string]string) (*ClientConfig, error) {
	t.Helper()
	oldCipher, oldName := noiseCipher, gCipherName
	oldKeepalive, oldStale := gKeepaliveInterval, sessionStaleTimeout
	t.Cleanup(func() {
		noiseCipher, gCipherName = oldCipher, oldName
		gKeepaliveInterval, sessionStaleTimeout = oldKeepalive, oldStale
	})
	dir := t.TempDir()
	for _, k := range []string{"NETWORK_NAME", "PSK", "OVERLAY_CIDR", "OVERLAY_ADDRESS", "RENDEZVOUS_SERVERS",
		"RENDEZVOUS_AUTH", "RENDEZVOUS_TOKEN", "RENDEZVOUS_USER", "APGO_JOIN"} {
		t.Setenv(k, "")
	}
	t.Setenv("CLIENT_CONFIG", filepath.Join(dir, "client.yaml"))
	t.Setenv("SETUP_FILE", filepath.Join(dir, "setup.json"))
	for k, v := range env {
		t.Setenv(k, v)
	}
	if yaml != "" {
		if err := os.WriteFile(filepath.Join(dir, "client.yaml"), []byte(yaml), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if setup != "" {
		if err := os.WriteFile(filepath.Join(dir, "setup.json"), []byte(setup), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg, err := loadConfig()
	if err == nil {
		applySetupFile(cfg)
	}
	return cfg, err
}

func checkJoined(t *testing.T, cfg *ClientConfig) {
	t.Helper()
	if cfg.NetworkName != "home" || cfg.PSK != testJoinPSK || cfg.OverlayCIDR != "10.50.0.0/24" ||
		cfg.AdminKeyFP != testJoinFP || !cfg.ZeroTrust || cfg.PostQuantum || !cfg.PQAuth ||
		cfg.RendezvousAuth != "u:p" || len(cfg.RendezvousServers) != 1 || len(cfg.Trackers) != 1 {
		t.Fatalf("the join code was not fully applied: %+v", cfg)
	}
	if gCipherName != "aesgcm" {
		t.Fatalf("cipher in use is %q, want aesgcm", gCipherName)
	}
}

func TestJoinCodeFromEnvironment(t *testing.T) {
	_, code := testJoin(t, nil)
	cfg, err := loadConfigForTest(t, "", "", map[string]string{"APGO_JOIN": code})
	if err != nil {
		t.Fatal(err)
	}
	checkJoined(t, cfg)
	if cfg, err = loadConfigForTest(t, "join_code: "+code+"\n", "", nil); err != nil {
		t.Fatal(err)
	}
	checkJoined(t, cfg)

	if _, err := loadConfigForTest(t, "", "", map[string]string{"APGO_JOIN": code[:40]}); err == nil {
		t.Fatal("a damaged APGO_JOIN was ignored instead of refused")
	}
	if _, err := loadConfigForTest(t, "", "", map[string]string{"APGO_JOIN": code, "NETWORK_NAME": "other"}); err == nil {
		t.Fatal("APGO_JOIN for one network was combined with another network's name")
	}
	other := "network_name: home\npsk: " + testJoinPSK + "\nadmin_key_fp: sha256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA\n"
	if _, err := loadConfigForTest(t, other, "", map[string]string{"APGO_JOIN": code}); err == nil {
		t.Fatal("two different admin keys were configured and one was silently dropped")
	}
}

func TestJoinCodeFromWebSetup(t *testing.T) {
	jp, _ := testJoin(t, nil)
	s, _ := json.Marshal(setupData{Version: setupFileVersion, NetworkName: jp.NetworkName, PSK: jp.PSK, OverlayCIDR: jp.OverlayCIDR, Join: &jp})
	cfg, err := loadConfigForTest(t, "", string(s), nil)
	if err != nil {
		t.Fatal(err)
	}
	checkJoined(t, cfg)

	// A network named in the environment since then wins, whole: the saved
	// network's admin key must not end up pinned on it.
	cfg, err = loadConfigForTest(t, "", string(s), map[string]string{"NETWORK_NAME": "other", "PSK": "base64:eA=="})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.NetworkName != "other" || cfg.AdminKeyFP != "" || cfg.ZeroTrust || cfg.OverlayCIDR != defaultOverlayCIDR {
		t.Fatalf("saved join code leaked into another network: %+v", cfg)
	}
}

func TestWebSetupSubnet(t *testing.T) {
	for _, tc := range []struct{ name, setup, want string }{
		{"new file", `{"version":2,"network_name":"n","psk":"base64:eA==","overlay_cidr":"10.9.0.0/24"}`, "10.9.0.0/24"},
		// Files from before version 2 never had their subnet applied. The
		// network is running on the default one; leave it there.
		{"old file", `{"network_name":"n","psk":"base64:eA==","overlay_cidr":"10.9.0.0/24"}`, defaultOverlayCIDR},
	} {
		cfg, err := loadConfigForTest(t, "", tc.setup, nil)
		if err != nil || cfg.OverlayCIDR != tc.want {
			t.Errorf("%s: subnet %q (%v), want %q", tc.name, cfg.OverlayCIDR, err, tc.want)
		}
	}
	cfg, err := loadConfigForTest(t, "", `{"version":2,"overlay_cidr":"10.9.0.0/24"}`, map[string]string{"OVERLAY_CIDR": "10.8.0.0/24"})
	if err != nil || cfg.OverlayCIDR != "10.8.0.0/24" {
		t.Errorf("OVERLAY_CIDR did not win: %q (%v)", cfg.OverlayCIDR, err)
	}
}
