package main

import (
	"os"
	"path/filepath"
	"testing"

	"gopkg.in/yaml.v3"
)

func bp(b bool) *bool          { return &b }
func sp(s string) *string      { return &s }
func lp(l ...string) *[]string { return &l }

// Layering: config/env, then the node's own settings, then the signed record.
func TestMergeDiscoveryLayers(t *testing.T) {
	base := discoverySettings{
		RendezvousServers: []string{"https://base.example"},
		RendezvousAuth:    "u:p",
		RendezvousOn:      true,
		TrackersOn:        true,
	}
	got := mergeDiscovery(base, nodeSettings{}, SignedNodeConfig{})
	if !got.equal(base) {
		t.Fatalf("no overrides must give the base back: %s", got.summary())
	}

	ns := nodeSettings{TrackersOn: bp(false), DHT: bp(true), RendezvousServers: lp("https://panel.example")}
	got = mergeDiscovery(base, ns, SignedNodeConfig{})
	if got.TrackersOn || !got.DHTOn || got.RendezvousServers[0] != "https://panel.example" {
		t.Fatalf("node settings must override config: %s", got.summary())
	}
	if got.RendezvousAuth != "u:p" {
		t.Fatalf("an unset credential must fall through to config, got %q", got.RendezvousAuth)
	}

	rec := SignedNodeConfig{TrackersOn: bp(true), DHT: bp(false), RendezvousOn: bp(false), Rendezvous: sp("https://admin.example")}
	got = mergeDiscovery(base, ns, rec)
	if !got.TrackersOn || got.DHTOn || got.RendezvousOn || got.RendezvousServers[0] != "https://admin.example" {
		t.Fatalf("the signed record must override both: %s", got.summary())
	}
}

// Blank means "not set here": the bug this replaces is an admin-panel Apply
// with an empty rendezvous box wiping the deployment's RENDEZVOUS_SERVERS.
func TestMergeDiscoveryBlankDoesNotErase(t *testing.T) {
	base := discoverySettings{RendezvousServers: []string{"https://apgo.example"}, RendezvousAuth: "u:p", RendezvousOn: true, TrackersOn: true}
	ns := nodeSettings{RendezvousServers: lp(), RendezvousAuth: sp("")}
	rec := SignedNodeConfig{Rendezvous: sp(""), RendezvousAuth: sp("  ")}
	got := mergeDiscovery(base, ns, rec)
	if !got.rendezvousActive() || got.RendezvousServers[0] != "https://apgo.example" || got.RendezvousAuth != "u:p" {
		t.Fatalf("blank values erased the configured rendezvous: %s auth=%q", got.summary(), got.RendezvousAuth)
	}
}

func TestCleanRendezvousServers(t *testing.T) {
	got := cleanRendezvousServers([]string{" https://a.example/ ", "${RENDEZVOUS_SERVERS:-}", "", "https://a.example", "http://b.example", "ftp://c"})
	if len(got) != 2 || got[0] != "https://a.example" || got[1] != "http://b.example" {
		t.Fatalf("got %v", got)
	}
}

// The rule: at least one discovery method stays on.
func TestEnforceDiscoveryRule(t *testing.T) {
	cases := []struct {
		name       string
		in         discoverySettings
		wantForced bool
	}{
		{"trackers only", discoverySettings{TrackersOn: true}, false},
		{"dht only", discoverySettings{DHTOn: true}, false},
		{"rendezvous only", discoverySettings{RendezvousOn: true, RendezvousServers: []string{"https://rv"}}, false},
		{"everything off", discoverySettings{RendezvousServers: []string{"https://rv"}}, true},
		{"rendezvous on but no server", discoverySettings{RendezvousOn: true}, true},
	}
	for _, c := range cases {
		out, why := enforceDiscoveryRule(c.in)
		if (why != "") != c.wantForced {
			t.Errorf("%s: forced=%q, want forced=%v", c.name, why, c.wantForced)
		}
		if c.wantForced && !out.TrackersOn {
			t.Errorf("%s: the rule must switch trackers back on", c.name)
		}
		if !c.wantForced && out.TrackersOn != c.in.TrackersOn {
			t.Errorf("%s: a valid setting must not be changed", c.name)
		}
	}
}

// recomputeDiscovery applies the merged result to the live switches, and a
// network-wide record that turns everything off is overridden by the rule.
func TestRecomputeDiscoveryAppliesAndEnforces(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NODE_SETTINGS_FILE", filepath.Join(dir, "node-settings.json"))
	nodeCfgMu.Lock()
	saved := nodeConfigs
	nodeConfigs = map[string]SignedNodeConfig{}
	nodeCfgMu.Unlock()
	defer func() {
		nodeCfgMu.Lock()
		nodeConfigs = saved
		nodeCfgMu.Unlock()
		setDiscoveryBase(&ClientConfig{})
		recomputeDiscovery()
	}()

	setDiscoveryBase(&ClientConfig{RendezvousServers: []string{"https://rv.example"}, RendezvousAuth: "u:p"})

	// Rendezvous only, from the network-wide record.
	nodeCfgMu.Lock()
	nodeConfigs[""] = SignedNodeConfig{TrackersOn: bp(false), DHT: bp(false)}
	nodeCfgMu.Unlock()
	recomputeDiscovery()
	if trackersEnabled() || discoveryNow().DHTOn || len(activeRendezvousServers()) != 1 {
		t.Fatalf("rendezvous-only not applied: %s", discoveryNow().summary())
	}
	if rendezvousCredential() != "u:p" {
		t.Fatalf("credential not applied")
	}

	// Now the rendezvous switched off too: the rule keeps trackers on.
	nodeCfgMu.Lock()
	nodeConfigs[""] = SignedNodeConfig{TrackersOn: bp(false), DHT: bp(false), RendezvousOn: bp(false)}
	nodeCfgMu.Unlock()
	recomputeDiscovery()
	if !trackersEnabled() || discoveryForcedReason() == "" {
		t.Fatalf("everything-off must keep trackers on: %s", discoveryNow().summary())
	}
	if activeRendezvousServers() != nil || joinRendezvousCredential() != "" {
		t.Fatalf("a switched-off rendezvous must not be announced to or put in a Join QR")
	}

	// The local panel's own refusal check sees the same thing.
	if empty, _ := discoveryWouldBeEmpty(nodeSettings{}); !empty {
		t.Fatalf("discoveryWouldBeEmpty must report the everything-off record")
	}
	// The record sets DHT=false, which outranks the node's own setting, so a
	// local "DHT on" cannot satisfy the rule while that record stands.
	if empty, _ := discoveryWouldBeEmpty(nodeSettings{DHT: bp(true)}); !empty {
		t.Fatalf("a node-level DHT must not outrank the signed record")
	}
	// A node-level rendezvous switch is outranked the same way; only a record
	// change can fix it, which is what the panels enforce before signing.
	nodeCfgMu.Lock()
	nodeConfigs[""] = SignedNodeConfig{TrackersOn: bp(false), DHT: bp(false)}
	nodeCfgMu.Unlock()
	if empty, _ := discoveryWouldBeEmpty(nodeSettings{RendezvousOn: bp(false)}); !empty {
		t.Fatalf("switching the only active method off locally must be refused")
	}
}

// Node settings written by the panel round-trip through the file.
func TestSaveNodeDiscoverySettings(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("NODE_SETTINGS_FILE", filepath.Join(dir, "node-settings.json"))
	if err := saveNodeRendezvous(lp("https://rv"), nil, bp(false)); err != nil {
		t.Fatal(err)
	}
	if err := saveNodeTrackersOn(false); err != nil {
		t.Fatal(err)
	}
	// A nil field leaves what is there.
	if err := saveNodeRendezvous(nil, sp("tok"), nil); err != nil {
		t.Fatal(err)
	}
	ns := loadNodeSettings()
	if ns.RendezvousOn == nil || *ns.RendezvousOn || ns.TrackersOn == nil || *ns.TrackersOn ||
		ns.RendezvousServers == nil || (*ns.RendezvousServers)[0] != "https://rv" ||
		ns.RendezvousAuth == nil || *ns.RendezvousAuth != "tok" {
		data, _ := os.ReadFile(filepath.Join(dir, "node-settings.json"))
		t.Fatalf("settings did not round-trip: %s", data)
	}
}

func TestResolveRendezvousCredential(t *testing.T) {
	val := func(p *string) string {
		if p == nil {
			return "<keep>"
		}
		return *p
	}
	cases := []struct {
		cur, user, pass string
		clear           bool
		want            string
	}{
		{"alice:pw", "", "", false, "<keep>"},
		{"alice:pw", "alice", "", false, "<keep>"}, // the bug: used to become bearer "alice"
		{"alice:pw", "alice", "new", false, "alice:new"},
		{"alice:pw", "bob", "", false, "bob"},
		{"tok", "", "", false, "<keep>"}, // the bug: used to erase the token
		{"tok", "tok", "", false, "<keep>"},
		{"tok", "other", "", false, "other"},
		{"alice:pw", "", "", true, ""},
	}
	for _, c := range cases {
		got, err := resolveRendezvousCredential(c.cur, c.user, c.pass, c.clear)
		if err != nil || val(got) != c.want {
			t.Errorf("cur=%q user=%q pass=%q clear=%v: got %q (%v), want %q", c.cur, c.user, c.pass, c.clear, val(got), err, c.want)
		}
	}
	if _, err := resolveRendezvousCredential("", "", "pw", false); err == nil {
		t.Error("a password without a username must be refused")
	}
}

// OVLYNODECFG4 is signed by the admin and desktop panels and verified by the
// mobile core; the same vector is pinned in each of those test suites.
func TestCanonicalNodeConfigV4(t *testing.T) {
	tr, f := true, false
	r := "https://rv.example"
	c := SignedNodeConfig{PubKey: "", DHT: &f, TrackersOn: &f, Rendezvous: &r, RendezvousOn: &tr, Epoch: 7, Ts: 8}
	want := "OVLYNODECFG4||false|-|-|-|-|false|https://rv.example|-|-|-|-|-|-|-|-|-|-|-|-|-|-|-|-|-|-|true|7|8"
	if got := canonicalNodeConfig(c); got != want {
		t.Fatalf("v4 canonical string changed:\n got %s\nwant %s", got, want)
	}
	// Without the v4 field the record keeps its older form.
	c.RendezvousOn = nil
	if got := canonicalNodeConfig(c); got[:13] != "OVLYNODECFG1|" {
		t.Fatalf("a record without rendezvous_on must stay v1, got %s", got)
	}
}

// A node's own record with a blank rendezvous box inherits the network-wide
// server rather than overriding it with nothing.
func TestEffectiveNodeConfigBlankRendezvousInherits(t *testing.T) {
	nodeCfgMu.Lock()
	saved := nodeConfigs
	nodeConfigs = map[string]SignedNodeConfig{
		"":     {Rendezvous: sp("https://wide.example"), RendezvousAuth: sp("u:p"), RendezvousOn: bp(true)},
		"NODE": {Rendezvous: sp(""), RendezvousAuth: sp(""), RendezvousOn: bp(false)},
	}
	nodeCfgMu.Unlock()
	defer func() { nodeCfgMu.Lock(); nodeConfigs = saved; nodeCfgMu.Unlock() }()
	eff := effectiveNodeConfig("NODE")
	if *eff.Rendezvous != "https://wide.example" || *eff.RendezvousAuth != "u:p" {
		t.Fatalf("blank per-node values overrode the network-wide server: %v %v", *eff.Rendezvous, *eff.RendezvousAuth)
	}
	if *eff.RendezvousOn {
		t.Fatalf("the per-node switch must still override")
	}
}

// A DHT created switched off is woken, not left idle, when switched on.
func TestSetDHTEnabledWakesIdleDHT(t *testing.T) {
	saved := gDHT
	defer func() { gDHT = saved }()
	d := &dhtState{wake: make(chan struct{}, 1)}
	gDHT = d
	setDHTEnabled(true)
	if !d.enabled.Load() {
		t.Fatal("not enabled")
	}
	select {
	case <-d.wake:
	default:
		t.Fatal("switching on must wake the idle DHT loop")
	}
	setDHTEnabled(true) // already on: no second wake queued
	select {
	case <-d.wake:
		t.Fatal("re-enabling an enabled DHT must not queue a wake")
	default:
	}
	setDHTEnabled(false)
	if d.enabled.Load() {
		t.Fatal("not disabled")
	}
}

func TestCheckCredentialKind(t *testing.T) {
	pw := "hidden"
	if err := checkCredentialKind("token", "a:b", "tok", &pw, false); err != nil || pw != "" {
		t.Fatalf("token mode must drop the password box: %v %q", err, pw)
	}
	pw = ""
	if err := checkCredentialKind("token", "", "a:b", &pw, false); err == nil {
		t.Fatal("a token with ':' was accepted")
	}
	if err := checkCredentialKind("basic", "", "alice", &pw, false); err == nil {
		t.Fatal("a new username with no password was accepted (it would be saved as a token)")
	}
	if err := checkCredentialKind("basic", "alice:pw", "alice", &pw, false); err != nil {
		t.Fatalf("same username, blank password should keep the saved one: %v", err)
	}
	if err := checkCredentialKind("basic", "", "bob", &pw, true); err != nil {
		t.Fatalf("clear must always pass: %v", err)
	}
	if err := checkCredentialKind("", "", "tok", &pw, false); err != nil {
		t.Fatalf("an older panel (no kind) must work as before: %v", err)
	}
}

func TestSplitRendezvousAuth(t *testing.T) {
	for _, c := range []struct {
		u, p, tok, want string
		bad             bool
	}{
		{"alice", "pw:x", "", "alice:pw:x", false},
		{"", "", "tok", "tok", false},
		{"", "", "", "", false},
		{"alice", "", "", "", true},
		{"", "pw", "", "", true},
		{"alice", "pw", "tok", "", true},
		{"", "", "a:b", "", true},
		{"a:b", "pw", "", "", true},
	} {
		got, err := splitRendezvousAuth(c.u, c.p, c.tok)
		if (err != nil) != c.bad || got != c.want {
			t.Errorf("%+v: got %q err=%v", c, got, err)
		}
	}
}

// The split lines are read from client.yaml and lose to the environment.
func TestSplitRendezvousAuthFromYAML(t *testing.T) {
	var cfg ClientConfig
	if err := yaml.Unmarshal([]byte("rendezvous_auth: old\nrendezvous_user: alice\nrendezvous_password: pw\n"), &cfg); err != nil {
		t.Fatal(err)
	}
	a, err := splitRendezvousAuth(cfg.RendezvousUser, cfg.RendezvousPassword, cfg.RendezvousToken)
	if err != nil || a != "alice:pw" {
		t.Fatalf("got %q %v", a, err)
	}
}
