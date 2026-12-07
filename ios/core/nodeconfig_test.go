package overlaymobile

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/cloudflare/circl/sign"
)

// The phone verifies records signed by the admin panels over the client's
// canonical string. These vectors were produced by client/nodeconfig.go; if
// the phone renders any of them differently it rejects every such record.
func TestNodeConfigCanonicalMatchesClient(t *testing.T) {
	tr, f := true, false
	rv, auth := "https://rv.example.net", "u:p"
	ex, up := int64(7), int64(1000)
	ip6 := true
	for _, tc := range []struct {
		name string
		c    SignedNodeConfig
		want string
	}{
		{"v1", SignedNodeConfig{DHT: &tr, TrackersOn: &f, Rendezvous: &rv, RendezvousAuth: &auth, ExitQuota: &ex, Epoch: 5, Ts: 1700000000},
			"OVLYNODECFG1||true|-|-|-|-|false|https://rv.example.net|u:p|-|-|-|-|-|-|-|-|-|%!d(string=7)|5%!(EXTRA int64=1700000000)"},
		{"v2", SignedNodeConfig{PubKey: "abc=", DHT: &f, PublicExit: &tr, PublicExitUp: &up, Epoch: 6, Ts: 1700000001},
			"OVLYNODECFG2|abc=|false|-|-|-|-|-|-|-|-|-|-|-|-|-|-|-|-|-|true|1000|-|-|-|6|1700000001"},
		{"v3", SignedNodeConfig{PubKey: "abc=", IPv6: &ip6, Epoch: 7, Ts: 1700000002},
			"OVLYNODECFG3|abc=|-|-|-|-|-|-|-|-|-|-|-|-|-|-|-|-|-|-|-|-|-|-|-|true|-|7|1700000002"},
		{"v4", SignedNodeConfig{DHT: &f, TrackersOn: &f, Rendezvous: &rv, RendezvousAuth: &auth, RendezvousOn: &tr, Epoch: 8, Ts: 1700000003},
			"OVLYNODECFG4||false|-|-|-|-|false|https://rv.example.net|u:p|-|-|-|-|-|-|-|-|-|-|-|-|-|-|-|-|-|true|8|1700000003"},
	} {
		if got := canonicalNodeConfig(tc.c); got != tc.want {
			t.Errorf("%s:\n got %q\nwant %q", tc.name, got, tc.want)
		}
	}
}

func TestMobileDiscoveryRule(t *testing.T) {
	rv := discoverySettings{RendezvousServers: []string{"https://rv.example.net"}, RendezvousOn: true}
	if s, why := enforceDiscoveryRule(rv); why != "" || s.TrackersOn {
		t.Fatalf("rendezvous-only should stand: %+v %q", s, why)
	}
	noServer := discoverySettings{RendezvousOn: true}
	if s, why := enforceDiscoveryRule(noServer); why == "" || !s.TrackersOn {
		t.Fatalf("rendezvous on without a server must keep trackers on: %+v", s)
	}
	if s, why := enforceDiscoveryRule(discoverySettings{}); why == "" || !s.TrackersOn {
		t.Fatalf("everything off must keep trackers on: %+v", s)
	}
	if s, _ := enforceDiscoveryRule(discoverySettings{DHTOn: true}); s.TrackersOn {
		t.Fatal("DHT alone satisfies the rule; trackers should stay as set")
	}

	// A blank URL or credential in a record keeps the app's own.
	blank := ""
	base := discoverySettings{RendezvousServers: []string{"https://mine.example"}, RendezvousAuth: "a:b", RendezvousOn: true, TrackersOn: true}
	got := mergeDiscovery(base, SignedNodeConfig{Rendezvous: &blank, RendezvousAuth: &blank})
	if len(got.RendezvousServers) != 1 || got.RendezvousServers[0] != "https://mine.example" || got.RendezvousAuth != "a:b" {
		t.Fatalf("blank record fields erased the app's rendezvous: %+v", got)
	}
}

// saveDiscoveryGlobals restores everything the adopt tests change.
func saveDiscoveryGlobals(t *testing.T) {
	t.Helper()
	discoveryMu.Lock()
	b, l, f := discoveryBase.clone(), discoveryLive.clone(), discoveryForced
	discoveryMu.Unlock()
	kp, tr := gKP, trackersEnabled()
	t.Cleanup(func() {
		discoveryMu.Lock()
		discoveryBase, discoveryLive, discoveryForced = b, l, f
		discoveryMu.Unlock()
		gKP = kp
		setTrackersEnabled(tr)
		resetNodeConfigs()
	})
}

func signNodeCfg(sk sign.PrivateKey, c SignedNodeConfig) SignedNodeConfig {
	c.Sig = base64.StdEncoding.EncodeToString(adminSig.Sign(sk, []byte(canonicalNodeConfig(c)), nil))
	return c
}

// A network-wide record from an admin panel switches the phone to
// rendezvous-only; a per-device record then switching the rendezvous off is
// overridden by the rule; the records survive a reconnect.
func TestMobileNodeConfigAppliesDiscovery(t *testing.T) {
	saveDiscoveryGlobals(t)
	sk := rotTestAdmin(t)
	t.Setenv("NODE_CONFIG_FILE", filepath.Join(t.TempDir(), "nodeconfig.json"))
	gKP.pub = [32]byte{1, 2, 3}
	self := selfPubB64()

	resetNodeConfigs()
	setDiscoveryBase(&ClientConfig{}) // app defaults: trackers on, rendezvous on (no server), DHT off
	recomputeDiscovery()
	if !trackersEnabled() || activeRendezvousServers() != nil {
		t.Fatalf("defaults: trackers=%v rendezvous=%v", trackersEnabled(), activeRendezvousServers())
	}

	tr, f := true, false
	rv, auth := "https://rv.example.net", "user:pw"
	wide := signNodeCfg(sk, SignedNodeConfig{TrackersOn: &f, DHT: &f, RendezvousOn: &tr, Rendezvous: &rv, RendezvousAuth: &auth, Epoch: 10, Ts: 10})

	// A tampered record is ignored.
	bad := wide
	bad.Rendezvous = new(string)
	*bad.Rendezvous = "https://evil.example"
	adoptNodeConfig(bad)
	if !trackersEnabled() {
		t.Fatal("a record with a bad signature was applied")
	}

	adoptNodeConfig(wide)
	if trackersEnabled() {
		t.Fatal("network-wide trackers_on=false not applied")
	}
	if l := activeRendezvousServers(); len(l) != 1 || l[0] != rv || rendezvousCredential() != auth {
		t.Fatalf("network-wide rendezvous not applied: %v %q", l, rendezvousCredential())
	}

	// Someone else's record changes nothing here.
	other := signNodeCfg(sk, SignedNodeConfig{PubKey: base64.StdEncoding.EncodeToString(make([]byte, 32)), RendezvousOn: &f, Epoch: 11, Ts: 11})
	adoptNodeConfig(other)
	if activeRendezvousServers() == nil {
		t.Fatal("another device's record switched this phone's rendezvous off")
	}

	// This phone's own record turns the rendezvous off: nothing would be
	// left, so trackers come back on.
	mine := signNodeCfg(sk, SignedNodeConfig{PubKey: self, RendezvousOn: &f, Epoch: 12, Ts: 12})
	adoptNodeConfig(mine)
	if !trackersEnabled() || activeRendezvousServers() != nil {
		t.Fatalf("rule not enforced: trackers=%v rendezvous=%v", trackersEnabled(), activeRendezvousServers())
	}
	if st := discoveryStatus(); st["forced"] == "" || !st["admin_set"].(map[string]bool)["rendezvous_on"] {
		t.Fatalf("status should report the override and who set it: %v", st)
	}

	// Reconnect: records are reloaded from disk and re-verified.
	resetNodeConfigs()
	setDiscoveryBase(&ClientConfig{})
	loadNodeConfigs()
	recomputeDiscovery()
	if !trackersEnabled() || discoveryNow().RendezvousOn {
		t.Fatalf("persisted records not restored: %+v", discoveryNow())
	}

	// A different network (different admin key) must not inherit them.
	rotTestAdmin(t)
	resetNodeConfigs()
	loadNodeConfigs()
	recomputeDiscovery()
	if !discoveryNow().RendezvousOn || discoveryNow().TrackersOn != true {
		t.Fatalf("records signed by another admin key were loaded: %+v", discoveryNow())
	}
	if _, err := os.Stat(nodeConfigFilePath()); err != nil {
		t.Fatalf("records were not persisted: %v", err)
	}
}

// With trackers switched off the phone announces to none of them.
func TestMobileTrackersOffSkipsAnnounce(t *testing.T) {
	saveDiscoveryGlobals(t)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()
	setTrackersEnabled(false)
	announceAndConnect([]string{srv.URL + "/announce"}, make([]byte, 20), "-AP0001-000000000000", 1, "", keypair{}, nil, false)
	if hits.Load() != 0 {
		t.Fatalf("announced to a tracker with trackers off (%d hits)", hits.Load())
	}
}

func TestBridgeMapsDiscoverySwitches(t *testing.T) {
	f := false
	cfg := toClientConfig(mobileConfig{TrackersEnabled: &f, RendezvousEnabled: &f})
	if cfg.TrackersEnabled == nil || *cfg.TrackersEnabled || cfg.RendezvousEnabled == nil || *cfg.RendezvousEnabled {
		t.Fatalf("switches not carried into the core config: %+v %+v", cfg.TrackersEnabled, cfg.RendezvousEnabled)
	}
	cfg = toClientConfig(mobileConfig{})
	saveDiscoveryGlobals(t)
	setDiscoveryBase(cfg)
	if b := discoveryBase; !b.TrackersOn || !b.RendezvousOn {
		t.Fatalf("an older app (no switches) must keep trackers and rendezvous on: %+v", b)
	}
}
