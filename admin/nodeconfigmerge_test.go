package main

import "testing"

// Same vector as client/discoveryswitch_test.go and ios/core: the string the
// panel signs must be the string every node verifies.
func TestCanonicalNodeConfigV4MatchesClient(t *testing.T) {
	tr, f := true, false
	r := "https://rv.example"
	c := SignedNodeConfig{PubKey: "", DHT: &f, TrackersOn: &f, Rendezvous: &r, RendezvousOn: &tr, Epoch: 7, Ts: 8}
	want := "OVLYNODECFG4||false|-|-|-|-|false|https://rv.example|-|-|-|-|-|-|-|-|-|-|-|-|-|-|-|-|-|-|true|7|8"
	if got := canonicalNodeConfig(c); got != want {
		t.Fatalf("v4 canonical string differs from the client's:\n got %s\nwant %s", got, want)
	}
}

func TestMergeNodeConfigCarriesUnsetFields(t *testing.T) {
	tr, f := true, false
	listen, rv := "127.0.0.1:1080", "https://old.example"
	var up int64 = 5000
	prev := SignedNodeConfig{PubKey: "", ExitNode: &tr, Socks5Listen: &listen, RelayUp: &up,
		DHT: &tr, Rendezvous: &rv, Epoch: 3, Ts: 4, Sig: "old"}
	newRV := "https://new.example"
	change := SignedNodeConfig{PubKey: "", DHT: &f, TrackersOn: &f, Rendezvous: &newRV, RendezvousOn: &tr}
	got := mergeNodeConfig(prev, change)
	if got.ExitNode == nil || !*got.ExitNode || got.Socks5Listen == nil || *got.Socks5Listen != listen ||
		got.RelayUp == nil || *got.RelayUp != up {
		t.Fatal("fields the change does not set must be carried over from the stored record")
	}
	if *got.DHT || *got.TrackersOn || *got.Rendezvous != newRV || !*got.RendezvousOn {
		t.Fatal("fields the change sets must win")
	}
	if got.Sig != "" || got.Epoch != 0 {
		t.Fatal("signature and epoch must come from the new signing, not the old record")
	}
}

func TestDiscoveryRuleError(t *testing.T) {
	tr, f := true, false
	rv, blank := "https://rv.example", " "
	cases := []struct {
		name string
		c    SignedNodeConfig
		ok   bool
	}{
		{"nothing set", SignedNodeConfig{}, true},
		{"trackers on", SignedNodeConfig{TrackersOn: &tr, DHT: &f, RendezvousOn: &f}, true},
		{"dht on", SignedNodeConfig{TrackersOn: &f, DHT: &tr, RendezvousOn: &f}, true},
		{"rendezvous only", SignedNodeConfig{TrackersOn: &f, DHT: &f, RendezvousOn: &tr, Rendezvous: &rv}, true},
		{"rendezvous only, switch unset", SignedNodeConfig{TrackersOn: &f, DHT: &f, Rendezvous: &rv}, true},
		{"everything off", SignedNodeConfig{TrackersOn: &f, DHT: &f, RendezvousOn: &f, Rendezvous: &rv}, false},
		{"rendezvous only, no URL", SignedNodeConfig{TrackersOn: &f, DHT: &f, RendezvousOn: &tr, Rendezvous: &blank}, false},
	}
	for _, c := range cases {
		if got := discoveryRuleError(c.c) == ""; got != c.ok {
			t.Errorf("%s: allowed=%v, want %v", c.name, got, c.ok)
		}
	}
}

func TestWithNetDiscovery(t *testing.T) {
	tr, f := true, false
	listen := "127.0.0.1:1080"
	prev := SignedNodeConfig{PubKey: "", ExitNode: &tr, Socks5Listen: &listen, DHT: &tr, TrackersOn: &f,
		Epoch: 9, Sig: "old"}

	// Rendezvous only, for every node: other network-wide fields survive.
	c, err := withNetDiscovery(prev, netDiscovery{Trackers: "off", DHT: "off", RendezvousOn: "on",
		Rendezvous: "https://rv.example/", RendezvousAuth: "u:p"})
	if err != nil {
		t.Fatal(err)
	}
	if *c.TrackersOn || *c.DHT || !*c.RendezvousOn || *c.Rendezvous != "https://rv.example" || *c.RendezvousAuth != "u:p" {
		t.Fatalf("discovery fields not set: %+v", netDiscoveryOf(c))
	}
	if c.ExitNode == nil || !*c.ExitNode || c.Socks5Listen == nil || *c.Socks5Listen != listen {
		t.Fatal("non-discovery fields of the network-wide record must be carried over")
	}

	// "Each device decides" removes the field from the record.
	c, err = withNetDiscovery(prev, netDiscovery{Trackers: "", DHT: "", RendezvousOn: ""})
	if err != nil {
		t.Fatal(err)
	}
	if c.TrackersOn != nil || c.DHT != nil || c.RendezvousOn != nil || c.Rendezvous != nil || c.RendezvousAuth != nil {
		t.Fatalf("blank must clear the field, got %+v", netDiscoveryOf(c))
	}
	if canonicalNodeConfig(c)[:13] == "OVLYNODECFG4|" {
		t.Fatal("a record without the rendezvous switch must not be signed as v4")
	}

	// Refusals.
	for _, d := range []netDiscovery{
		{Trackers: "off", DHT: "off", RendezvousOn: "off", Rendezvous: "https://rv.example"},
		{Trackers: "off", DHT: "off", RendezvousOn: "on"},
		{Trackers: "off", DHT: "off", Rendezvous: "rv.example"},
		{Trackers: "maybe"},
	} {
		if _, err := withNetDiscovery(prev, d); err == nil {
			t.Errorf("%+v must be refused", d)
		}
	}
	// Round trip of the page's view.
	if got := netDiscoveryOf(prev); got.Trackers != "off" || got.DHT != "on" || got.RendezvousOn != "" {
		t.Fatalf("netDiscoveryOf: %+v", got)
	}
}
