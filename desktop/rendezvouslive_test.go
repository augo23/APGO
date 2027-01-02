package main

import (
	"strings"
	"testing"
)

func TestRendezvousLive(t *testing.T) {
	rv, tr := rendezvousLive([]byte(`{"discovery":{"trackers_on":true,"rendezvous_working":true,"rendezvous_health":[
		{"server":"https://rv.example.com","state":"ok","seconds_ago":200},
		{"server":"https://<b>","state":"error","problem":"<i>refused"}]}}`))
	for _, want := range []string{"https://rv.example.com: <b>connected</b>, answered 3 minutes ago", "https://&lt;b&gt;", "&lt;i&gt;refused"} {
		if !strings.Contains(rv, want) {
			t.Errorf("missing %q in %s", want, rv)
		}
	}
	if !strings.Contains(tr, "switched off") {
		t.Errorf("no hint that trackers can go: %q", tr)
	}
	if _, tr = rendezvousLive([]byte(`{"discovery":{"trackers_on":true,"rendezvous_health":[{"state":"error"}]}}`)); tr != "" {
		t.Errorf("the server does not work, but: %q", tr)
	}
	if rv, tr = rendezvousLive([]byte(`{}`)); rv+tr != "" {
		t.Errorf("an older client says nothing about it, got %q %q", rv, tr)
	}
}

func TestDiscoveryKeySeesEveryChange(t *testing.T) {
	off, on := false, true
	base := mConfig{NetworkName: "n", RendezvousServers: []string{"https://rv.example.com"}, RendezvousAuth: "u:p"}
	key := discoveryKey(base)
	same := base
	same.TrackersEnabled, same.RendezvousEnabled, same.DHT = &on, &on, &off
	if discoveryKey(same) != key {
		t.Error("spelling out the defaults is no change")
	}
	for name, change := range map[string]func(*mConfig){
		"trackers":   func(c *mConfig) { c.TrackersEnabled = &off },
		"dht":        func(c *mConfig) { c.DHT = &on },
		"server":     func(c *mConfig) { c.RendezvousServers = []string{"https://other.example.com"} },
		"credential": func(c *mConfig) { c.RendezvousAuth = "u:q" },
		"network":    func(c *mConfig) { c.NetworkName = "m" },
	} {
		c := base
		change(&c)
		if discoveryKey(c) == key {
			t.Errorf("%s changed unnoticed", name)
		}
	}
}
