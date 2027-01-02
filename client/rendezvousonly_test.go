package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A public relay stays listed on the rendezvous server while it is on, under
// both the address STUN saw and the port behind a port forward.
func TestPublicRelayListedOnTheRendezvousServer(t *testing.T) {
	srv := &listingServer{}
	useRendezvous(t, srv, "https://rv.example.com")
	mu.Lock()
	oldPub, oldPort := lastPublicIP, advertisePort
	lastPublicIP, advertisePort = "203.0.113.7:41000", 6969
	mu.Unlock()
	defer func() {
		mu.Lock()
		lastPublicIP, advertisePort = oldPub, oldPort
		mu.Unlock()
	}()
	on := false
	l := &publicListing{key: relayDirectoryKey(), on: func() bool { return on }}
	now := time.Now()
	l.renew(now, activeRendezvousServers(), true)
	if got := srv.listed(l.key); len(got) != 0 {
		t.Fatalf("switched off, but listed: %v", got)
	}
	on = true
	l.renew(now, activeRendezvousServers(), false)
	if got := strings.Join(srv.listed(l.key), " "); got != "203.0.113.7:41000 203.0.113.7:6969" {
		t.Fatalf("listed as %q", got)
	}
	asks := srv.asks
	l.renew(now.Add(rendezvousRenewEvery-time.Second), activeRendezvousServers(), false)
	if srv.asks != asks {
		t.Fatal("renewed before it was due")
	}
	srv.down = true
	later := now.Add(rendezvousRenewEvery)
	l.renew(later, activeRendezvousServers(), false)
	if srv.asks == asks || l.next.Sub(later) != rendezvousRetryEvery {
		t.Fatal("a failed renewal must be tried again soon, or the listing runs out")
	}
	// The server forgets after five minutes.
	if rendezvousRenewEvery >= 5*time.Minute {
		t.Fatal("renewals must come before the listing runs out")
	}
}

// Switching to the rendezvous server alone takes a server that answers, from
// the panel of this node and from the admin.
func TestRendezvousOnlyNeedsAnAnswer(t *testing.T) {
	t.Setenv("NODE_SETTINGS_FILE", filepath.Join(t.TempDir(), "node-settings.json"))
	nodeCfgMu.Lock()
	oldCfg := nodeConfigs
	nodeConfigs = map[string]SignedNodeConfig{}
	nodeCfgMu.Unlock()
	discoveryMu.Lock()
	oldBase, oldLive := discoveryBase, discoveryLive
	discoveryBase = discoverySettings{TrackersOn: true, RendezvousOn: true, RendezvousServers: []string{"https://rv.example.com"}, RendezvousAuth: "u:p"}
	discoveryLive = discoveryBase.clone()
	discoveryMu.Unlock()
	oldProbe, oldTrackers := probeRendezvousServer, trackersEnabled()
	rendezvousContactMu.Lock()
	rendezvousContacts = map[string]*rendezvousContact{}
	rendezvousContactMu.Unlock()
	t.Cleanup(func() {
		nodeCfgMu.Lock()
		nodeConfigs = oldCfg
		nodeCfgMu.Unlock()
		discoveryMu.Lock()
		discoveryBase, discoveryLive = oldBase, oldLive
		discoveryMu.Unlock()
		probeRendezvousServer = oldProbe
		setTrackersEnabled(oldTrackers)
	})
	answer, asked := probeFail("Connection refused."), []string{}
	probeRendezvousServer = func(server, cred string) rendezvousProbeResult {
		asked = append(asked, server+" "+cred)
		return answer
	}

	off := nodeSettings{TrackersOn: bp(false)}
	if why := localRendezvousProblem(off); !strings.Contains(why, "Connection refused.") {
		t.Fatalf("trackers went off although the server is down: %q", why)
	}
	if why := localRendezvousProblem(nodeSettings{TrackersOn: bp(false), DHT: bp(true)}); why != "" || len(asked) != 1 {
		t.Fatalf("with the DHT on the server need not answer: %q", why)
	}
	rec := SignedNodeConfig{TrackersOn: bp(false)}
	if why := signedRendezvousProblem(rec); !strings.Contains(why, "Connection refused.") || asked[len(asked)-1] != "https://rv.example.com u:p" {
		t.Fatalf("the admin's record went through: %q (asked %v)", why, asked)
	}
	rec.Rendezvous, rec.RendezvousAuth = sp("https://new.example.com/"), sp("tok")
	if signedRendezvousProblem(rec) == "" || asked[len(asked)-1] != "https://new.example.com tok" {
		t.Fatalf("the record's own server must be asked, got %v", asked)
	}
	for _, c := range []SignedNodeConfig{{}, {TrackersOn: bp(true)}, {TrackersOn: bp(false), DHT: bp(true)}} {
		if why := signedRendezvousProblem(c); why != "" {
			t.Fatalf("refused a record that keeps another way on: %q", why)
		}
	}
	// Already so: an unrelated change does not ask again.
	nodeCfgMu.Lock()
	nodeConfigs[""] = rec
	nodeCfgMu.Unlock()
	n := len(asked)
	if why := signedRendezvousProblem(rec); why != "" || len(asked) != n {
		t.Fatalf("asked again without a change: %q", why)
	}
	nodeCfgMu.Lock()
	nodeConfigs = map[string]SignedNodeConfig{}
	nodeCfgMu.Unlock()

	// Busy is up. An answer to this node from before says nothing about now.
	answer = probeWarn("rate limited")
	if why := localRendezvousProblem(off); why != "" {
		t.Fatalf("a busy server is up: %q", why)
	}
	answer = probeFail("Connection refused.")
	noteRendezvous("https://rv.example.com", "u:p", nil)
	if localRendezvousProblem(off) == "" {
		t.Fatal("it is down now, whatever it answered before")
	}
}

// What counts as an answer, and how long it may take.
func TestRendezvousSilence(t *testing.T) {
	old := probeRendezvousServer
	defer func() { probeRendezvousServer = old }()
	silent := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { time.Sleep(50 * time.Millisecond); w.WriteHeader(502) }))
	defer silent.Close()
	if why := rendezvousSilence([]string{silent.URL}, ""); !strings.Contains(why, "502") {
		t.Fatalf("a proxy without a server behind it passed: %q", why)
	}
	probeRendezvousServer = func(string, string) rendezvousProbeResult {
		time.Sleep(2 * rendezvousCheckTime)
		return probeOK("late", 0)
	}
	start := time.Now()
	if rendezvousSilence([]string{"https://rv.example.com"}, "") == "" || time.Since(start) > 5*time.Second {
		t.Fatal("the check must end before the panels give up waiting")
	}
}
