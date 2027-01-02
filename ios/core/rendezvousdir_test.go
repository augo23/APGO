package overlaymobile

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
)

// listingServer answers announces like the real server: what is announced
// under a network id is returned to whoever asks for it.
type listingServer struct {
	mu   sync.Mutex
	nets map[string][]string
	asks int
	down bool
}

func (f *listingServer) RoundTrip(r *http.Request) (*http.Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asks++
	if f.down {
		return nil, errors.New("connection refused")
	}
	var q struct{ Network, Endpoint string }
	_ = json.NewDecoder(r.Body).Decode(&q)
	out := []string{}
	for _, ep := range f.nets[q.Network] {
		if ep != q.Endpoint {
			out = append(out, ep)
		}
	}
	if q.Endpoint != "" {
		f.nets[q.Network] = append(f.nets[q.Network], q.Endpoint)
	}
	b, _ := json.Marshal(map[string]any{"peers": out})
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(b)), Request: r}, nil
}

func (f *listingServer) listed(key []byte) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.nets[hex.EncodeToString(key)]...)
}

// useRendezvous makes srv the only discovery method, with trackers off.
func useRendezvous(t *testing.T, srv *listingServer, servers ...string) {
	t.Helper()
	srv.nets = map[string][]string{}
	oldHTTP, oldTrackers := rendezvousHTTP, trackersEnabled()
	discoveryMu.Lock()
	oldLive := discoveryLive
	discoveryLive = discoverySettings{RendezvousOn: true, RendezvousServers: servers, RendezvousAuth: "u:p"}
	discoveryMu.Unlock()
	rendezvousHTTP = &http.Client{Transport: srv}
	setTrackersEnabled(false)
	rendezvousContactMu.Lock()
	rendezvousContacts = map[string]*rendezvousContact{}
	rendezvousContactMu.Unlock()
	t.Cleanup(func() {
		rendezvousHTTP = oldHTTP
		setTrackersEnabled(oldTrackers)
		discoveryMu.Lock()
		discoveryLive = oldLive
		discoveryMu.Unlock()
	})
}

// With trackers off, no directory may be given a tracker.
func TestTrackersOffAlsoForDirectories(t *testing.T) {
	on := trackersEnabled()
	defer setTrackersEnabled(on)
	setTrackersEnabled(false)
	if l := directoryTrackers(); l != nil {
		t.Fatalf("trackers are off, but the directories may use %v", l)
	}
}

// Without trackers, public relays are found through the rendezvous server.
func TestRelaysFoundOnTheRendezvousServer(t *testing.T) {
	srv := &listingServer{}
	useRendezvous(t, srv, "https://rv.example.com")
	srv.nets[hex.EncodeToString(relayDirectoryKey())] = []string{"198.51.100.7:6969", "192.168.1.5:6969"}

	got := relayDirectoryPeers(directoryTrackers(), 0)
	if len(got) != 1 || got[0] != "198.51.100.7:6969" {
		t.Fatalf("found %v, want the public one only", got)
	}
	if l := srv.listed(relayDirectoryKey()); len(l) != 2 {
		t.Fatalf("a lookup must not list this node: %v", l)
	}
	asks := srv.asks
	if relayDirectoryPeers(nil, 6969) != nil || srv.asks != asks {
		t.Fatal("publishing to the trackers must not go to the rendezvous server")
	}
}

// What the panels show about each server.
func TestRendezvousHealth(t *testing.T) {
	srv := &listingServer{}
	const url = "https://rv.example.com"
	useRendezvous(t, srv, url)
	state := func() (string, string) {
		h := rendezvousHealth()[0]
		p, _ := h["problem"].(string)
		return h["state"].(string), p
	}
	if s, _ := state(); s != "waiting" || rendezvousWorking() {
		t.Fatalf("before the first contact: %s", s)
	}
	_, _ = rendezvousAnnounce(url, make([]byte, 20), "p", "203.0.113.7:6969")
	if s, _ := state(); s != "ok" || !rendezvousWorking() {
		t.Fatalf("it answered, but the state is %s", s)
	}
	discoveryMu.Lock()
	discoveryLive.RendezvousAuth = "u:other"
	discoveryMu.Unlock()
	if s, _ := state(); s != "waiting" {
		t.Fatalf("an answer to one credential says nothing about another, but the state is %s", s)
	}
	discoveryMu.Lock()
	discoveryLive.RendezvousAuth = "u:p"
	discoveryMu.Unlock()
	srv.down = true
	_, _ = rendezvousAnnounce(url, make([]byte, 20), "p", "203.0.113.7:6969")
	s, problem := state()
	if s != "error" || rendezvousWorking() {
		t.Fatalf("it is down, but the state is %s", s)
	}
	if !strings.Contains(problem, "connection refused") || strings.Contains(problem, "http") {
		t.Fatalf("problem %q should be the reason alone", problem)
	}
}
