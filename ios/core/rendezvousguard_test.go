package overlaymobile

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRendezvousURLPolicy(t *testing.T) {
	good := map[string]string{
		"https://apgo.example.com":          "https://apgo.example.com/api/rendezvous",
		"https://apgo.example.com/":         "https://apgo.example.com/api/rendezvous",
		"https://apgo.example.com/rv/":      "https://apgo.example.com/rv/api/rendezvous",
		"http://192.168.2.5:8080":            "http://192.168.2.5:8080/api/rendezvous", // LAN server
		"  https://apgo.example.com:8443  ": "https://apgo.example.com:8443/api/rendezvous",
	}
	for in, want := range good {
		got, err := rendezvousURL(in)
		if err != nil || got != want {
			t.Errorf("rendezvousURL(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{
		"ftp://apgo.example.com",
		"https://user:pw@apgo.example.com",
		"https://apgo.example.com/?x=1",
		"https://apgo.example.com/#frag",
		"http://169.254.169.254",       // cloud metadata
		"http://[fe80::1]:80",          // link-local v6
		"http://0.0.0.0:80",            // unspecified
		"http://224.0.0.1",             // multicast
		"http://[::ffff:169.254.1.1]/", // v4-mapped link-local
		"http://[64:ff9b::a9fe:a9fe]/", // cloud metadata through NAT64
		"http://[fd00:ec2::254]/",      // AWS metadata over IPv6
		"http://100.100.100.200/",      // Alibaba Cloud metadata
		"https://",
		"mailto:x@example.com",
	} {
		if got, err := rendezvousURL(in); err == nil {
			t.Errorf("rendezvousURL(%q) = %q, want an error", in, got)
		}
	}
	if err := rendezvousDialControl("tcp", "169.254.169.254:80", nil); !errors.Is(err, errRendezvousTarget) {
		t.Errorf("dial to the metadata address was not refused: %v", err)
	}
	if err := rendezvousDialControl("tcp", "203.0.113.7:443", nil); err != nil {
		t.Errorf("dial to a public address refused: %v", err)
	}
	if rendezvousIPAllowed(net.ParseIP("127.0.0.1")) != rendezvousAllowLoopback {
		t.Error("loopback policy does not follow rendezvousAllowLoopback")
	}
}

// A live announce: redirects are not followed (client: loopback allowed, so
// the test server is reachable), or loopback is refused outright (mobile).
func TestRendezvousAnnounceGuard(t *testing.T) {
	var hits int
	inner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = w.Write([]byte(`{"peers":["198.51.100.1:6969"]}`))
	}))
	defer inner.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, inner.URL+"/api/rendezvous", http.StatusTemporaryRedirect)
	}))
	defer redir.Close()

	_, err := rendezvousAnnounce(redir.URL, make([]byte, 20), "peer", "203.0.113.7:6969")
	if err == nil || hits != 0 {
		t.Fatalf("redirect was followed (hits=%d, err=%v)", hits, err)
	}
	if !rendezvousAllowLoopback {
		if !strings.Contains(err.Error(), "refused") {
			t.Fatalf("loopback server not refused on mobile: %v", err)
		}
		return
	}
	peers, err := rendezvousAnnounce(inner.URL, make([]byte, 20), "peer", "203.0.113.7:6969")
	if err != nil || len(peers) != 1 {
		t.Fatalf("plain announce failed: %v %v", peers, err)
	}
}
