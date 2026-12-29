package overlaymobile

import (
	"net"
	"testing"
	"time"

	"github.com/flynn/noise"
)

// setPublicIPForTest makes this node believe it sits behind ep.
func setPublicIPForTest(t *testing.T, ep string) {
	t.Helper()
	mu.Lock()
	old := lastPublicIP
	lastPublicIP = ep
	mu.Unlock()
	t.Cleanup(func() { mu.Lock(); lastPublicIP = old; mu.Unlock() })
}

func resetBetterPathForTest(t *testing.T) {
	t.Helper()
	clear := func() {
		betterPathMu.Lock()
		peerCandidates = map[string]string{}
		betterPathTries = map[string]*betterPathState{}
		betterPathOwn = ""
		betterPathMu.Unlock()
	}
	clear()
	t.Cleanup(clear)
}

func udpAt(t *testing.T, s string) *net.UDPAddr {
	t.Helper()
	a, err := net.ResolveUDPAddr("udp", s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// The case from the field: a cluster node on our own LAN, reached through a
// forwarder in another country because that address answered first.
func TestPathGoodEnough(t *testing.T) {
	setPublicIPForTest(t, "203.0.113.80:6969")
	const (
		atHome  = "192.168.20.205:6970,10.42.4.36:6970,203.0.113.80:6970,nat=stable"
		farAway = "192.168.7.4:32555,198.51.100.76:34172,nat=stable"
	)
	for _, c := range []struct {
		name, route, cands string
		want               bool
	}{
		{"device at home, through a forwarder", "192.0.2.210:59962", atHome, false},
		{"device at home, through our own router", "203.0.113.80:6970", atHome, false},
		{"device at home, over the LAN", "192.168.20.205:6970", atHome, true},
		{"device elsewhere, at its own address", "198.51.100.76:34172", farAway, true},
		{"device elsewhere, own address with another port", "198.51.100.76:1234", farAway, true},
		{"device elsewhere, through a forwarder", "192.0.2.210:59941", farAway, false},
		{"addresses not known yet", "198.51.100.76:34172", "", false},
	} {
		if got := pathGoodEnough(udpAt(t, c.route), c.cands); got != c.want {
			t.Errorf("%s: good enough = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestBetterPathLadder(t *testing.T) {
	setPublicIPForTest(t, "203.0.113.80:6969")
	resetBetterPathForTest(t)
	const ip = "10.22.55.22"
	rememberCandidates(ip, "192.168.20.205:6970,203.0.113.80:6970")
	now := time.Unix(1_800_000_000, 0)
	detour := udpAt(t, "192.0.2.210:59962")

	asked := 0
	for s := 0; s < 3600; s += 10 { // the keepalive tick, for an hour
		if betterPathDue(ip, detour, now.Add(time.Duration(s)*time.Second)) {
			asked++
		}
	}
	// 15s 30s 1m 2m 4m 8m 16m, then every half hour.
	if asked < 6 || asked > 9 {
		t.Fatalf("asked %d times in an hour, want about eight", asked)
	}
	// Another port of the same forwarder is not a new path.
	if betterPathDue(ip, udpAt(t, "192.0.2.210:59941"), now.Add(3601*time.Second)) {
		t.Fatal("a new port of the same forwarder restarted the ladder")
	}
	// Another network is a new start, a repeat of the same one is not.
	noteOwnAddresses("192.168.22.192:6969,203.0.113.80:6969")
	if !betterPathDue(ip, detour, now.Add(3602*time.Second)) {
		t.Fatal("not asked again after a network change")
	}
	noteOwnAddresses("192.168.22.192:7000,203.0.113.80:7001")
	if betterPathDue(ip, detour, now.Add(3603*time.Second)) {
		t.Fatal("a port change of our own counted as a network change")
	}
	// The LAN path ends the search.
	if betterPathDue(ip, udpAt(t, "192.168.20.205:6970"), now.Add(9999*time.Second)) {
		t.Fatal("still asking on the LAN path")
	}
}

func TestLANMateReached(t *testing.T) {
	setPublicIPForTest(t, "203.0.113.80:6969")
	resetBetterPathForTest(t)
	oldS := GlobalSessions
	t.Cleanup(func() { GlobalSessions = oldS })
	GlobalSessions = NewSessionTable(nil)

	var pub [32]byte
	pub[0] = 9
	const ip = "10.22.55.9"
	setPeerOverlayIP(pub, ip)
	rememberCandidates(ip, "192.168.20.202:32555,203.0.113.80:32555")
	if lanMateReached("203.0.113.80:32555") {
		t.Fatal("no session yet, but counted as reached")
	}
	lan := udpAt(t, "192.168.20.202:32555")
	GlobalSessions.set(lan, &session{addr: lan, send: &noise.CipherState{}, recv: &noise.CipherState{},
		established: true, lastSeen: time.Now(), peerStatic: pub, createdAt: time.Now()})
	if !lanMateReached("203.0.113.80:32555") {
		t.Fatal("connected over the LAN, but its public address would still be dialed")
	}
	if lanMateReached("203.0.113.80:1111") {
		t.Fatal("an address nobody named counts as reached")
	}
}
