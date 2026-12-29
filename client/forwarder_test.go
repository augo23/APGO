package main

import (
	"encoding/json"
	"net"
	"net/netip"
	"testing"
	"time"
)

// pathNet is a session with a peer at a public address, on a node whose own
// public address is 198.51.100.7.
func pathNet(t *testing.T, peerAt string) (*net.UDPAddr, *session) {
	t.Helper()
	tbl, ss, _ := quietNet(t, 1)
	pathState.Lock()
	clear(pathState.own)
	clear(pathState.wanted)
	clear(pathState.forwarded)
	clear(pathState.said)
	clear(pathState.suspects)
	pathState.Unlock()
	mu.Lock()
	old := lastPublicIP
	lastPublicIP = "198.51.100.7:6969"
	mu.Unlock()
	t.Cleanup(func() { mu.Lock(); lastPublicIP = old; mu.Unlock() })
	addr := net.UDPAddrFromAddrPort(netip.MustParseAddrPort(peerAt))
	tbl.mu.Lock()
	clear(tbl.byAddr)
	ss[0].addr = addr
	tbl.byAddr[addr.String()] = ss[0]
	tbl.mu.Unlock()
	return addr, ss[0]
}

// confirmNow stands in for the wait before a path is dropped.
func confirmNow(addr *net.UDPAddr) {
	pathState.Lock()
	sus := pathState.suspects[addrPortOf(addr)]
	pathState.Unlock()
	if sus != nil {
		confirmForwarded(addr, sus)
	}
}

// Two phones leave the same Wi-Fi together: for a moment both know only their
// old address, and a good path looks like a forwarded one.
func TestBothEndsRoamTogether(t *testing.T) {
	const peerNow, meNow = "172.56.10.4:6970", "172.58.20.5:6969"
	say := func(addr *net.UDPAddr, own string) {
		body, _ := json.Marshal(pathReport{Seen: meNow, Own: []string{own}})
		handlePathReport(addr, body)
	}
	alive := func(addr *net.UDPAddr) bool {
		return GlobalSessions.GetByAddr(addr) != nil && !isForwardedPath(addr)
	}

	addr, _ := pathNet(t, peerNow)
	say(addr, "203.0.113.10")
	if !alive(addr) {
		t.Fatal("dropped on the first report")
	}
	say(addr, "172.56.10.4") // the peer has asked STUN again
	confirmNow(addr)
	if !alive(addr) {
		t.Fatal("dropped although the peer knows its address now")
	}

	addr, _ = pathNet(t, peerNow)
	say(addr, "203.0.113.10")
	noteOwnPublicEndpoint(meNow) // we have
	confirmNow(addr)
	if !alive(addr) {
		t.Fatal("dropped although we know our address now")
	}

	// Judged wrongly all the same: learning our address takes it back.
	addr, _ = pathNet(t, peerNow)
	say(addr, "203.0.113.10")
	confirmNow(addr)
	if alive(addr) {
		t.Fatal("not dropped")
	}
	noteOwnPublicEndpoint(meNow)
	if isForwardedPath(addr) {
		t.Fatal("still avoided")
	}
}

func TestForwardedPathIsDropped(t *testing.T) {
	report := func(seen string, own ...string) pathReport { return pathReport{Seen: seen, Own: own} }
	keep, bad := report("198.51.100.210:59929", "203.0.113.10"), report("198.51.100.210:59929", "203.0.113.10")
	keep.Keep, bad.Bad = true, true
	for name, c := range map[string]struct {
		at     string
		r      pathReport
		noSTUN bool
		drop   bool
	}{
		"both ends see a stranger":           {"198.51.100.210:59962", report("198.51.100.210:59929", "203.0.113.10"), false, true},
		"the same, different machines":       {"198.51.101.118:1278", report("192.0.2.178:2676", "203.0.113.10"), false, true},
		"a direct path":                      {"203.0.113.10:6970", report("198.51.100.7:6969", "203.0.113.10"), false, false},
		"our second internet connection":     {"203.0.113.10:6970", report("203.0.113.9:6969", "203.0.113.10"), false, false},
		"the peer's second connection":       {"192.0.2.60:6970", report("198.51.100.7:6969", "203.0.113.10"), false, false},
		"another address of the same block":  {"203.0.114.1:6970", report("203.0.113.9:6969", "203.0.113.10"), false, false},
		"the peer does not know its address": {"198.51.100.210:59962", report("198.51.100.210:59929"), false, false},
		"we do not know ours":                {"198.51.100.210:59962", report("198.51.100.210:59929", "203.0.113.10"), true, false},
		"we do not, but the peer is sure":    {"198.51.100.210:59962", bad, true, true},
		"the peer wants it":                  {"198.51.100.210:59962", keep, false, false},
		"the peer calls a direct path bad":   {"203.0.113.10:6970", bad, false, false},
		"on a LAN":                           {"192.168.2.205:6970", report("192.168.22.192:6969", "203.0.113.10"), false, false},
		"a relay circuit":                    {"240.1.2.3:1", report("240.3.2.1:1", "203.0.113.10"), false, false},
	} {
		t.Run(name, func(t *testing.T) {
			addr, _ := pathNet(t, c.at)
			if c.noSTUN {
				mu.Lock()
				lastPublicIP = ""
				mu.Unlock()
			}
			addKnownPeer(addr.String())
			body, _ := json.Marshal(c.r)
			handlePathReport(addr, body)
			confirmNow(addr)
			gone := GlobalSessions.GetByAddr(addr) == nil
			if gone != c.drop || isForwardedPath(addr) != c.drop || GlobalSessions.ShouldSkip(addr) != c.drop {
				t.Fatalf("dropped %v, avoided %v, want %v", gone, isForwardedPath(addr), c.drop)
			}
			knownPeersMu.Lock()
			_, known := knownPeers[addr.String()]
			delete(knownPeers, addr.String())
			knownPeersMu.Unlock()
			if known == c.drop {
				t.Fatalf("still to be redialled: %v", known)
			}
		})
	}
}

func TestForwarderSetUpOnPurpose(t *testing.T) {
	addr, _ := pathNet(t, "198.51.100.210:59962")
	wantPath(addr.String())
	var r pathReport
	if json.Unmarshal(buildPathReport(addr)[len(ctlMagic)+1:], &r) != nil || !r.Keep || r.Seen != addr.String() || len(r.Own) != 1 {
		t.Fatalf("report %+v", r)
	}
	body, _ := json.Marshal(pathReport{Seen: "198.51.100.210:59929", Own: []string{"203.0.113.10"}})
	handlePathReport(addr, body)
	confirmNow(addr)
	if GlobalSessions.GetByAddr(addr) == nil {
		t.Fatal("a configured peer address was dropped")
	}
	if buildPathReport(&net.UDPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 1}) != nil {
		t.Fatal("a report was made for a LAN path")
	}
}

// A stand-in is forgotten after a while: the address may be somebody's again.
func TestForwardedPathExpires(t *testing.T) {
	addr, _ := pathNet(t, "198.51.100.210:59962")
	dropForwardedPath(addr, netip.MustParseAddrPort("198.51.100.210:59929"), false)
	if !isForwardedPath(net.UDPAddrFromAddrPort(netip.MustParseAddrPort("198.51.100.210:59929"))) {
		t.Fatal("we would dial our own stand-in")
	}
	pathState.Lock()
	pathState.forwarded[addrPortOf(addr)] = time.Now().Add(-time.Second)
	pathState.Unlock()
	if isForwardedPath(addr) {
		t.Fatal("avoided for ever")
	}
}

func TestDHTNodeBehindForwarderIsNotUsed(t *testing.T) {
	pathNet(t, "203.0.113.10:6970")
	old := gDHT
	t.Cleanup(func() { gDHT = old })
	gDHT = &dhtState{table: &dhtRoutingTable{}, tx: map[string]chan map[string]interface{}{}, peers: map[string]map[string]time.Time{}}
	gDHT.enabled.Store(true)
	reply := func(node byte, ip string) {
		id := make([]byte, 20)
		id[0] = node
		m := map[string]interface{}{"t": "aa", "y": "r", "r": map[string]interface{}{"id": string(id)}}
		if ip != "" {
			m["ip"] = dhtCompactPeer(net.UDPAddrFromAddrPort(netip.MustParseAddrPort(ip)))
		}
		b, err := bencode(m)
		if err != nil {
			t.Fatal(err)
		}
		dhtHandlePacket(b, &net.UDPAddr{IP: net.IPv4(89, 149, 204, node), Port: 6881})
	}
	reply(1, "198.51.100.210:59967")
	if n := gDHT.table.Count(); n != 0 {
		t.Fatalf("a node that sees us as somebody else is used (%d)", n)
	}
	reply(2, "198.51.100.7:6969")
	reply(3, "")
	if n := gDHT.table.Count(); n != 2 {
		t.Fatalf("%d ordinary nodes used, want 2", n)
	}
}
