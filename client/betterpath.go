package main

// betterpath.go keeps looking for a good path to a device that is already
// reachable over a poor one.
//
// connectRosterNodes asks a device to punch towards us when there is no live
// session to it. Any live session used to end the search, however bad: a
// device on the same LAN stayed on a 190 ms detour, because an address from the
// public trackers had answered first after a restart. That address belonged to
// a forwarder in another country that passes the (end-to-end encrypted)
// packets on, and nothing ever asked for the LAN path again.
//
// So a live path counts as good enough only when it is
//   - on the LAN or another private network, or
//   - a public address the device itself names as its own, and the device is
//     not behind our own internet address.
//
// Everything else keeps the connect request going, on a widening interval: a
// place where the LAN path really is blocked (guest Wi-Fi) costs one small
// frame every ten minutes. When the better path forms, the session table and
// routeprobe.go already prefer it.

import (
	"log"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	betterPathFirst = 15 * time.Second
	betterPathMax   = 10 * time.Minute
	// peerCandidateMax bounds the remembered candidate lists.
	peerCandidateMax = 512
)

type betterPathState struct {
	tries int
	next  time.Time
	route string // the path this ladder belongs to
}

var (
	betterPathMu sync.Mutex
	// peerCandidates holds the latest addresses each device named as its own,
	// by overlay address. They arrive inside an encrypted session, so a
	// forwarder cannot add itself to the list.
	peerCandidates  = map[string]string{}
	betterPathTries = map[string]*betterPathState{}
	betterPathOwn   string // our own addresses when the ladders started
)

// rememberCandidates stores the addresses a device names as its own.
func rememberCandidates(overlayIP, candidateList string) {
	if overlayIP == "" || candidateList == "" {
		return
	}
	betterPathMu.Lock()
	defer betterPathMu.Unlock()
	if _, ok := peerCandidates[overlayIP]; !ok && len(peerCandidates) >= peerCandidateMax {
		return
	}
	peerCandidates[overlayIP] = candidateList
}

func candidatesOf(overlayIP string) string {
	betterPathMu.Lock()
	defer betterPathMu.Unlock()
	return peerCandidates[overlayIP]
}

// candidatesNameIP reports whether a candidate list contains this IP address.
func candidatesNameIP(candidateList string, ip net.IP) bool {
	for _, c := range strings.Split(candidateList, ",") {
		if h, _, err := net.SplitHostPort(strings.TrimSpace(c)); err == nil {
			if p := net.ParseIP(h); p != nil && p.Equal(ip) {
				return true
			}
		}
	}
	return false
}

// throughForwarder reports whether route is a public address the device does
// not name as its own. Unknown (no list yet) is not a forwarder.
func throughForwarder(route *net.UDPAddr, candidateList string) bool {
	if route == nil || candidateList == "" || routeClass(route) >= routeClassPrivate {
		return false
	}
	return !candidatesNameIP(candidateList, route.IP)
}

// pathGoodEnough reports whether the search for a better path can stop.
func pathGoodEnough(route *net.UDPAddr, candidateList string) bool {
	if route == nil {
		return false
	}
	if routeClass(route) >= routeClassPrivate {
		return true
	}
	if candidateList == "" {
		return false // the device has not told us its addresses yet: ask
	}
	return !sameSiteCandidates(candidateList) && !throughForwarder(route, candidateList)
}

// betterPathDue reports whether to ask the device at overlayIP for a better
// path than route now, and moves the ladder on when it says yes.
func betterPathDue(overlayIP string, route *net.UDPAddr, now time.Time) bool {
	cands := candidatesOf(overlayIP)
	good := pathGoodEnough(route, cands)

	betterPathMu.Lock()
	defer betterPathMu.Unlock()
	if good {
		delete(betterPathTries, overlayIP)
		return false
	}
	st := betterPathTries[overlayIP]
	if st == nil || st.route != route.IP.String() {
		// A new detour starts a new ladder. By IP address, not by port: a
		// forwarder changes ports all the time.
		st = &betterPathState{route: route.IP.String()}
		betterPathTries[overlayIP] = st
	}
	if now.Before(st.next) {
		return false
	}
	wait := betterPathFirst << st.tries
	if wait <= 0 || wait > betterPathMax {
		wait = betterPathMax
	} else {
		st.tries++
	}
	st.next = now.Add(wait)
	if st.tries == 2 && throughForwarder(route, cands) {
		log.Printf("[path] %s is reached through %s, which is not one of its own addresses: something in between forwards the "+
			"packets (it cannot read them). Asking the device for a direct path.", overlayIP, route.IP)
	}
	return true
}

// resetBetterPath starts every ladder again.
func resetBetterPath() {
	betterPathMu.Lock()
	betterPathTries = map[string]*betterPathState{}
	betterPathMu.Unlock()
}

// noteOwnAddresses starts the ladders again when our own addresses changed: on
// another network, a path that was blocked a minute ago can be open.
func noteOwnAddresses(ownCandidates string) {
	var ips []string
	for _, c := range strings.Split(ownCandidates, ",") {
		if h, _, err := net.SplitHostPort(strings.TrimSpace(c)); err == nil {
			ips = append(ips, h)
		}
	}
	key := strings.Join(ips, ",")
	betterPathMu.Lock()
	defer betterPathMu.Unlock()
	if key != betterPathOwn {
		betterPathOwn = key
		betterPathTries = map[string]*betterPathState{}
	}
}

// lanMateReached reports whether the device that names this public endpoint as
// its own is already reached over the LAN, so dialing the endpoint is useless.
func lanMateReached(endpoint string) bool {
	betterPathMu.Lock()
	var owners []string
	for ip, cands := range peerCandidates {
		for _, c := range strings.Split(cands, ",") {
			if strings.TrimSpace(c) == endpoint {
				owners = append(owners, ip)
				break
			}
		}
	}
	betterPathMu.Unlock()
	if len(owners) == 0 {
		return false
	}
	best := bestLiveRoutes()
	for _, ip := range owners {
		if r := best[ip]; r == nil || routeClass(r) < routeClassPrivate {
			return false
		}
	}
	return true
}

// bestLiveRoutes maps the overlay address of every device with a live session
// to the best address it is reached at.
func bestLiveRoutes() map[string]*net.UDPAddr {
	best := map[string]*net.UDPAddr{}
	if GlobalSessions == nil {
		return best
	}
	for _, addr := range GlobalSessions.EstablishedAddrs() {
		s := GlobalSessions.GetByAddr(addr)
		if s == nil || !s.Established() {
			continue
		}
		// Only a PROVEN-LIVE session counts. An established session with a
		// dead return path used to suppress the punch signaling for its whole
		// stale window — the one mechanism that could have rebuilt the route
		// was held off by the corpse of the route it would have replaced.
		if !GlobalSessions.RouteIsLive(addr) {
			continue
		}
		ip := peerOverlayIPByPub(s.peerStatic)
		if ip == "" {
			continue
		}
		if cur := best[ip]; cur == nil || routeClass(addr) > routeClass(cur) {
			best[ip] = addr
		}
	}
	return best
}
