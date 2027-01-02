package main

// rendezvousrenew.go keeps this node listed on its rendezvous servers.
//
// A server forgets an endpoint after five minutes (PEER_TTL_SECONDS), while a
// node with peers announces only every min_announce_interval_seconds, fifteen
// minutes by default. Trackers keep an entry for half an hour or more, so that
// went unnoticed as long as they were on; with the rendezvous server alone a
// node was listed a third of the time, and a new device could wait fifteen
// minutes for the first one to find it. So the listing is renewed here, on the
// server's schedule.
//
// A public relay or exit is listed the same way, under the public directory
// keys, for the networks that use the same server (rendezvousdir.go).

import (
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const (
	rendezvousRenewEvery = 4 * time.Minute
	rendezvousRetryEvery = time.Minute
)

// rendezvousWake makes the loop look at once: the settings changed.
var rendezvousWake = make(chan struct{}, 1)

func wakeRendezvous() {
	select {
	case rendezvousWake <- struct{}{}:
	default:
	}
}

// rendezvousAnnouncedAt is when this node last announced itself, from any
// caller (unix nanoseconds; 0 = not with the present settings).
var rendezvousAnnouncedAt atomic.Int64

// publicListing is a public service this node may offer.
type publicListing struct {
	key  []byte
	on   func() bool
	next time.Time
}

func rendezvousRenewLoop(infoHash []byte, peerID string, kp keypair, psk []byte) {
	listings := []*publicListing{
		{key: relayDirectoryKey(), on: func() bool {
			r := gPublicRelay
			return r != nil && r.enabled.Load() && !r.limits.QuotaExceeded()
		}},
		{key: pxDirectoryKey(), on: func() bool {
			s := gPubExit
			return s != nil && s.enabled.Load() && !s.limits.QuotaExceeded()
		}},
	}
	for {
		woken := false
		select {
		case <-time.After(20 * time.Second):
		case <-rendezvousWake:
			woken = true
		}
		servers := activeRendezvousServers()
		if len(servers) == 0 {
			continue
		}
		now := time.Now()
		every := rendezvousRenewEvery
		if !rendezvousWorking() {
			every = rendezvousRetryEvery
		}
		if woken || now.Sub(time.Unix(0, rendezvousAnnouncedAt.Load())) >= every {
			announceRendezvous(servers, infoHash, peerID, currentPublicEndpoint(), kp, psk)
		}
		for _, l := range listings {
			l.renew(now, servers, woken)
		}
	}
}

// renew lists the service again when it is due. Switched off, it is not
// announced any more and the servers forget it within minutes.
func (l *publicListing) renew(now time.Time, servers []string, atOnce bool) {
	if !l.on() {
		l.next = time.Time{}
		return
	}
	if !atOnce && now.Before(l.next) {
		return
	}
	l.next = now.Add(rendezvousRetryEvery)
	for _, ep := range publicServiceEndpoints() {
		for _, s := range servers {
			if _, err := rendezvousAnnounce(s, l.key, "", ep); err != nil {
				logRendezvous(s, "failed: "+rendezvousProblem(err))
			} else {
				l.next = now.Add(rendezvousRenewEvery)
			}
		}
	}
}

// publicServiceEndpoints is where strangers reach this node: the address STUN
// saw, and, where the port differs, the forwarded or local port, which is the
// one that works behind a port forward.
func publicServiceEndpoints() []string {
	pub := currentPublicEndpoint()
	host, port, err := net.SplitHostPort(strings.TrimSpace(pub))
	if err != nil {
		return nil
	}
	out := []string{pub}
	known := advertisePort
	if known <= 0 {
		known = myUDPPort
	}
	if p := strconv.Itoa(known); known > 0 && p != port {
		out = append(out, net.JoinHostPort(host, p))
	}
	return out
}
