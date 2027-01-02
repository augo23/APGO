package main

// rendezvousonly.go guards the step that makes the rendezvous server the only
// way to find the network: trackers and the DHT off, or a new server while
// they are. A wrong address, a wrong password or a server that is down would
// then cut the device off, and with a setting for every device, all of them,
// with no way left to tell them otherwise. So the server has to answer first.
//
// Only that step is checked. Once a network runs this way, other settings are
// saved without asking the server again.

import (
	"strings"
	"time"
)

// rendezvousCheckTime leaves room within the panels' 5 second request limit.
const rendezvousCheckTime = 3500 * time.Millisecond

// probeRendezvousServer is replaced in tests.
var probeRendezvousServer = probeRendezvous

// rendezvousSilence says why none of the servers can be relied on, or "" when
// one answers. They are asked now: that one answered some minutes ago says
// nothing about a server that has gone down since.
func rendezvousSilence(servers []string, auth string) string {
	answers, probe := make(chan rendezvousProbeResult, len(servers)), probeRendezvousServer
	for _, s := range servers {
		go func(server string) { answers <- probe(server, auth) }(s)
	}
	why := "No answer within a few seconds."
	timeout := time.After(rendezvousCheckTime)
	for range servers {
		select {
		case r := <-answers:
			if r.Level != "error" {
				return ""
			}
			why = r.Message
		case <-timeout:
			return why
		}
	}
	return why
}

func rendezvousOnlyError(why string) string {
	return "the rendezvous server would be the only way left to find your devices, and it can't be used: " +
		strings.TrimSpace(why) + " Fix that first, or leave trackers or the DHT on."
}

// localRendezvousProblem says why this node's own settings ns must not be
// saved yet, or "".
func localRendezvousProblem(ns nodeSettings) string {
	discoveryMu.RLock()
	base := discoveryBase.clone()
	discoveryMu.RUnlock()
	s := mergeDiscovery(base, ns, effectiveNodeConfig(selfPubB64()))
	if s.TrackersOn || s.DHTOn || !s.rendezvousActive() || s.equal(discoveryNow()) {
		return ""
	}
	if why := rendezvousSilence(s.RendezvousServers, s.RendezvousAuth); why != "" {
		return rendezvousOnlyError(why)
	}
	return ""
}

// signedRendezvousProblem says why the admin's record c must not be sent out
// yet, or "". What it leaves to each device is taken to be as on this one.
func signedRendezvousProblem(c SignedNodeConfig) string {
	on := func(p *bool, def bool) bool { return p == nil && def || p != nil && *p }
	text := func(p *string) string {
		if p == nil {
			return ""
		}
		return strings.TrimSpace(*p)
	}
	if on(c.TrackersOn, true) || on(c.DHT, false) || !on(c.RendezvousOn, true) {
		return ""
	}
	if prev, ok := storedNodeConfig(c.PubKey); ok && !on(prev.TrackersOn, true) && !on(prev.DHT, false) &&
		on(prev.RendezvousOn, true) && text(prev.Rendezvous) == text(c.Rendezvous) && text(prev.RendezvousAuth) == text(c.RendezvousAuth) {
		return "" // already so
	}
	here := discoveryNow()
	servers, auth := here.RendezvousServers, text(c.RendezvousAuth)
	if u := text(c.Rendezvous); u != "" {
		servers = cleanRendezvousServers([]string{u})
	}
	if auth == "" {
		auth = here.RendezvousAuth
	}
	if len(servers) == 0 {
		return "" // a device without a server keeps its trackers (enforceDiscoveryRule)
	}
	if why := rendezvousSilence(servers, auth); why != "" {
		return rendezvousOnlyError(why)
	}
	return ""
}
