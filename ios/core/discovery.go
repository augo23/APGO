package overlaymobile

// discovery.go (mobile counterpart of client/discovery.go) decides which of
// the three discovery methods this phone uses -- public BitTorrent trackers,
// the BitTorrent DHT, and a rendezvous server -- and holds the rule they
// share: AT LEAST ONE OF THEM IS ALWAYS ON.
//
// A phone has two layers, lowest priority first:
//
//  1. the app's Settings (the JSON config the app starts the tunnel with);
//  2. an admin-signed node-config record for this phone or for the whole
//     network (nodeconfig.go).
//
// THE RULE. A phone with every method off can never find its network, and
// could not be told to turn one back on: the instruction would have to arrive
// over the network it can no longer find. If the merged settings leave nothing
// on, trackers stay on and the log says why. The apps refuse such a change in
// Settings; this is the backstop for a record that arrives anyway.
//
// BLANK MEANS "NOT SET HERE": an empty rendezvous URL or credential in a
// record does not erase the app's own; RendezvousOn is how a record switches
// the rendezvous off.

import (
	"fmt"
	"log"
	"strings"
	"sync"
	"sync/atomic"
)

// discoverySettings is one complete answer to "how does this phone find peers".
type discoverySettings struct {
	RendezvousServers []string // http(s) base URLs
	RendezvousAuth    string   // "user:pass" = HTTP Basic, bare = Bearer, "" = none
	RendezvousOn      bool
	TrackersOn        bool
	DHTOn             bool
}

// rendezvousActive: switched on AND pointing at a server. "On" with no server
// finds nothing, so it does not count toward the rule.
func (d discoverySettings) rendezvousActive() bool {
	return d.RendezvousOn && len(d.RendezvousServers) > 0
}

func (d discoverySettings) summary() string {
	onOff := func(b bool) string {
		if b {
			return "on"
		}
		return "off"
	}
	rv := "off"
	switch {
	case d.rendezvousActive():
		rv = "on (" + strings.Join(d.RendezvousServers, ", ") + ", " + credentialStyle(d.RendezvousAuth) + ")"
	case d.RendezvousOn:
		rv = "on but no server configured"
	case len(d.RendezvousServers) > 0:
		rv = "off (" + strings.Join(d.RendezvousServers, ", ") + " kept)"
	}
	return fmt.Sprintf("trackers=%s dht=%s rendezvous=%s", onOff(d.TrackersOn), onOff(d.DHTOn), rv)
}

func (d discoverySettings) clone() discoverySettings {
	d.RendezvousServers = append([]string(nil), d.RendezvousServers...)
	return d
}

func (d discoverySettings) equal(o discoverySettings) bool {
	return d.summary() == o.summary() && d.RendezvousAuth == o.RendezvousAuth
}

// credentialStyle names a credential's scheme without revealing it.
func credentialStyle(cred string) string {
	switch {
	case cred == "":
		return "no credential"
	case strings.Contains(cred, ":"):
		return "username/password"
	default:
		return "bearer token"
	}
}

var (
	discoveryMu     sync.RWMutex
	discoveryBase   = discoverySettings{RendezvousOn: true, TrackersOn: true} // layer 1 (app Settings)
	discoveryLive   = discoverySettings{RendezvousOn: true, TrackersOn: true} // merged + enforced
	discoveryForced string                                                    // why the rule overrode the settings ("" = it did not)
)

// trackersOn gates tracker announces without discarding the list (checked in
// announceAndConnect). Its zero value reads as ON: trackers have always been
// on, and an unset switch must not turn them off.
var trackersOn atomicBoolDefaultTrue

func setTrackersEnabled(on bool) { trackersOn.Store(on) }
func trackersEnabled() bool      { return trackersOn.Load() }

type atomicBoolDefaultTrue struct{ off atomic.Bool }

func (a *atomicBoolDefaultTrue) Store(v bool) { a.off.Store(!v) }
func (a *atomicBoolDefaultTrue) Load() bool   { return !a.off.Load() }

func boolDefault(p *bool, def bool) bool {
	if p == nil {
		return def
	}
	return *p
}

// cleanRendezvousServers trims, de-duplicates and keeps only http(s) URLs, so
// a typo never counts as "a server is configured" when the rule is checked.
func cleanRendezvousServers(in []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, s := range in {
		s = strings.TrimRight(strings.TrimSpace(s), "/")
		if s == "" || seen[s] {
			continue
		}
		if !strings.HasPrefix(s, "http://") && !strings.HasPrefix(s, "https://") {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// setDiscoveryBase records layer 1 from the app's config. Called once per run.
func setDiscoveryBase(cfg *ClientConfig) {
	b := discoverySettings{
		RendezvousServers: cleanRendezvousServers(cfg.RendezvousServers),
		RendezvousAuth:    strings.TrimSpace(cfg.RendezvousAuth),
		RendezvousOn:      boolDefault(cfg.RendezvousEnabled, true),
		TrackersOn:        boolDefault(cfg.TrackersEnabled, true),
		DHTOn:             cfg.DHT,
	}
	discoveryMu.Lock()
	discoveryBase = b
	discoveryMu.Unlock()
}

// mergeDiscovery lays the admin-signed record over the app's settings. Pure,
// so it can be tested on its own.
func mergeDiscovery(base discoverySettings, rec SignedNodeConfig) discoverySettings {
	out := base.clone()
	if rec.Rendezvous != nil {
		if l := cleanRendezvousServers([]string{*rec.Rendezvous}); len(l) > 0 {
			out.RendezvousServers = l
		}
	}
	if rec.RendezvousAuth != nil && strings.TrimSpace(*rec.RendezvousAuth) != "" {
		out.RendezvousAuth = strings.TrimSpace(*rec.RendezvousAuth)
	}
	if rec.RendezvousOn != nil {
		out.RendezvousOn = *rec.RendezvousOn
	}
	if rec.TrackersOn != nil {
		out.TrackersOn = *rec.TrackersOn
	}
	if rec.DHT != nil {
		out.DHTOn = *rec.DHT
	}
	return out
}

// enforceDiscoveryRule returns s with trackers switched on when nothing else
// is, and the reason ("" when s already satisfied the rule).
func enforceDiscoveryRule(s discoverySettings) (discoverySettings, string) {
	if s.TrackersOn || s.DHTOn || s.rendezvousActive() {
		return s, ""
	}
	reason := "trackers, the DHT and the rendezvous server are all switched off"
	if s.RendezvousOn {
		reason = "trackers and the DHT are switched off and no rendezvous server is configured"
	}
	s.TrackersOn = true
	return s, reason + " — keeping trackers on, or this device could never find its network again"
}

// recomputeDiscovery merges the layers, enforces the rule and applies the
// result: trackers and the DHT switch at once, and the announce loop reads the
// rendezvous list and credential on its next round.
func recomputeDiscovery() {
	discoveryMu.RLock()
	base := discoveryBase.clone()
	discoveryMu.RUnlock()

	s, forced := enforceDiscoveryRule(mergeDiscovery(base, effectiveDiscoveryRecord(selfPubB64())))

	discoveryMu.Lock()
	prev, prevForced := discoveryLive, discoveryForced
	discoveryLive = s.clone()
	discoveryForced = forced
	discoveryMu.Unlock()

	setTrackersEnabled(s.TrackersOn)
	setDHTEnabled(s.DHTOn)

	if !s.equal(prev) {
		log.Printf("[discovery] %s", s.summary())
	}
	if forced != "" && forced != prevForced {
		log.Printf("[discovery] WARNING: %s", forced)
	}
}

// discoveryNow is the live, merged and enforced setting.
func discoveryNow() discoverySettings {
	discoveryMu.RLock()
	defer discoveryMu.RUnlock()
	return discoveryLive.clone()
}

// activeRendezvousServers is what the announce loop uses: the servers when the
// rendezvous is on, nothing when it is off.
func activeRendezvousServers() []string {
	s := discoveryNow()
	if !s.rendezvousActive() {
		return nil
	}
	return s.RendezvousServers
}

// rendezvousCredential is the credential presented to rendezvous servers.
func rendezvousCredential() string {
	discoveryMu.RLock()
	defer discoveryMu.RUnlock()
	return discoveryLive.RendezvousAuth
}

// discoveryStatus is the live state for the app's status screen. The
// credential itself is never included.
func discoveryStatus() map[string]any {
	s := discoveryNow()
	rec := effectiveDiscoveryRecord(selfPubB64())
	nonBlank := func(p *string) bool { return p != nil && strings.TrimSpace(*p) != "" }
	discoveryMu.RLock()
	forced := discoveryForced
	discoveryMu.RUnlock()
	return map[string]any{
		"trackers_on":           s.TrackersOn,
		"dht_on":                s.DHTOn,
		"rendezvous_on":         s.RendezvousOn,
		"rendezvous_active":     s.rendezvousActive(),
		"rendezvous_servers":    s.RendezvousServers,
		"rendezvous_auth_set":   s.RendezvousAuth != "",
		"rendezvous_auth_style": credentialStyle(s.RendezvousAuth),
		"rendezvous_health":     rendezvousHealth(),
		"rendezvous_working":    rendezvousWorking(),
		"forced":                forced,
		// Which switches an admin-signed record decides, so the app can say
		// "set by your network admin" instead of a toggle that seems not to work.
		"admin_set": map[string]bool{
			"trackers_on":     rec.TrackersOn != nil,
			"dht":             rec.DHT != nil,
			"rendezvous_on":   rec.RendezvousOn != nil,
			"rendezvous":      nonBlank(rec.Rendezvous),
			"rendezvous_auth": nonBlank(rec.RendezvousAuth),
		},
	}
}

// joinRendezvousServers / joinRendezvousCredential are what a Join QR carries:
// the servers in use (an empty list, never null, when the rendezvous is off)
// and their credential.
func joinRendezvousServers() []string {
	if l := activeRendezvousServers(); l != nil {
		return l
	}
	return []string{}
}

func joinRendezvousCredential() string {
	if len(activeRendezvousServers()) == 0 {
		return ""
	}
	return rendezvousCredential()
}
