package main

// discovery.go decides which of the three discovery methods this node uses --
// public BitTorrent trackers, the BitTorrent DHT, and a rendezvous server --
// and holds the one rule they share: AT LEAST ONE OF THEM IS ALWAYS ON.
//
// Each switch can be set in up to three places, lowest priority first:
//
//  1. the config file and environment (client.yaml, RENDEZVOUS_SERVERS,
//     TRACKERS_ENABLED, DHT, ...): the deployment's own default;
//  2. this node's settings, saved from its admin panel (node-settings.json);
//  3. an admin-signed node-config record for this node or for the whole
//     network (nodeconfig.go).
//
// recomputeDiscovery merges them and applies the result live. Every path that
// changes one of them calls it, so the merged answer is computed in one place
// and the rule is enforced in one place.
//
// THE RULE. A node with every discovery method off cannot find its network,
// and cannot be told to turn one back on either: the instruction would have
// to reach it over the network it can no longer find. When the merged settings
// would leave nothing on, trackers stay on (they need no server and no
// configuration) and the node logs why. The panels refuse such a change before
// it is saved or signed; this is the backstop for files and records that
// arrive here anyway.
//
// BLANK MEANS "NOT SET HERE". An empty rendezvous URL or credential at layer 2
// or 3 does not erase the layer below it; switching the rendezvous off is what
// the RendezvousOn switch is for. Before the switch existed, a blank box was
// the only way to say "off", and every admin-panel Apply sent the box whether
// or not anyone had touched it, so applying any unrelated change from a panel
// with an empty rendezvous box silently removed the deployment's rendezvous
// server from the node.

import (
	"fmt"
	"log"
	"strings"
	"sync"
)

// discoverySettings is one complete answer to "how does this node find peers".
type discoverySettings struct {
	RendezvousServers []string // http(s) base URLs
	RendezvousAuth    string   // "user:pass" = HTTP Basic, bare = Bearer, "" = none
	RendezvousOn      bool
	TrackersOn        bool
	DHTOn             bool
}

// rendezvousActive reports whether the rendezvous is actually in use: switched
// on AND pointing at a server. "On" with no server finds nothing, so it does
// not count toward the rule.
func (d discoverySettings) rendezvousActive() bool {
	return d.RendezvousOn && len(d.RendezvousServers) > 0
}

// summary is the one-line form used in logs.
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
	discoveryBase   = discoverySettings{RendezvousOn: true, TrackersOn: true} // layer 1
	discoveryLive   = discoverySettings{RendezvousOn: true, TrackersOn: true} // merged + enforced
	discoveryForced string                                                    // why the rule overrode the settings ("" = it did not)
)

// envTrue reads a 1/0, true/false, yes/no, on/off environment value.
func envTrue(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// cleanRendezvousServers trims, de-duplicates and keeps only http(s) URLs.
// Anything else (an unexpanded "${RENDEZVOUS_SERVERS:-}" placeholder, a typo)
// would be skipped at announce time anyway, and must not count as "a server is
// configured" when the rule is checked.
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

// setDiscoveryBase records layer 1 (config file + environment). Called once
// from main, after the environment overrides have been applied.
func setDiscoveryBase(cfg *ClientConfig) {
	b := discoverySettings{
		RendezvousServers: cleanRendezvousServers(cfg.RendezvousServers),
		RendezvousAuth:    strings.TrimSpace(cfg.RendezvousAuth),
		RendezvousOn:      boolOr(cfg.RendezvousEnabled, true),
		TrackersOn:        boolOr(cfg.TrackersEnabled, true),
		DHTOn:             boolOr(cfg.DHT, false),
	}
	discoveryMu.Lock()
	discoveryBase = b
	discoveryMu.Unlock()
}

// mergeDiscovery lays the node's own settings (layer 2) and the admin-signed
// record (layer 3) over the base. Pure, so it can be tested on its own.
func mergeDiscovery(base discoverySettings, ns nodeSettings, rec SignedNodeConfig) discoverySettings {
	out := base.clone()

	if ns.RendezvousServers != nil {
		if l := cleanRendezvousServers(*ns.RendezvousServers); len(l) > 0 {
			out.RendezvousServers = l
		}
	}
	if ns.RendezvousAuth != nil && strings.TrimSpace(*ns.RendezvousAuth) != "" {
		out.RendezvousAuth = strings.TrimSpace(*ns.RendezvousAuth)
	}
	if ns.RendezvousOn != nil {
		out.RendezvousOn = *ns.RendezvousOn
	}
	if ns.TrackersOn != nil {
		out.TrackersOn = *ns.TrackersOn
	}
	if ns.DHT != nil {
		out.DHTOn = *ns.DHT
	}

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
	return s, reason + " — keeping trackers on, or this node could never find its network again"
}

// discoveryWouldBeEmpty reports whether ns (a proposed layer 2), merged with
// the current base and signed record, leaves the rule to switch trackers back
// on. The local control API refuses such a change rather than accept a save
// that does not do what it says.
func discoveryWouldBeEmpty(ns nodeSettings) (bool, string) {
	discoveryMu.RLock()
	base := discoveryBase.clone()
	discoveryMu.RUnlock()
	_, reason := enforceDiscoveryRule(mergeDiscovery(base, ns, effectiveNodeConfig(selfPubB64())))
	return reason != "", reason
}

// recomputeDiscovery merges the three layers, enforces the rule, and applies
// the result to the running node: tracker announces and the DHT switch take
// effect at once, and the announce loop reads the rendezvous list and
// credential on its next round.
func recomputeDiscovery() {
	discoveryMu.RLock()
	base := discoveryBase.clone()
	discoveryMu.RUnlock()

	merged := mergeDiscovery(base, loadNodeSettings(), effectiveNodeConfig(selfPubB64()))
	s, forced := enforceDiscoveryRule(merged)

	discoveryMu.Lock()
	prev, prevForced := discoveryLive, discoveryForced
	discoveryLive = s.clone()
	discoveryForced = forced
	discoveryMu.Unlock()

	setTrackersEnabled(s.TrackersOn)
	setDHTEnabled(s.DHTOn)

	if !s.equal(prev) {
		log.Printf("[discovery] %s", s.summary())
		wakeRendezvous() // a new server or credential is tried at once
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

// discoveryForcedReason is the rule's override, if it is in force ("" if not).
func discoveryForcedReason() string {
	discoveryMu.RLock()
	defer discoveryMu.RUnlock()
	return discoveryForced
}

// activeRendezvousServers is what the announce loop uses: the configured
// servers when the rendezvous is on, nothing when it is off.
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

// discoveryStatus is the live state for the admin APIs. The credential itself
// is never included, only whether one is set and which scheme it uses.
func discoveryStatus() map[string]any {
	s := discoveryNow()
	user := ""
	if u, _, ok := strings.Cut(s.RendezvousAuth, ":"); ok {
		user = u
	}
	return map[string]any{
		"trackers_on":           s.TrackersOn,
		"dht_on":                s.DHTOn,
		"rendezvous_on":         s.RendezvousOn,
		"rendezvous_active":     s.rendezvousActive(),
		"rendezvous_servers":    s.RendezvousServers,
		"rendezvous_auth_set":   s.RendezvousAuth != "",
		"rendezvous_auth_style": credentialStyle(s.RendezvousAuth),
		"rendezvous_auth_user":  user,
		"rendezvous_health":     rendezvousHealth(),
		"rendezvous_working":    rendezvousWorking(),
		"forced":                discoveryForcedReason(),
		// Which switches an admin-signed record (for this node or the whole
		// network) currently decides. A panel's local switch for one of these
		// is outranked, and should say so instead of appearing not to work.
		"admin_set": adminSetDiscovery(),
	}
}

// adminSetDiscovery reports which discovery settings a signed record sets.
func adminSetDiscovery() map[string]bool {
	rec := effectiveNodeConfig(selfPubB64())
	nonBlank := func(p *string) bool { return p != nil && strings.TrimSpace(*p) != "" }
	return map[string]bool{
		"trackers_on":     rec.TrackersOn != nil,
		"dht":             rec.DHT != nil,
		"rendezvous_on":   rec.RendezvousOn != nil,
		"rendezvous":      nonBlank(rec.Rendezvous),
		"rendezvous_auth": nonBlank(rec.RendezvousAuth),
	}
}

// joinRendezvousServers and joinRendezvousCredential are what a Join QR
// carries: the servers this node is using (an empty list, never null, when its
// rendezvous is off) and the credential that goes with them.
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

// checkCredentialKind applies the panel's sign-in choice before the boxes are
// resolved. With "token" the password box is ignored (a hidden box must not
// turn a token into user:pass) and a ":" is refused, because a credential
// containing ":" is sent as HTTP Basic. With "basic" a new username needs its
// password: otherwise the username alone would be saved, and sent as a token.
func checkCredentialKind(kind, cur, user string, pass *string, clear bool) error {
	if clear {
		return nil
	}
	u := strings.TrimSpace(user)
	switch kind {
	case "token":
		*pass = ""
		if strings.Contains(u, ":") {
			return fmt.Errorf("a token can't contain \":\" (that would be read as username:password)")
		}
	case "basic":
		if strings.Contains(u, ":") {
			return fmt.Errorf("a username can't contain \":\"")
		}
		if u != "" && strings.TrimSpace(*pass) == "" {
			if curUser, _, ok := strings.Cut(cur, ":"); !ok || curUser != u {
				return fmt.Errorf("enter the password for %q too", u)
			}
		}
	}
	return nil
}

// resolveRendezvousCredential turns a panel's username/password boxes into
// the credential to save. nil means "keep the current one".
//
//   - clear:                         "" (drop the panel-set credential)
//   - user + password:               "user:password" (HTTP Basic)
//   - both blank:                    keep
//   - username unchanged, no password: keep (the password is never shown,
//     so a blank box means "not retyped", not "no password")
//   - a username alone, new:         bearer token
func resolveRendezvousCredential(cur, user, pass string, clear bool) (*string, error) {
	u, p := strings.TrimSpace(user), strings.TrimSpace(pass)
	curUser, _, curHasPass := strings.Cut(cur, ":")
	switch {
	case clear:
		empty := ""
		return &empty, nil
	case p != "":
		if u == "" {
			return nil, fmt.Errorf("a password needs a username (or put a token in the username box alone)")
		}
		v := u + ":" + p
		return &v, nil
	case u == "":
		return nil, nil
	case curHasPass && u == curUser:
		return nil, nil
	case !curHasPass && u == cur:
		return nil, nil
	default:
		v := u
		return &v, nil
	}
}

// splitRendezvousAuth combines the config file's separate sign-in lines into
// the one credential string: user + password = "user:pass" (HTTP Basic), a
// token = itself (Bearer). "" = none set. Half a pair, both forms at once, or
// a ":" where it would change the meaning is an error, never a guess.
func splitRendezvousAuth(user, pass, token string) (string, error) {
	user, pass, token = strings.TrimSpace(user), strings.TrimSpace(pass), strings.TrimSpace(token)
	switch {
	case token != "" && (user != "" || pass != ""):
		return "", fmt.Errorf("set rendezvous_token OR rendezvous_user + rendezvous_password, not both")
	case token != "":
		if strings.Contains(token, ":") {
			return "", fmt.Errorf("rendezvous_token can't contain \":\" (it would be sent as username:password)")
		}
		return token, nil
	case user == "" && pass == "":
		return "", nil
	case user == "" || pass == "":
		return "", fmt.Errorf("rendezvous_user and rendezvous_password must be set together")
	case strings.Contains(user, ":"):
		return "", fmt.Errorf("rendezvous_user can't contain \":\"")
	}
	return user + ":" + pass, nil
}
