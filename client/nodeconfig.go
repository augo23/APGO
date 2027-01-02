package main

// nodeconfig.go carries admin-signed, per-node runtime configuration that a
// node applies live: DHT participation, use of public relays, whether it IS a
// public relay (and on what bandwidth budget), whether it is a VPN exit node
// (and on what bandwidth budget), and the static relay list.
//
// WHY THIS EXISTS AT ALL
//
// These settings were reachable only two ways: editing YAML on the node, or
// POSTing /api/discovery to that node's OWN control port. Both require standing
// on the machine. The two node types that most need these settings -- a
// container, and a phone -- are exactly the two with no YAML to edit and no
// reachable control port. So an admin could see every node in the dashboard and
// configure none of them.
//
// The model is copied deliberately from policy.go, which already solved the
// same problem for the post-quantum toggle: an admin Ed25519 signature over a
// canonical string, gossiped to the whole mesh, persisted, and superseded by
// epoch. Nodes apply the record that targets them. PubKey "" means network-wide,
// so one type covers "every node" and "this node" without a second mechanism.
//
// Pointer fields are load-bearing. A nil field means UNCHANGED, which is not the
// same as false: without that distinction, saving the DHT toggle from one panel
// would silently switch off an exit node configured from another. Every setter
// therefore sends only what it means to change.

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"sort"
	"strings"
	"sync"
)

type SignedNodeConfig struct {
	PubKey string `json:"pubkey"` // "" = network-wide; else base64 target static key

	DHT         *bool `json:"dht,omitempty"`
	UseRelays   *bool `json:"use_public_relays,omitempty"`
	PublicRelay *bool `json:"public_relay,omitempty"`
	ExitNode    *bool `json:"exit_node,omitempty"`

	// Trackers is the public BitTorrent tracker list this node announces to in
	// order to find peers (trackers.go). TrackersOn turns that discovery method
	// off without discarding the list, so it can be switched back on later
	// without retyping it.
	Trackers   *[]string `json:"trackers,omitempty"`
	TrackersOn *bool     `json:"trackers_on,omitempty"`

	// Rendezvous is the ONE server this node uses for coordinated discovery,
	// with optional credentials ("user:pass" = HTTP Basic, bare = Bearer,
	// "" = none). Singular by design: a rendezvous server is an authority a
	// node trusts to introduce it to the mesh, and a list of several is a list
	// of several things that can lie to it. If it is unreachable the node
	// falls back to the DHT and trackers, which is the redundancy that
	// matters.
	Rendezvous     *string `json:"rendezvous,omitempty"`
	RendezvousAuth *string `json:"rendezvous_auth,omitempty"`

	// SOCKS5 proxy (socks5.go). Listen is "host:port" ("" = off). Pass is
	// carried in the signed record like any other setting: the record travels
	// inside the encrypted tunnel and is only accepted from the admin key, so
	// it is no more exposed than the PSK rotation that uses the same path.
	Socks5Listen      *string `json:"socks5_listen,omitempty"`
	Socks5User        *string `json:"socks5_user,omitempty"`
	Socks5Pass        *string `json:"socks5_pass,omitempty"`
	Socks5OverlayOnly *bool   `json:"socks5_overlay_only,omitempty"`

	// Bandwidth budgets, in BYTES PER SECOND (and bytes for the quotas), already
	// parsed. The wire format carries numbers rather than "5mbit" so that every
	// node agrees on the value without re-running a string parser -- and so the
	// signature covers the number that is actually enforced.
	RelayUp    *int64 `json:"relay_up_bps,omitempty"`
	RelayDown  *int64 `json:"relay_down_bps,omitempty"`
	RelayQuota *int64 `json:"relay_quota_bytes,omitempty"`
	ExitUp     *int64 `json:"exit_up_bps,omitempty"`
	ExitDown   *int64 `json:"exit_down_bps,omitempty"`
	ExitQuota  *int64 `json:"exit_quota_bytes,omitempty"`

	// Public exit node (pubexit_server.go): share this node's internet with
	// any APGO user. Version-2 fields: a record that sets any of them is
	// signed as OVLYNODECFG2 (see canonicalNodeConfig), which older nodes
	// cannot verify and therefore ignore as a whole.
	PublicExit           *bool  `json:"public_exit,omitempty"`
	PublicExitUp         *int64 `json:"public_exit_up_bps,omitempty"`
	PublicExitDown       *int64 `json:"public_exit_down_bps,omitempty"`
	PublicExitQuota      *int64 `json:"public_exit_quota_bytes,omitempty"`
	PublicExitMaxClients *int64 `json:"public_exit_max_clients,omitempty"`

	// Version-3 fields (OVLYNODECFG3).
	//
	// IPv6 turns this node's IPv6 transport on or off. It is persisted in the
	// node's settings file and takes effect on the node's next restart, the
	// same as the local /api/set-ipv6 switch.
	//
	// RefreshRoutes is a ONE-SHOT request, not a setting: a timestamp the
	// admin panel stamps when "Refresh routes" is pressed. A node acts once per
	// new value (it forgets relay verdicts and back-offs, re-probes its NAT and
	// re-dials every known peer) and ignores a value it has already acted on,
	// so re-gossip and restarts never repeat it.
	IPv6          *bool  `json:"ipv6,omitempty"`
	RefreshRoutes *int64 `json:"refresh_routes,omitempty"`

	// Version-4 field (OVLYNODECFG4).
	//
	// RendezvousOn switches the rendezvous server off without forgetting it,
	// the way TrackersOn does for trackers. Nil = unchanged (on by default).
	// A node keeps at least one of trackers, the DHT and an active rendezvous
	// server on whatever a record says (discovery.go).
	RendezvousOn *bool `json:"rendezvous_on,omitempty"`

	Epoch int64  `json:"epoch"`
	Ts    int64  `json:"ts"`
	Sig   string `json:"sig"`
}

// canonicalNodeConfig is the exact byte string the admin key signs.
//
// Two properties matter and both are easy to get wrong. First, every field is
// included -- a field outside the signature is a field an attacker can rewrite
// in flight, and "relay bandwidth limit" is precisely the field someone would
// want to rewrite. Second, it is DETERMINISTIC: absent fields render as "-"
// rather than being skipped, so "DHT unset" and "DHT false" cannot collide into
// the same signed string, and the relay list is joined in the order given after
// being sorted by the caller.
func canonicalNodeConfig(c SignedNodeConfig) string {
	b := func(p *bool) string {
		if p == nil {
			return "-"
		}
		return fmt.Sprintf("%t", *p)
	}
	i := func(p *int64) string {
		if p == nil {
			return "-"
		}
		return fmt.Sprintf("%d", *p)
	}
	str := func(p *string) string {
		if p == nil {
			return "-"
		}
		return *p
	}
	trackers := "-"
	if c.Trackers != nil {
		trackers = strings.Join(*c.Trackers, ",")
	}
	v1 := fmt.Sprintf(nodeCfgV1Format,
		c.PubKey, b(c.DHT), b(c.UseRelays), b(c.PublicRelay), b(c.ExitNode),
		trackers, b(c.TrackersOn), str(c.Rendezvous), str(c.RendezvousAuth),
		str(c.Socks5Listen), str(c.Socks5User), str(c.Socks5Pass), b(c.Socks5OverlayOnly),
		i(c.RelayUp), i(c.RelayDown), i(c.RelayQuota),
		i(c.ExitUp), i(c.ExitDown), i(c.ExitQuota),
		c.Epoch, c.Ts)
	// NOTE: the v1 format string (nodeCfgV1Format) has one %s too few, so ExitQuota
	// renders as "%!d(string=…)" and Ts as "%!(EXTRA int64=…)". Every field is
	// still covered, and existing signatures were made over exactly this
	// string — it must never be "fixed".
	//
	// Version 2 only when a version-2 field is present, so every existing
	// record keeps its exact signed string. It is a separately built, well
	// formed string. Stripping the v2 fields from a v2 record (or adding them
	// to a v1 one) changes the version and breaks the signature.
	if c.RendezvousOn != nil {
		// Version 4: everything v3 signs, plus RendezvousOn. Only used when
		// the v4 field is present, so earlier records keep their exact string;
		// a node too old to know v4 cannot verify such a record and ignores it.
		return strings.Join([]string{"OVLYNODECFG4",
			c.PubKey, b(c.DHT), b(c.UseRelays), b(c.PublicRelay), b(c.ExitNode),
			trackers, b(c.TrackersOn), str(c.Rendezvous), str(c.RendezvousAuth),
			str(c.Socks5Listen), str(c.Socks5User), str(c.Socks5Pass), b(c.Socks5OverlayOnly),
			i(c.RelayUp), i(c.RelayDown), i(c.RelayQuota),
			i(c.ExitUp), i(c.ExitDown), i(c.ExitQuota),
			b(c.PublicExit), i(c.PublicExitUp), i(c.PublicExitDown), i(c.PublicExitQuota), i(c.PublicExitMaxClients),
			b(c.IPv6), i(c.RefreshRoutes),
			b(c.RendezvousOn),
			fmt.Sprintf("%d", c.Epoch), fmt.Sprintf("%d", c.Ts),
		}, "|")
	}
	if c.IPv6 != nil || c.RefreshRoutes != nil {
		// Version 3: everything v2 signs, plus the v3 fields. Only used when a
		// v3 field is present, so v1/v2 records keep their exact signed string.
		return strings.Join([]string{"OVLYNODECFG3",
			c.PubKey, b(c.DHT), b(c.UseRelays), b(c.PublicRelay), b(c.ExitNode),
			trackers, b(c.TrackersOn), str(c.Rendezvous), str(c.RendezvousAuth),
			str(c.Socks5Listen), str(c.Socks5User), str(c.Socks5Pass), b(c.Socks5OverlayOnly),
			i(c.RelayUp), i(c.RelayDown), i(c.RelayQuota),
			i(c.ExitUp), i(c.ExitDown), i(c.ExitQuota),
			b(c.PublicExit), i(c.PublicExitUp), i(c.PublicExitDown), i(c.PublicExitQuota), i(c.PublicExitMaxClients),
			b(c.IPv6), i(c.RefreshRoutes),
			fmt.Sprintf("%d", c.Epoch), fmt.Sprintf("%d", c.Ts),
		}, "|")
	}
	if c.PublicExit == nil && c.PublicExitUp == nil && c.PublicExitDown == nil &&
		c.PublicExitQuota == nil && c.PublicExitMaxClients == nil {
		return v1
	}
	return strings.Join([]string{"OVLYNODECFG2",
		c.PubKey, b(c.DHT), b(c.UseRelays), b(c.PublicRelay), b(c.ExitNode),
		trackers, b(c.TrackersOn), str(c.Rendezvous), str(c.RendezvousAuth),
		str(c.Socks5Listen), str(c.Socks5User), str(c.Socks5Pass), b(c.Socks5OverlayOnly),
		i(c.RelayUp), i(c.RelayDown), i(c.RelayQuota),
		i(c.ExitUp), i(c.ExitDown), i(c.ExitQuota),
		b(c.PublicExit), i(c.PublicExitUp), i(c.PublicExitDown), i(c.PublicExitQuota), i(c.PublicExitMaxClients),
		fmt.Sprintf("%d", c.Epoch), fmt.Sprintf("%d", c.Ts),
	}, "|")
}

// nodeCfgV1Format is the v1 format string, byte for byte. It is a variable,
// not a literal in the call, only so go vet does not flag the deliberate
// mismatch (see the NOTE in canonicalNodeConfig) and fail this package's
// tests; the rendered string is identical. Same as ios/core/nodeconfig.go.
var nodeCfgV1Format = "OVLYNODECFG1|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%d|%d"

var (
	nodeCfgMu       sync.Mutex
	nodeConfigs     = map[string]SignedNodeConfig{} // key: PubKey ("" = network-wide)
	appliedCfgEpoch int64

	// nodeCfgApplyMu keeps two records (one restored at startup, one arriving
	// from a peer at that moment) from being applied at the same time.
	nodeCfgApplyMu sync.Mutex
)

func nodeConfigFilePath() string {
	if p := os.Getenv("NODE_CONFIG_FILE"); p != "" {
		return p
	}
	return "/state/nodeconfig.json"
}

func verifyNodeConfig(c SignedNodeConfig) bool {
	if !adminKeySet() {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(c.Sig)
	if err != nil {
		return false
	}
	return adminVerify([]byte(canonicalNodeConfig(c)), sig)
}

func buildNodeConfigFrame(c SignedNodeConfig) []byte {
	b, err := json.Marshal(c)
	if err != nil {
		return nil
	}
	out := append([]byte(nil), ctlMagic...)
	out = append(out, 'F')
	return append(out, b...)
}

func saveNodeConfigs() {
	nodeCfgMu.Lock()
	list := make([]SignedNodeConfig, 0, len(nodeConfigs))
	for _, c := range nodeConfigs {
		list = append(list, c)
	}
	nodeCfgMu.Unlock()
	sort.Slice(list, func(a, b int) bool { return list[a].PubKey < list[b].PubKey })
	if data, err := json.MarshalIndent(list, "", "  "); err == nil {
		tmp := nodeConfigFilePath() + ".tmp"
		if writeFileNoFollow(tmp, data, 0o600) == nil {
			_ = os.Rename(tmp, nodeConfigFilePath())
		}
	}
}

// loadNodeConfigs restores persisted records at startup and applies whatever
// targets this node. Called before the transport starts, so a node that reboots
// keeps the configuration an admin gave it even if no peer is reachable yet --
// otherwise a relay would silently revert to "not a relay" on every restart
// until the mesh re-gossiped, which is the kind of gap nobody notices until the
// relay is needed.
//
// Each record is verified again against the admin key trusted NOW: the desktop
// app can switch networks, and another network's records must not apply here.
//
// This only stores the records. Discovery and exit mode read them when they
// start; restoreNodeConfig applies the rest once it all exists.
func loadNodeConfigs() {
	data, err := readStateFile(nodeConfigFilePath())
	if err != nil {
		return
	}
	var list []SignedNodeConfig
	if json.Unmarshal(data, &list) != nil {
		return
	}
	nodeCfgMu.Lock()
	for _, c := range list {
		if !verifyNodeConfig(c) {
			continue
		}
		if cur, ok := nodeConfigs[c.PubKey]; !ok || c.Epoch > cur.Epoch {
			nodeConfigs[c.PubKey] = c
		}
	}
	nodeCfgMu.Unlock()
}

// restoreNodeConfig applies this node's stored record at the end of startup.
// The relay, its bandwidth meter and the public exit are created late, and a
// record applied before they exist changes nothing.
func restoreNodeConfig() {
	self := selfPubB64()
	if self == "" {
		return
	}
	nodeCfgApplyMu.Lock()
	defer nodeCfgApplyMu.Unlock()
	c := effectiveNodeConfig(self)
	if c.Epoch == 0 || c.Epoch < appliedCfgEpoch {
		return
	}
	appliedCfgEpoch = c.Epoch
	applyNodeConfigLive(c, "admin, restored at startup")
}

// effectiveNodeConfig merges the network-wide record with the one targeting
// this node. Per-node wins field by field, so a network-wide default ("everyone
// uses relays") can stand while one node overrides a single setting, without
// that node's record having to restate every other value.
func effectiveNodeConfig(self string) SignedNodeConfig {
	nodeCfgMu.Lock()
	wide, hasWide := nodeConfigs[""]
	mine, hasMine := nodeConfigs[self]
	nodeCfgMu.Unlock()

	out := SignedNodeConfig{}
	if hasWide {
		out = wide
	}
	if hasMine && self != "" {
		if mine.DHT != nil {
			out.DHT = mine.DHT
		}
		if mine.UseRelays != nil {
			out.UseRelays = mine.UseRelays
		}
		if mine.PublicRelay != nil {
			out.PublicRelay = mine.PublicRelay
		}
		if mine.ExitNode != nil {
			out.ExitNode = mine.ExitNode
		}
		if mine.PublicExit != nil {
			out.PublicExit = mine.PublicExit
		}
		if mine.PublicExitUp != nil {
			out.PublicExitUp = mine.PublicExitUp
		}
		if mine.PublicExitDown != nil {
			out.PublicExitDown = mine.PublicExitDown
		}
		if mine.PublicExitQuota != nil {
			out.PublicExitQuota = mine.PublicExitQuota
		}
		if mine.PublicExitMaxClients != nil {
			out.PublicExitMaxClients = mine.PublicExitMaxClients
		}
		if mine.Trackers != nil {
			out.Trackers = mine.Trackers
		}
		if mine.TrackersOn != nil {
			out.TrackersOn = mine.TrackersOn
		}
		// A blank rendezvous URL or credential is "not set here", so a node's
		// own record with an empty box still inherits the network-wide server
		// (discovery.go explains why blank can no longer mean "off").
		if mine.Rendezvous != nil && strings.TrimSpace(*mine.Rendezvous) != "" {
			out.Rendezvous = mine.Rendezvous
		}
		if mine.RendezvousAuth != nil && strings.TrimSpace(*mine.RendezvousAuth) != "" {
			out.RendezvousAuth = mine.RendezvousAuth
		}
		if mine.RendezvousOn != nil {
			out.RendezvousOn = mine.RendezvousOn
		}
		if mine.Socks5Listen != nil {
			out.Socks5Listen = mine.Socks5Listen
		}
		if mine.Socks5User != nil {
			out.Socks5User = mine.Socks5User
		}
		if mine.Socks5Pass != nil {
			out.Socks5Pass = mine.Socks5Pass
		}
		if mine.Socks5OverlayOnly != nil {
			out.Socks5OverlayOnly = mine.Socks5OverlayOnly
		}
		if mine.RelayUp != nil {
			out.RelayUp = mine.RelayUp
		}
		if mine.RelayDown != nil {
			out.RelayDown = mine.RelayDown
		}
		if mine.RelayQuota != nil {
			out.RelayQuota = mine.RelayQuota
		}
		if mine.ExitUp != nil {
			out.ExitUp = mine.ExitUp
		}
		if mine.ExitDown != nil {
			out.ExitDown = mine.ExitDown
		}
		if mine.ExitQuota != nil {
			out.ExitQuota = mine.ExitQuota
		}
		if mine.IPv6 != nil {
			out.IPv6 = mine.IPv6
		}
		// RefreshRoutes: the LATER request wins, whichever record carries it,
		// so a network-wide refresh still reaches a node with its own record.
		if mine.RefreshRoutes != nil && (out.RefreshRoutes == nil || *mine.RefreshRoutes > *out.RefreshRoutes) {
			out.RefreshRoutes = mine.RefreshRoutes
		}
		if mine.Epoch > out.Epoch {
			out.Epoch = mine.Epoch
		}
	}
	return out
}

// adoptNodeConfig verifies, stores, applies and re-floods a record.
func adoptNodeConfig(c SignedNodeConfig) {
	if !verifyNodeConfig(c) {
		return
	}
	nodeCfgMu.Lock()
	if cur, ok := nodeConfigs[c.PubKey]; ok && c.Epoch <= cur.Epoch {
		nodeCfgMu.Unlock()
		return
	}
	nodeConfigs[c.PubKey] = c
	nodeCfgMu.Unlock()
	saveNodeConfigs()
	recomputeSelfNodeConfig()

	if f := buildNodeConfigFrame(c); f != nil && GlobalSessions != nil && GlobalConn != nil {
		for _, addr := range GlobalSessions.EstablishedAddrs() {
			if s := GlobalSessions.GetByAddr(addr); s != nil && s.Established() {
				_ = sendPacket(GlobalConn, addr, s, f)
			}
		}
	}
}

func handleNodeConfigGossip(payload []byte) {
	var c SignedNodeConfig
	if json.Unmarshal(payload, &c) != nil {
		return
	}
	adoptNodeConfig(c)
}

// gossipNodeConfigs re-floods every stored record, so a node that was offline
// when it was configured converges once it returns.
func gossipNodeConfigs(targets peerAddrs) {
	if GlobalSessions == nil || GlobalConn == nil {
		return
	}
	nodeCfgMu.Lock()
	frames := make([][]byte, 0, len(nodeConfigs))
	for _, c := range nodeConfigs {
		if f := buildNodeConfigFrame(c); f != nil {
			frames = append(frames, f)
		}
	}
	nodeCfgMu.Unlock()
	for _, addr := range targets {
		s := GlobalSessions.GetByAddr(addr)
		if s == nil || !s.Established() {
			continue
		}
		for _, f := range frames {
			sendRecord(addr, s, f)
		}
	}
}

// nodeConfigSnapshot reports what an admin panel should display for a target
// key: the merged effective values plus which record supplied them.
func nodeConfigSnapshot(pubB64 string) map[string]any {
	eff := effectiveNodeConfig(pubB64)
	nodeCfgMu.Lock()
	_, hasOwn := nodeConfigs[pubB64]
	_, hasWide := nodeConfigs[""]
	nodeCfgMu.Unlock()
	// Trackers fall back to what this node is ACTUALLY using when no signed
	// record has set them, so the panel shows the live list rather than an
	// empty box -- which is what made "copy from this node" report that a node
	// with eight trackers had none.
	trackers := []string{}
	if eff.Trackers != nil {
		trackers = *eff.Trackers
	} else if pubB64 == selfPubB64() {
		trackers = currentTrackers()
	}
	// The discovery switches get the same treatment: for THIS node with no
	// record, show what it is running with -- its configured rendezvous server
	// and credential included -- so the sheet opens prefilled, and an Apply
	// (to this node or to every node) carries the working values instead of
	// blanks. The credential is no more exposed than in the Join QR, which
	// this authenticated dashboard already renders.
	self := pubB64 == selfPubB64()
	live := discoveryNow()
	rendezvous, rendezvousAuth := "", ""
	if eff.Rendezvous != nil {
		rendezvous = strings.TrimSpace(*eff.Rendezvous)
	}
	if eff.RendezvousAuth != nil {
		rendezvousAuth = strings.TrimSpace(*eff.RendezvousAuth)
	}
	if self && rendezvous == "" && len(live.RendezvousServers) > 0 {
		rendezvous = live.RendezvousServers[0]
	}
	if self && rendezvousAuth == "" {
		rendezvousAuth = live.RendezvousAuth
	}
	trackersOn := eff.TrackersOn == nil || *eff.TrackersOn
	rendezvousOn := eff.RendezvousOn == nil || *eff.RendezvousOn
	dhtOn := eff.DHT != nil && *eff.DHT
	if self {
		trackersOn, rendezvousOn, dhtOn = live.TrackersOn, live.RendezvousOn, live.DHTOn
	}
	deref := func(p *bool) bool { return p != nil && *p }
	derefS := func(p *string) string {
		if p == nil {
			return ""
		}
		return *p
	}
	derefI := func(p *int64) int64 {
		if p == nil {
			return 0
		}
		return *p
	}
	return map[string]any{
		"pubkey":            pubB64,
		"has_node_record":   hasOwn,
		"has_network_wide":  hasWide,
		"epoch":             eff.Epoch,
		"dht":               dhtOn,
		"has_dht":           eff.DHT != nil,
		"use_public_relays": deref(eff.UseRelays),
		"public_relay":      deref(eff.PublicRelay),
		"exit_node":         deref(eff.ExitNode),
		"trackers":          trackers,
		"trackers_on":       trackersOn,
		"rendezvous":        rendezvous,
		"rendezvous_auth":   rendezvousAuth,
		"rendezvous_on":     rendezvousOn,
		// Whether a record SETS rendezvous_on. The panel sends the switch only
		// when it changes or a record already carries it, so a panel that never
		// touches it does not turn every record into one older nodes cannot
		// verify (see OVLYNODECFG4).
		"has_rendezvous_on": eff.RendezvousOn != nil,
		"socks5_listen":     derefS(eff.Socks5Listen),
		"socks5_user":       derefS(eff.Socks5User),
		// The password is NOT returned. A dashboard that can read it back is a
		// dashboard that leaks it to anyone who can reach the API; the field is
		// write-only, and the UI shows whether one is set instead.
		"socks5_has_pass":    derefS(eff.Socks5Pass) != "",
		"socks5_overlay_only": eff.Socks5OverlayOnly != nil && *eff.Socks5OverlayOnly,
		"relay_up_bps":      derefI(eff.RelayUp),
		"relay_down_bps":    derefI(eff.RelayDown),
		"relay_quota_bytes": derefI(eff.RelayQuota),
		"exit_up_bps":       derefI(eff.ExitUp),
		"exit_down_bps":     derefI(eff.ExitDown),
		"exit_quota_bytes":  derefI(eff.ExitQuota),
		// Public exit node: the effective setting, plus the live state for
		// this node (a request can be refused — prerequisites, NAT).
		"public_exit":              deref(eff.PublicExit),
		"public_exit_up_bps":       derefI(eff.PublicExitUp),
		"public_exit_down_bps":     derefI(eff.PublicExitDown),
		"public_exit_quota_bytes":  derefI(eff.PublicExitQuota),
		"public_exit_max_clients":  derefI(eff.PublicExitMaxClients),
		"public_exit_live":         publicExitLiveFor(pubB64),
		// IPv6: the signed setting when one exists; for THIS node with no
		// record, what it is actually running with. null = unknown (a remote
		// node nobody has set it on), which the panel shows as "unchanged".
		"ipv6":           ipv6SnapshotFor(pubB64, eff.IPv6),
		"refresh_routes": derefI(eff.RefreshRoutes),
	}
}

var _ = log.Printf

// --- applying a record to the live node -------------------------------------

// recomputeSelfNodeConfig applies the merged record for THIS node. Called at
// startup, on every adopted gossip frame, and after a local API change.
//
// Everything here is live. Nothing needs a restart, which is the point: an
// admin flipping "be a public relay" on a phone or a pod should not have to
// redeploy it, and the settings that used to require a restart were exactly the
// ones nobody could change remotely.
func recomputeSelfNodeConfig() {
	self := selfPubB64()
	if self == "" {
		return
	}
	nodeCfgApplyMu.Lock()
	defer nodeCfgApplyMu.Unlock()
	c := effectiveNodeConfig(self)
	if c.Epoch != 0 && c.Epoch <= appliedCfgEpoch {
		return
	}
	appliedCfgEpoch = c.Epoch
	applyNodeConfigLive(c, "admin")
	maybeRefreshRoutes(c)
}

// applyNodeConfigLive is the single place that turns a record into running
// state. Shared by the gossip path and the local control API so the two cannot
// drift apart.
func applyNodeConfigLive(c SignedNodeConfig, source string) {
	var changed []string

	// Discovery (DHT, trackers on/off, rendezvous) is merged with this node's
	// own settings and config in discovery.go, which also keeps at least one
	// method on. Nothing here writes it anywhere: the record IS the setting,
	// persisted in nodeconfig.json and re-read at every recompute.
	if c.DHT != nil || c.TrackersOn != nil || c.Rendezvous != nil || c.RendezvousAuth != nil || c.RendezvousOn != nil {
		recomputeDiscovery()
		changed = append(changed, "discovery: "+discoveryNow().summary())
	}
	if c.UseRelays != nil && gRelayClient != nil {
		gRelayClient.SetEnabled(*c.UseRelays)
		changed = append(changed, fmt.Sprintf("use_public_relays=%v", *c.UseRelays))
	}
	if c.Trackers != nil && len(*c.Trackers) > 0 {
		// saveTrackers refuses an empty list on purpose -- a node with no
		// trackers has no way to discover peers -- so an empty one is skipped
		// here rather than passed down to be rejected.
		if err := saveTrackers(*c.Trackers); err != nil {
			log.Printf("[nodecfg] could not save tracker list: %v", err)
		} else {
			changed = append(changed, fmt.Sprintf("trackers=%d", len(*c.Trackers)))
		}
	}
	if c.IPv6 != nil {
		if err := saveNodeIPv6(*c.IPv6); err != nil {
			log.Printf("[nodecfg] could not save IPv6 setting: %v", err)
		} else if *c.IPv6 != ipv6Enabled {
			changed = append(changed, fmt.Sprintf("ipv6=%v(applies on restart)", *c.IPv6))
		} else {
			changed = append(changed, fmt.Sprintf("ipv6=%v", *c.IPv6))
		}
	}

	// Relay bandwidth BEFORE enabling the relay, never after. Enabling first
	// leaves a window -- short, but real, and it is the window strangers are
	// actively probing for -- in which this node relays at the previous limit,
	// or at no limit at all on a first configuration.
	if gBandwidth != nil && (c.RelayUp != nil || c.RelayDown != nil || c.RelayQuota != nil) {
		// Read the current values and overwrite only the fields the record
		// actually carries: Configure takes all four at once, so passing zero
		// for an absent field would silently reset it to "unlimited".
		cur := gBandwidth.Status()
		up, down, quota := cur.UpLimitBps, cur.DownLimitBps, cur.QuotaBytes
		if c.RelayUp != nil {
			up = *c.RelayUp
			changed = append(changed, "relay_up="+formatRate(up))
		}
		if c.RelayDown != nil {
			down = *c.RelayDown
			changed = append(changed, "relay_down="+formatRate(down))
		}
		if c.RelayQuota != nil {
			quota = *c.RelayQuota
			changed = append(changed, "relay_quota="+formatRate(quota))
		}
		// An admin typed a number: stop managing it automatically.
		relayAutoShare.Store(false)
		gBandwidth.Configure(up, down, quota, cur.PeriodDays)
	}
	if c.PublicRelay != nil && gPublicRelay != nil {
		// No limit required. An unset budget means AUTOMATIC, not unlimited:
		// the governor in relayshare.go holds the relay to 80% of this node's
		// estimated capacity, leaving a fifth of the link for the node itself.
		// Refusing to start without a hand-typed number made the safe choice
		// the one that takes work, which mostly produced either no relay at
		// all or an arbitrary figure typed to get past the dialog.
		if !relayHasAnyLimit() {
			relayAutoShare.Store(true)
			if gBandwidth != nil {
				b := relayAutoBudgetBps()
				cur := gBandwidth.Status()
				gBandwidth.Configure(b, b, cur.QuotaBytes, cur.PeriodDays)
				changed = append(changed, "relay_budget=auto("+formatRate(b)+")")
			}
		}
		gPublicRelay.SetEnabled(*c.PublicRelay)
		changed = append(changed, fmt.Sprintf("public_relay=%v", *c.PublicRelay))
	}

	// Exit bandwidth, same ordering rule as the relay.
	if c.ExitUp != nil || c.ExitDown != nil || c.ExitQuota != nil {
		l := ensureExitLimiter()
		cur := l.Status()
		up, down, quota := cur.UpLimitBps, cur.DownLimitBps, cur.QuotaBytes
		if c.ExitUp != nil {
			up = *c.ExitUp
			changed = append(changed, "exit_up="+formatRate(up))
		}
		if c.ExitDown != nil {
			down = *c.ExitDown
			changed = append(changed, "exit_down="+formatRate(down))
		}
		if c.ExitQuota != nil {
			quota = *c.ExitQuota
			changed = append(changed, "exit_quota="+formatRate(quota))
		}
		l.Configure(up, down, quota, cur.PeriodDays)
	}
	if c.Socks5Listen != nil || c.Socks5User != nil || c.Socks5Pass != nil || c.Socks5OverlayOnly != nil {
		if applySocks5Config(c) {
			changed = append(changed, "socks5="+socks5ListenDesc())
		}
	}
	if c.ExitNode != nil {
		if err := setExitNodeEnabled(*c.ExitNode); err != nil {
			log.Printf("[nodecfg] could not %s exit-node mode: %v",
				map[bool]string{true: "enable", false: "disable"}[*c.ExitNode], err)
		} else {
			changed = append(changed, fmt.Sprintf("exit_node=%v", *c.ExitNode))
		}
	}

	// Public exit last: it depends on the DHT and the public relay above.
	if gPubExit != nil && (c.PublicExit != nil || c.PublicExitUp != nil || c.PublicExitDown != nil ||
		c.PublicExitQuota != nil || c.PublicExitMaxClients != nil) {
		req := publicExitRequest{Enabled: c.PublicExit}
		st := gPubExit.limits.Status()
		fmtp := func(p *int64, cur int64) *string {
			v := cur
			if p != nil {
				v = *p
			}
			s := fmt.Sprintf("%d", v)
			return &s
		}
		req.Up = fmtp(c.PublicExitUp, st.UpLimitBps)
		req.Down = fmtp(c.PublicExitDown, st.DownLimitBps)
		req.Quota = fmtp(c.PublicExitQuota, st.QuotaBytes)
		if c.PublicExitMaxClients != nil {
			n := int(*c.PublicExitMaxClients)
			req.MaxClients = &n
		}
		if err := applyPublicExitRequest(req); err != nil {
			log.Printf("[nodecfg] public exit node not changed: %v", err)
		} else if c.PublicExit != nil {
			changed = append(changed, fmt.Sprintf("public_exit=%v", *c.PublicExit))
		}
	}

	if len(changed) > 0 {
		log.Printf("[nodecfg] applied (%s, epoch %d): %s", source, c.Epoch, strings.Join(changed, " "))
	}
}

// relayHasAnyLimit reports whether at least one relay budget is set.
func relayHasAnyLimit() bool {
	if gBandwidth == nil {
		return false
	}
	s := gBandwidth.Status()
	return s.UpLimitBps > 0 || s.DownLimitBps > 0 || s.QuotaBytes > 0
}

// publicExitLiveFor reports this node's live public-exit state for the
// dashboard (only meaningful for this node's own key).
func publicExitLiveFor(pubB64 string) map[string]any {
	if pubB64 != selfPubB64() {
		return nil
	}
	st := publicExitStatus()
	return map[string]any{"enabled": st.Enabled, "error": st.Error, "prerequisite": st.Prerequisite, "waiting": st.Waiting,
		"clients": st.Clients}
}

// storedNodeConfig returns the record stored for pubB64 ("" = network-wide).
func storedNodeConfig(pubB64 string) (SignedNodeConfig, bool) {
	nodeCfgMu.Lock()
	defer nodeCfgMu.Unlock()
	c, ok := nodeConfigs[pubB64]
	return c, ok
}
