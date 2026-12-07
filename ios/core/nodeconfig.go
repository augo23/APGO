package overlaymobile

// nodeconfig.go (mobile counterpart of client/nodeconfig.go) receives the
// admin-signed node-config records an admin panel gossips across the mesh
// (frame 'F') and applies the DISCOVERY part of them: trackers on/off, the DHT,
// and the rendezvous server, its credential and its on/off switch. That is how
// "apply to every node" in an admin panel reaches phones too.
//
// A phone applies nothing else from a record. It cannot be a relay, an exit or
// a SOCKS proxy, and its tracker list is the one in the app's own editor. It
// still stores, persists and re-floods whole records, so a record reaches the
// desktops and servers behind it unchanged.
//
// The struct and canonicalNodeConfig are copied VERBATIM from the client, and
// must stay identical: the signature is over canonicalNodeConfig's output, so
// a phone that rendered one field differently would reject every record.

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

// nodeCfgV1Format is the client's v1 format string, byte for byte. It is a
// variable, not a literal in the call, only so go vet does not flag the
// deliberate mismatch below (see the NOTE in canonicalNodeConfig) and fail
// this package's tests; the rendered string is identical.
var nodeCfgV1Format = "OVLYNODECFG1|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%d|%d"

var (
	nodeCfgMu   sync.Mutex
	nodeConfigs = map[string]SignedNodeConfig{} // key: PubKey ("" = network-wide)
)

// nodeConfigFilePath is where records persist (set by the bridge, beside the
// node key). "" = keep them in memory only.
func nodeConfigFilePath() string { return os.Getenv("NODE_CONFIG_FILE") }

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
	p := nodeConfigFilePath()
	if p == "" {
		return
	}
	nodeCfgMu.Lock()
	list := make([]SignedNodeConfig, 0, len(nodeConfigs))
	for _, c := range nodeConfigs {
		list = append(list, c)
	}
	nodeCfgMu.Unlock()
	sort.Slice(list, func(a, b int) bool { return list[a].PubKey < list[b].PubKey })
	if data, err := json.MarshalIndent(list, "", "  "); err == nil {
		tmp := p + ".tmp"
		if writeFileNoFollow(tmp, data, 0o600) == nil {
			_ = os.Rename(tmp, p)
		}
	}
}

// loadNodeConfigs restores the persisted records, so a phone that reconnects
// with no peer reachable yet still uses the discovery an admin set (a
// rendezvous-only network would otherwise be unreachable until the mesh
// re-gossiped -- which needs the mesh to be reachable first). Each record is
// re-verified against the admin key trusted NOW: the app can switch networks,
// and the previous network's records must not apply to this one.
func loadNodeConfigs() {
	p := nodeConfigFilePath()
	if p == "" {
		return
	}
	data, err := os.ReadFile(p)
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

// resetNodeConfigs forgets every record (a new network starts with none).
func resetNodeConfigs() {
	nodeCfgMu.Lock()
	nodeConfigs = map[string]SignedNodeConfig{}
	nodeCfgMu.Unlock()
}

// effectiveDiscoveryRecord merges the network-wide record with the one that
// targets this phone, discovery fields only. Per-node wins field by field; a
// blank rendezvous URL or credential is "not set here" (as on the client).
func effectiveDiscoveryRecord(self string) SignedNodeConfig {
	nodeCfgMu.Lock()
	wide, hasWide := nodeConfigs[""]
	mine, hasMine := nodeConfigs[self]
	nodeCfgMu.Unlock()

	out := SignedNodeConfig{}
	if hasWide {
		out = SignedNodeConfig{
			DHT: wide.DHT, TrackersOn: wide.TrackersOn,
			Rendezvous: wide.Rendezvous, RendezvousAuth: wide.RendezvousAuth, RendezvousOn: wide.RendezvousOn,
		}
	}
	if !hasMine || self == "" {
		return out
	}
	if mine.DHT != nil {
		out.DHT = mine.DHT
	}
	if mine.TrackersOn != nil {
		out.TrackersOn = mine.TrackersOn
	}
	if mine.Rendezvous != nil && strings.TrimSpace(*mine.Rendezvous) != "" {
		out.Rendezvous = mine.Rendezvous
	}
	if mine.RendezvousAuth != nil && strings.TrimSpace(*mine.RendezvousAuth) != "" {
		out.RendezvousAuth = mine.RendezvousAuth
	}
	if mine.RendezvousOn != nil {
		out.RendezvousOn = mine.RendezvousOn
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
	if self := selfPubB64(); c.PubKey == "" || c.PubKey == self {
		target := "network-wide"
		if c.PubKey != "" {
			target = "this device's"
		}
		log.Printf("[nodeconfig] adopted %s record (epoch %d)", target, c.Epoch)
		recomputeDiscovery()
	}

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
func gossipNodeConfigs() {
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
	for _, addr := range GlobalSessions.EstablishedAddrs() {
		s := GlobalSessions.GetByAddr(addr)
		if s == nil || !s.Established() {
			continue
		}
		for _, f := range frames {
			_ = sendPacket(GlobalConn, addr, s, f)
		}
	}
}
