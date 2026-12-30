package main

import (
	"bytes"
	crand "crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/flynn/noise"
	"golang.org/x/crypto/curve25519"
	"gopkg.in/yaml.v3"
)

type CompressionConfig struct {
	Enabled bool
	MinSize int
}

var compressionCfg = CompressionConfig{
	Enabled: true,
	MinSize: 64,
}

var (
	trackerOffset   int
	trackerOffsetMu sync.Mutex
)

type CompressedPacketTag [4]byte

var compressedTag = CompressedPacketTag{0xCF, 0x4C, 0x36, 0x42}

type TunConfig struct {
	Name        string `yaml:"name"`
	AddressCIDR string `yaml:"address_cidr"`
	MTU         int    `yaml:"mtu"`
}

type ClientConfig struct {
	// JoinCode sets everything a node needs to join a network, copied from the
	// Join QR page of an admin panel (joincode.go). APGO_JOIN overrides it.
	JoinCode       string `yaml:"join_code,omitempty"`
	NetworkName    string `yaml:"network_name"`
	NodePrivateKey string `yaml:"node_private_key"`
	PSK            string `yaml:"psk"`
	// FriendlyName is a human label this node advertises to peers (shown in the
	// admin dashboard). Optional; also settable via the FRIENDLY_NAME env var and
	// remotely by an admin-signed provision.
	FriendlyName string `yaml:"friendly_name"`
	// OverlayCIDR is the overlay subnet (e.g. "10.22.55.0/24"). Each node
	// derives its own address inside this subnet from its public key, so
	// no per-node IP configuration is needed. Overridable per node by
	// setting tun.address_cidr explicitly, and per deployment with the
	// OVERLAY_CIDR environment variable.
	OverlayCIDR string `yaml:"overlay_cidr"`
	// overlayCIDRDefaulted: nobody chose OverlayCIDR, so the web setup file,
	// which is read later, may still set it (setup.go).
	overlayCIDRDefaulted bool
	Tun                  TunConfig `yaml:"tun"`
	UDPListenPort        int       `yaml:"udp_listen_port"`
	// AdvertisePort is a KNOWN-GOOD inbound port that peers can reach this node
	// at, when that port cannot be discovered by observation. STUN reports the
	// port your NAT chose for the packet you sent IT — which is the right answer
	// behind a home router, and the wrong answer whenever the real inbound path
	// was configured rather than negotiated.
	//
	// The case that motivated this: a client in a Kubernetes pod. The CNI
	// masquerades outbound traffic and rewrites the source port per destination,
	// so the node presents as a symmetric NAT and every STUN-derived endpoint is
	// useless to a peer. But the pod also has a hostPort, which is a stable,
	// DNAT'd inbound port that always works — the client simply had no way to
	// know about it. Set advertise_port to the hostPort and peers get an
	// endpoint that actually accepts traffic.
	//
	// Also correct for a manual router port-forward. Leave unset (0) to use the
	// observed STUN port, which is right for everyone else. Env: ADVERTISE_PORT.
	AdvertisePort int `yaml:"advertise_port"`
	// ExtraCandidates are endpoints this node is reachable at that it has NO
	// way to observe for itself. Advertised verbatim, ahead of anything STUN
	// derived, and treated as LAN-class (tried first).
	//
	// The case this exists for: a client inside a Kubernetes pod. Its own
	// network namespace contains only the pod address (10.42.x.y), which is
	// meaningless outside the cluster. The address that actually reaches it is
	// its NODE's LAN address paired with the hostPort — and the pod cannot see
	// that, because the node's interfaces are in a different namespace and STUN
	// only ever reports what the CNI masquerade rewrote the source to. So a pod
	// sitting one switch hop from a laptop advertises nothing the laptop can
	// dial, and the pair relays across the internet to reach each other.
	//
	// Kubernetes will tell the pod its node address via the downward API
	// (status.hostIP); anything else that knows its own reachable endpoint can
	// pass it the same way. Comma-separated. Env: EXTRA_CANDIDATES.
	ExtraCandidates        []string `yaml:"extra_candidates"`
	STUNServers            []string `yaml:"stun_servers"`
	AnnounceOnlyOnIPChange bool     `yaml:"announce_only_on_ip_change"`
	Trackers               []string `yaml:"trackers"`
	TrackerListFile        string   `yaml:"tracker_list_file"`
	// RendezvousServers are HTTP(S) discovery servers used INSTEAD OF or in
	// addition to BitTorrent trackers — essential on networks that block
	// BitTorrent. Each is a base URL (e.g. https://rv.example.com); the client
	// POSTs to <url>/api/rendezvous. Also settable via RENDEZVOUS_SERVERS
	// (comma-separated).
	RendezvousServers []string `yaml:"rendezvous_servers"`
	// RendezvousAuth is the credential for servers that require one. ONE
	// field, two schemes, auto-detected: "user:password" sends HTTP Basic,
	// anything without a colon is sent as a Bearer token. Also settable via
	// RENDEZVOUS_AUTH (or RENDEZVOUS_TOKEN / RENDEZVOUS_USER+RENDEZVOUS_PASSWORD).
	// Blank = send no credential (open server).
	RendezvousAuth string `yaml:"rendezvous_auth"`
	// The same credential on separate lines, for files that are easier to
	// read that way: rendezvous_user + rendezvous_password (HTTP Basic), or
	// rendezvous_token. Either form wins over rendezvous_auth; the
	// environment still wins over the file.
	RendezvousUser     string `yaml:"rendezvous_user"`
	RendezvousPassword string `yaml:"rendezvous_password"`
	RendezvousToken    string `yaml:"rendezvous_token"`
	// RendezvousEnabled switches the rendezvous servers above on or off
	// without forgetting them. Default ON (absent = on, as before). Env:
	// RENDEZVOUS_ENABLED (1/0).
	RendezvousEnabled *bool `yaml:"rendezvous_enabled"`
	// TrackersEnabled switches public-tracker announces on or off without
	// forgetting the tracker list. Default ON. Env: TRACKERS_ENABLED (1/0).
	//
	// At least one of trackers, the DHT and an enabled rendezvous server is
	// always on: a configuration that turns all three off keeps trackers on
	// and says so in the log (discovery.go).
	TrackersEnabled *bool `yaml:"trackers_enabled"`

	// --- Distributed discovery (dht.go) -------------------------------------
	// DHT enables mainline-BitTorrent-DHT (Kademlia) peer discovery on the
	// overlay's own UDP socket. It is a THIRD discovery source alongside
	// trackers and rendezvous, and the only one that needs no server at all:
	// two nodes with the same PSK find each other with no infrastructure
	// between them.
	//
	// DEFAULT OFF. It shares the overlay's UDP socket and feeds endpoints from
	// the public mainline swarm straight into the dial path; some mainline
	// nodes answer any lookup with junk, so it can spend the dial budget
	// handshaking with unrelated hosts. Enable per network once trackers and
	// rendezvous are not enough. Env: DHT (1/0).
	DHT *bool `yaml:"dht"`
	// DHTPublicKey publishes under the PLAIN tracker infohash instead of the
	// PSK-blinded key. Only for interoperating with a deployment that already
	// announced that way — it lets anyone who guesses your network_name
	// enumerate every member's endpoint from the public swarm, forever.
	// Env: DHT_PUBLIC_KEY (1/0). Default OFF, and it should stay off.
	DHTPublicKey bool `yaml:"dht_public_key"`

	// --- Public relay (publicrelay.go / relayclient.go) ---------------------
	// UseRelays lets THIS node reach peers through public relays when direct
	// connectivity fails (symmetric NAT, CGNAT).
	//
	// DEFAULT OFF, and it should stay off until the circuit path is proven. An
	// open circuit registers the peer at a synthetic 240.0.0.0/4 address, and
	// overlayWriteTo diverts every frame bound for such an address off the UDP
	// socket and into that circuit — so a bad circuit silently swallows the
	// data plane while the control plane, which never consults the route
	// table, keeps looking perfectly healthy.
	// Env: USE_PUBLIC_RELAYS (1/0).
	UseRelays *bool `yaml:"use_public_relays"`
	// PublicRelay makes this node SERVE as a public relay for others: it
	// advertises itself in the DHT relay directory and carries full (opaque,
	// end-to-end encrypted) traffic for nodes outside this overlay, within the
	// limits below. OFF by default — donating bandwidth is always an explicit
	// choice. Env: PUBLIC_RELAY (1/0).
	PublicRelay bool `yaml:"public_relay"`
	// RelayUpLimit / RelayDownLimit cap what a public relay will carry, as a
	// human string: "5MB" (bytes/sec), "20mbit" (bits/sec, as ISPs quote),
	// "500kb", "unlimited". Env: RELAY_UP_LIMIT / RELAY_DOWN_LIMIT.
	// Default 1MB/s each way — a deliberate, visible, modest donation.
	RelayUpLimit   string `yaml:"relay_up_limit"`
	RelayDownLimit string `yaml:"relay_down_limit"`
	// RelayQuota is the TOTAL byte budget per period ("200GB"); relaying stops
	// when it is spent and resumes when the period rolls over. "" or "0" = no
	// cap, which on a metered connection is how people get a surprise bill.
	// Env: RELAY_QUOTA / RELAY_QUOTA_DAYS.
	RelayQuota     string `yaml:"relay_quota"`
	RelayQuotaDays int    `yaml:"relay_quota_days"`
	// RelayMaxCircuits / RelayMaxPerIP bound concurrency, so one peer cannot
	// occupy the whole relay. Env: RELAY_MAX_CIRCUITS / RELAY_MAX_PER_IP.
	RelayMaxCircuits int `yaml:"relay_max_circuits"`
	RelayMaxPerIP    int `yaml:"relay_max_per_ip"`
	// RelayPerCircuitLimit caps a SINGLE circuit ("256kb"), so the global
	// allowance is shared rather than claimed by whoever connects first.
	RelayPerCircuitLimit string `yaml:"relay_per_circuit_limit"`
	// StaticRelays are relay endpoints to use directly, skipping DHT
	// discovery — for a private relay you run yourself.
	// Env: STATIC_RELAYS (comma-separated "host:port").
	StaticRelays               []string `yaml:"static_relays"`
	ControllerURL              string   `yaml:"controller_url"`
	MinAnnounceIntervalSeconds int      `yaml:"min_announce_interval_seconds"`
	Compression                bool     `yaml:"compression"`
	// Cipher selects the transport AEAD: "chacha" (default; fast in
	// software everywhere) or "aesgcm" (uses AES-NI hardware acceleration
	// on x86 — noticeably faster there). MUST be identical on every node.
	Cipher string `yaml:"cipher"`
	// PostQuantum enables the hybrid post-quantum layer (ML-KEM-768 on top of
	// classical Noise). ON by default — quantum-safe is the default posture.
	// MUST be enabled on both peers to engage; mixed networks fall back to
	// classical per-peer. Set post_quantum: false / POST_QUANTUM=0 to disable.
	// See pq.go / the README (perf note).
	PostQuantum bool `yaml:"post_quantum"`
	// PQAuth mixes the PSK into the Noise handshake key schedule (XXpsk0) for
	// quantum-resistant AUTHENTICATION. ON by default. It changes the handshake
	// wire format, so every node must match — disable network-wide (pq_auth:
	// false / PQ_AUTH=0) only if the fleet still runs builds that predate it.
	PQAuth bool `yaml:"pq_auth"`
	// IPBinding selects how peers' overlay-address claims are verified:
	// "strict", "tofu", or "" (auto). IP_BINDING overrides it. See ipbinding.go.
	IPBinding string `yaml:"ip_binding"`
	// AdminKeyFP pins the network admin key: "sha256:<base64url>" of the
	// admin public key (shown on the admin panel and carried in the join QR).
	// A seeded admin key that doesn't match is refused. ADMIN_KEY_FP
	// overrides it. See adminpin.go.
	AdminKeyFP string `yaml:"admin_key_fp"`
	// ZeroTrust makes this node apply zero-trust rules from its first packet
	// (no trust-on-first-use, admission by device certificate only), before
	// it has heard the network's signed mode switch. Set by joining with a
	// zero-trust join QR; ZERO_TRUST=1 also sets it. See ztcore.go.
	ZeroTrust bool `yaml:"zero_trust"`
	// PortPrediction enables symmetric-NAT hole punching: this node probes
	// its NAT's port-allocation pattern and advertises a spread of predicted
	// ports in connect signaling. Off by default (it emits a small burst of
	// packets that aggressive firewalls may flag). Toggle per node with the
	// PORT_PREDICTION environment variable. Only takes effect behind a
	// symmetric NAT; port-stable NATs ignore it.
	PortPrediction bool `yaml:"port_prediction"`

	// NATSpray enables the last-resort traversal in natspray.go for the
	// symmetric/port-restricted pairing that cannot be punched by address:
	// the unaddressable side opens many mappings, the other probes many
	// ports, and a hit becomes the session's path. Default ON; set false (or
	// NAT_SPRAY=0) to keep such peers on the relay instead.
	NATSpray *bool `yaml:"nat_spray"`

	// SOCKS5 proxy (socks5.go). "host:port" enables it; empty disables.
	// Env: SOCKS5_LISTEN / SOCKS5_USER / SOCKS5_PASS.
	//
	// Binding anything but loopback REQUIRES a username and password: an open
	// proxy on the LAN lets anyone who can reach the port use this node as a
	// door into the overlay without ever being admitted to it.
	Socks5Listen string `yaml:"socks5_listen"`
	Socks5User   string `yaml:"socks5_user"`
	Socks5Pass   string `yaml:"socks5_pass"`
	// Socks5OverlayOnly restricts the proxy to overlay destinations, so it
	// cannot be used as a general internet proxy through this node.
	Socks5OverlayOnly bool `yaml:"socks5_overlay_only"`
	// IPv6 enables the dual-stack transport: bind on :: and advertise/dial
	// global IPv6 endpoints (no NAT on v6, which fixes CGNAT/hotspot). ON by
	// default. The overlay itself stays IPv4 regardless. Set false to force the
	// transport to IPv4 only. Also settable via the IPV6 environment variable.
	// A pointer so an ABSENT key means "on": only an explicit false disables it.
	IPv6            *bool    `yaml:"ipv6"`
	TrackEncryption bool     `yaml:"track_encryption"`
	StaticPeers     []string `yaml:"static_peers"`
	// TrackerMode controls how this node participates in the tracker swarm.
	//   "bootstrap" (default) — announces with the real UDP port so other
	//                           nodes can discover this peer.
	//   "passive"             — announces with port=0, which hides this node
	//                           from the swarm peer list while still allowing
	//                           it to receive and connect to bootstrap peers.
	//                           Use a low min_announce_interval_seconds (e.g.
	//                           30) in passive configs for fast re-discovery.
	TrackerMode string `yaml:"tracker_mode"`
	// KeepaliveSeconds is the per-peer NAT keepalive interval. Default 10s —
	// chosen to survive aggressive consumer/carrier NATs whose UDP mappings
	// expire in as little as 15-30s (the old 20s tick left such users with
	// intermittent one-way sessions). Raise it on networks you control to
	// save (tiny amounts of) bandwidth; clamped to 5..120. Also settable via
	// KEEPALIVE_SECONDS.
	KeepaliveSeconds int `yaml:"keepalive_seconds"`
	// ExitNode makes this node an INTERNAL exit node: it forwards and NATs
	// internet-bound traffic for devices admitted to its own network(s).
	// UseExit makes this node route its OWN internet traffic through an exit
	// (full VPN).
	ExitNode bool `yaml:"exit_node"`
	// ExitAllowLAN lets this exit forward overlay clients into its private
	// networks (LAN, link-local, cloud metadata). Off by default; see exit.go.
	// EXIT_ALLOW_LAN overrides it.
	ExitAllowLAN bool `yaml:"exit_allow_lan"`
	UseExit      bool `yaml:"use_exit"`
	// VPNRoutes lets use_exit cover this machine's own internet traffic on
	// Linux (vpnroutes_linux.go). Off, the exit gets only what the operator
	// routes into the overlay interface. macOS and Windows always do it.
	// Env: VPN_ROUTES (1/0).
	VPNRoutes bool `yaml:"vpn_routes"`
	// UsePublicExits lets full VPN fall back to PUBLIC exit nodes (other APGO
	// users sharing their connection, pubexit_client.go) when no internal exit
	// is reachable. exit_peer "public" uses public exits only.
	// Env: USE_PUBLIC_EXITS (1/0).
	UsePublicExits bool `yaml:"use_public_exits"`
	// StaticPublicExits are public exit endpoints ("host:port") to try in
	// addition to the ones found in the DHT and on trackers.
	// Env: STATIC_PUBLIC_EXITS (comma-separated).
	StaticPublicExits []string `yaml:"static_public_exits"`
	// PublicExit makes this node a PUBLIC exit node: it shares its internet
	// connection — internet only, nothing else — with any APGO user
	// (pubexit_server.go). Requires dht and public_relay. OFF by default.
	// Env: PUBLIC_EXIT (1/0), PUBLIC_EXIT_UP_LIMIT, PUBLIC_EXIT_DOWN_LIMIT,
	// PUBLIC_EXIT_QUOTA, PUBLIC_EXIT_MAX_CLIENTS, PUBLIC_EXIT_PER_CLIENT_LIMIT.
	PublicExit               bool   `yaml:"public_exit"`
	PublicExitUpLimit        string `yaml:"public_exit_up_limit"`
	PublicExitDownLimit      string `yaml:"public_exit_down_limit"`
	PublicExitQuota          string `yaml:"public_exit_quota"`
	PublicExitQuotaDays      int    `yaml:"public_exit_quota_days"`
	PublicExitMaxClients     int    `yaml:"public_exit_max_clients"`
	PublicExitPerClientLimit string `yaml:"public_exit_per_client_limit"`
	// PublicExitBlockPorts are destination ports public-exit clients may not
	// use. Unset = [25] (outbound SMTP, the classic spam vector).
	PublicExitBlockPorts []int `yaml:"public_exit_block_ports"`
	// PublicExitManualNAT confirms, on pfSense/FreeBSD, that the operator has
	// added the public exit's NAT and block rules in the firewall GUI (this
	// process cannot manage pf there). Ignored elsewhere.
	// Env: PUBLIC_EXIT_MANUAL_NAT (1/0).
	PublicExitManualNAT bool `yaml:"public_exit_manual_nat"`
	// ExitPeer pins WHICH exit carries this node's internet traffic when
	// use_exit is on. Blank (default) = automatic: the fastest reachable exit,
	// re-probed every ~5 minutes. Set it to a specific node's overlay IP,
	// friendly name, base64 public key, or key-fingerprint prefix to always
	// egress through that one node (traffic pauses — is never re-routed
	// elsewhere — while the pinned exit is unreachable). Also settable via
	// the EXIT_PEER environment variable.
	ExitPeer string `yaml:"exit_peer"`
	// ReplicaPorts and ReplicaNodes say that copies of the service on THIS
	// node's address also run on other nodes (replicas.go); clients send each
	// new connection to the fastest healthy copy. ReplicaPorts maps each port
	// to the port the copies listen on, e.g. "tcp/80=6980,tcp/443=6943";
	// ReplicaNodes lists the nodes' overlay addresses. Env: REPLICA_PORTS,
	// REPLICA_NODES (comma- or space-separated).
	ReplicaPorts string   `yaml:"replica_ports"`
	ReplicaNodes []string `yaml:"replica_nodes"`
	// Networks are ADDITIONAL overlay networks this node participates in
	// concurrently (e.g. guest networks). Each runs as a supervised child
	// instance with its own TUN, port and state — see multinet.go.
	Networks []SecondaryNetwork `yaml:"networks"`
}

// myOverlayIPVal holds this node's overlay address (no mask). It is set in
// main() before traffic starts but ALSO rewritten at runtime by conflict
// self-healing and admin provisions (applyAddressLive) while every traffic
// goroutine reads it — so access must be synchronized. A plain string var
// here was a data race: Go strings are two words, and a torn read under a
// concurrent write can crash. atomic.Value keeps the hot-path read at a
// single atomic load.
var myOverlayIPVal atomic.Value // string

// myOverlayIP() returns this node's current overlay address ("" until set).
func myOverlayIP() string {
	s, _ := myOverlayIPVal.Load().(string)
	return s
}

func setMyOverlayIP(ip string) { myOverlayIPVal.Store(ip) }

// noiseCipher is the AEAD used for handshakes and transport. Default is
// ChaCha20-Poly1305 (fast everywhere, no hardware needed). "aesgcm" uses
// Go's AES-GCM, which reaches AES-NI hardware speeds on x86 — set the same
// value on EVERY node or handshakes will fail.
var noiseCipher noise.CipherFunc = noise.CipherChaChaPoly

// aeadTagLen is the authentication-tag overhead added by the transport AEAD.
// Both supported ciphers (ChaCha20-Poly1305 and AES-256-GCM) use a fixed
// 16-byte tag, so an outbound frame buffer can be sized exactly up front and
// the ciphertext appended in place — no second buffer, no copy.
const aeadTagLen = 16

// Control frames ride INSIDE the encrypted tunnel as plaintext payloads
// prefixed with ctlMagic (a real IPv4 packet can never start with 'O').
//
//	OVLYCTL1 A <ip>                       — "my overlay IP is <ip>" (announce)
//	OVLYCTL1 R <ipv4 packet>              — "please forward this one hop" (relay)
//	OVLYCTL1 C <dstIP>|<srcIP>|<srcEP>    — connect-request (relayed signaling)
//	OVLYCTL1 K <dstIP>|<srcIP>|<srcEP>    — connect-ack       (relayed signaling)
//
// C/K are the coordinated-hole-punch signaling. When A can only reach B
// through a relay, A sends a connect-request THROUGH the relay carrying A's
// public (STUN-reflexive) endpoint. B replies with a connect-ack carrying
// its own. Both then punch toward each other within the same ~8s msg1-blast
// window, so their NAT pinholes open together and a DIRECT session forms —
// which then auto-promotes over the relay. No tracker round-trip involved,
// so recovery is sub-second instead of minutes.
var ctlMagic = []byte("OVLYCTL1")

// gKP / gPSK are the node keypair and PSK, set once in main() so control
// handlers (which run in the read loop) can launch handshakes without
// threading them through every call.
var (
	gKP  keypair
	gPSK []byte
)

// connectAttempt throttles how often we kick off a coordinated-connect
// toward a given destination, so relaying a burst of packets doesn't emit a
// storm of signaling frames.
var (
	connectAttemptMu sync.Mutex
	connectAttempt   = map[string]time.Time{}
)

const connectAttemptInterval = 15 * time.Second

func shouldTryConnect(dstIP string) bool {
	connectAttemptMu.Lock()
	defer connectAttemptMu.Unlock()
	if t, ok := connectAttempt[dstIP]; ok && time.Since(t) < connectAttemptInterval {
		return false
	}
	// Bounded: with a wide overlay CIDR (or hostile roster gossip) the set of
	// distinct destinations is unbounded — drop entries old enough to be
	// meaningless for throttling so the map cannot grow forever.
	if len(connectAttempt) > 4096 {
		cutoff := time.Now().Add(-4 * connectAttemptInterval)
		for k, t := range connectAttempt {
			if t.Before(cutoff) {
				delete(connectAttempt, k)
			}
		}
	}
	connectAttempt[dstIP] = time.Now()
	return true
}

// logUnprovenRoute announces, at most once per destination per 30s, that we
// are addressing a peer over a route with no recent decrypted inbound and are
// therefore relaying in parallel rather than trusting it.
//
// This exists because the silent version of this state is close to
// undiagnosable from the outside: the peer keeps appearing in the roster (it
// is gossiped by mutual neighbours, not by the dead route), ping reports 100%
// loss, and NOTHING is logged on either end — the sender is transmitting into
// a black hole and the receiver never sees a packet to complain about. One
// line here names the peer, the dead endpoint, and the fact that a relay is
// being tried.
var (
	unprovenRouteMu  sync.Mutex
	unprovenRouteLog = map[string]time.Time{}
)

// unprovenProbe rate-limits the relay fallback for a route that is
// established but not proven live.
//
// The fallback exists to REDISCOVER a working path, not to duplicate the
// traffic. Firing it on every packet multiplies a bulk transfer by the peer
// count — and that is self-reinforcing: the flood saturates the link, the
// saturation delays the very keepalives that would mark the route live again,
// so the route stays unproven and the flood continues. On a phone the result
// is a connection that works for a moment and then collapses, including on a
// LAN where nothing was wrong with the direct path in the first place.
//
// One probe per destination per second is enough: the relayed copy reaches the
// destination, its reply teaches us the working return route (ip_learning's
// failover rules let a dead direct route be replaced), and the next packet
// goes straight down it at full rate.
var (
	unprovenProbeMu sync.Mutex
	unprovenProbeAt = map[string]time.Time{}
)

const unprovenProbeInterval = time.Second

func shouldProbeUnprovenRoute(dstIP string) bool {
	unprovenProbeMu.Lock()
	defer unprovenProbeMu.Unlock()
	if t, ok := unprovenProbeAt[dstIP]; ok && time.Since(t) < unprovenProbeInterval {
		return false
	}
	if len(unprovenProbeAt) > 1024 {
		cutoff := time.Now().Add(-5 * time.Minute)
		for k, t := range unprovenProbeAt {
			if t.Before(cutoff) {
				delete(unprovenProbeAt, k)
			}
		}
	}
	unprovenProbeAt[dstIP] = time.Now()
	return true
}

func logUnprovenRoute(dstIP string, addr *net.UDPAddr) {
	unprovenRouteMu.Lock()
	if t, ok := unprovenRouteLog[dstIP]; ok && time.Since(t) < 30*time.Second {
		unprovenRouteMu.Unlock()
		return
	}
	unprovenRouteLog[dstIP] = time.Now()
	if len(unprovenRouteLog) > 1024 {
		cutoff := time.Now().Add(-5 * time.Minute)
		for k, t := range unprovenRouteLog {
			if t.Before(cutoff) {
				delete(unprovenRouteLog, k)
			}
		}
	}
	unprovenRouteMu.Unlock()
	log.Printf("[route] %s: no decrypted inbound from %s in %v — direct path unproven, relaying in parallel",
		dstIP, addr, routeLiveTimeout())
}

// currentPublicEndpoint returns our best-known public UDP endpoint (the STUN
// reflexive address), or "" if STUN hasn't succeeded yet.
func currentPublicEndpoint() string {
	mu.Lock()
	defer mu.Unlock()
	return lastPublicIP
}

// buildConnectFrame assembles a C/K signaling frame.
func buildConnectFrame(kind byte, dstIP, srcIP, srcEndpoint string) []byte {
	payload := dstIP + "|" + srcIP + "|" + srcEndpoint
	return append(append(append([]byte{}, ctlMagic...), kind), []byte(payload)...)
}

// sendControlToward emits a control frame that ORIGINATES here toward
// overlayIP: unicast if we have a direct session to it, otherwise broadcast
// to every established peer so whichever one can reach the destination
// relays it. Safe to broadcast because relays forward with
// forwardControlToward (unicast-only), so a frame is never re-broadcast.
//
// The unicast shortcut may only SUPPRESS the broadcast when the direct route
// is proven live (RouteIsLive), not merely established. A session whose
// return path has died still reports Established() for up to
// sessionStaleTimeout, and this function is how connect-request/ack signaling
// reaches a peer we cannot address directly — so trusting a dead route here
// is self-sealing: the punch signaling that would rebuild the path is itself
// unicast into the black hole, no relay ever sees it, and the two nodes stay
// mutually unreachable indefinitely while each still lists the other in its
// roster. Sending both ways costs one small frame per peer.
func sendControlToward(overlayIP string, frame []byte) {
	var direct *net.UDPAddr
	if a := ipLearning.Lookup(overlayIP); a != nil {
		if s := GlobalSessions.GetByAddr(a); s != nil && s.Established() {
			_ = sendPacket(GlobalConn, a, s, frame)
			if GlobalSessions.RouteIsLive(a) {
				return
			}
			// Established but unproven: fall through and ALSO relay-broadcast.
			direct = a
		}
	}
	for _, addr := range signalTargets() {
		if direct != nil && addr.String() == direct.String() {
			continue // already sent directly above
		}
		if s := GlobalSessions.GetByAddr(addr); s != nil && s.Established() {
			_ = sendPacket(GlobalConn, addr, s, frame)
		}
	}
}

// --- duplicate connect-signaling suppression -------------------------------
//
// sendControlToward BROADCASTS a connect frame to every established peer, and
// every one of those that holds a direct route to the target relays it on. The
// target therefore receives one copy per relay — routinely eight or more on a
// modest mesh — and, before this, ran the FULL punch for each copy:
//
//	13:08:02 punch-ack from 10.22.55.117 (candidates: ...); punching   x8
//
// Eight duplicates times ten candidates is eighty handshake goroutines for a
// single logical event, every fifteen seconds, per peer. It also poisons the
// per-address back-off, because the same endpoint is dialled eight times
// concurrently and seven of those lose the race and count as failures.
//
// The fan-out itself is deliberate and worth keeping — it is what makes the
// signalling survive a dead route. The duplicates just must not each trigger a
// punch. Key on the source AND the candidate list, so a peer that genuinely
// roams to new endpoints is never suppressed: its candidate list changes, so
// the key changes, and the new punch runs immediately.
var (
	connectSeenMu sync.Mutex
	connectSeen   = map[string]time.Time{}
)

const connectDedupWindow = 3 * time.Second

// shouldHandleConnect reports whether this connect frame is the first copy of
// its kind within the dedup window.
func shouldHandleConnect(kind byte, srcIP, cands string) bool {
	key := string(kind) + "|" + srcIP + "|" + cands
	now := time.Now()
	connectSeenMu.Lock()
	defer connectSeenMu.Unlock()
	if t, ok := connectSeen[key]; ok && now.Sub(t) < connectDedupWindow {
		return false
	}
	if len(connectSeen) > 512 {
		for k, t := range connectSeen {
			if now.Sub(t) > connectDedupWindow {
				delete(connectSeen, k)
			}
		}
	}
	connectSeen[key] = now
	return true
}

// gossipSignedRecords is the periodic refresh of everything admin-signed, plus
// our name. Peers are only sent what they may have missed (recordsync.go).
func gossipSignedRecords(targets peerAddrs) {
	gossipNameAndProvisions(targets)
	gossipRevocations(targets)
	gossipApprovals(targets)
	gossipNetConfig(targets)
	gossipPolicy(targets)
	gossipNodeConfigs(targets)
	gossipNetShares(targets)
	gossipZT(targets)
}

// forwardControlToward relays SOMEONE ELSE'S control frame one hop, and ONLY
// over a direct session to the destination. It never broadcasts: that would
// let two relays that both lack a direct route bounce the frame back and
// forth forever. If we don't have a direct session to overlayIP, we drop it
// — some other relay that does will carry it.
func forwardControlToward(overlayIP string, frame []byte) {
	if a := ipLearning.Lookup(overlayIP); a != nil {
		// Not to a phone whose session is on hold: nodes ask for a direct path
		// over and over in the background, and each one would wake it. User
		// traffic for it is still relayed.
		if s := GlobalSessions.GetByAddr(a); s != nil && s.Established() && !s.held() {
			_ = sendPacket(GlobalConn, a, s, frame)
		}
	}
}

var (
	lastPublicIP     string
	lastAnnounceTime time.Time
	mu               sync.Mutex
	tunIF            io.ReadWriteCloser
	// sessions / GlobalSessions / GlobalConn are populated in main() once
	// the real UDP listener exists. They start nil; callers that run
	// before main() finishes setup must not touch them.
	sessions       *SessionTable
	ipLearning     = NewIPLearningTable()
	GlobalSessions *SessionTable
	GlobalConn     *net.UDPConn
)

func clientConfigPath() string {
	if p := os.Getenv("CLIENT_CONFIG"); p != "" {
		return p
	}
	return "/config/client.yaml"
}

func loadConfig() (*ClientConfig, error) {
	p := clientConfigPath()
	// Post-quantum is ON by default (confidentiality AND handshake auth): absent
	// keys stay true; only an explicit `post_quantum: false` / `pq_auth: false`
	// (or POST_QUANTUM=0 / PQ_AUTH=0) disables them. yaml.v3 only overwrites keys
	// present in the file, so these defaults survive decode. NOTE: pq_auth changes
	// the handshake wire format — every node must run a build that has it (any
	// recent build does), so keep the whole fleet on the same version.
	cfg := ClientConfig{PostQuantum: true, PQAuth: true} // IPv6: nil = on (ipv6FromConfig)
	if b, err := readConfigFile(p); err == nil {
		if err := yaml.NewDecoder(bytes.NewReader(b)).Decode(&cfg); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	// A missing config file is OK: the client can be configured entirely from the
	// environment (e.g. Kubernetes Secrets). Below, env vars override the file.

	if env := os.Getenv("NETWORK_NAME"); env != "" {
		cfg.NetworkName = env
	}
	if env := os.Getenv("PSK"); env != "" {
		cfg.PSK = env
	}
	if env := os.Getenv("NODE_KEY_FILE"); env != "" {
		cfg.NodePrivateKey = env
	}
	if cfg.NodePrivateKey == "" {
		cfg.NodePrivateKey = "/state/node.key"
	}
	if env := os.Getenv("OVERLAY_CIDR"); env != "" {
		cfg.OverlayCIDR = env
	}
	// A whole join code (joincode.go) in one setting: join_code, or APGO_JOIN.
	// It fills in what the file and the environment leave out, and is refused
	// when it contradicts them: guessing which network was meant is worse.
	if env := strings.TrimSpace(os.Getenv("APGO_JOIN")); env != "" {
		cfg.JoinCode = env
	}
	if cfg.JoinCode != "" {
		jp, err := parseJoinCode(cfg.JoinCode)
		if err == nil {
			err = applyJoinPayload(&cfg, jp)
		}
		if err != nil {
			return nil, fmt.Errorf("join_code / APGO_JOIN: %w", err)
		}
	}
	if cfg.OverlayCIDR == "" {
		cfg.OverlayCIDR = defaultOverlayCIDR
		cfg.overlayCIDRDefaulted = true
	}
	// --- DHT + public relay environment overrides ---------------------------
	// Containers are configured by env, not by editing YAML inside an image,
	// so every knob added for the container deployment has one here.
	if v := strings.TrimSpace(os.Getenv("DHT")); v != "" {
		b := v == "1" || strings.EqualFold(v, "true") || strings.EqualFold(v, "yes")
		cfg.DHT = &b
	}
	if v := strings.TrimSpace(os.Getenv("DHT_PUBLIC_KEY")); v == "1" || strings.EqualFold(v, "true") {
		cfg.DHTPublicKey = true
	}
	if v := strings.TrimSpace(os.Getenv("USE_PUBLIC_RELAYS")); v != "" {
		b := v == "1" || strings.EqualFold(v, "true") || strings.EqualFold(v, "yes")
		cfg.UseRelays = &b
	}
	if v := strings.TrimSpace(os.Getenv("PUBLIC_RELAY")); v == "1" || strings.EqualFold(v, "true") {
		cfg.PublicRelay = true
	}
	if v := strings.TrimSpace(os.Getenv("PUBLIC_EXIT")); v != "" {
		cfg.PublicExit = v == "1" || strings.EqualFold(v, "true") || strings.EqualFold(v, "yes")
	}
	if v := strings.TrimSpace(os.Getenv("NAT_SPRAY")); v != "" {
		b := v == "1" || strings.EqualFold(v, "true") || strings.EqualFold(v, "yes")
		cfg.NATSpray = &b
	}
	if v := strings.TrimSpace(os.Getenv("PUBLIC_EXIT_MANUAL_NAT")); v != "" {
		cfg.PublicExitManualNAT = v == "1" || strings.EqualFold(v, "true") || strings.EqualFold(v, "yes")
	}
	if v := strings.TrimSpace(os.Getenv("USE_PUBLIC_EXITS")); v != "" {
		cfg.UsePublicExits = v == "1" || strings.EqualFold(v, "true") || strings.EqualFold(v, "yes")
	}
	for env, dst := range map[string]*string{
		"PUBLIC_EXIT_UP_LIMIT":         &cfg.PublicExitUpLimit,
		"PUBLIC_EXIT_DOWN_LIMIT":       &cfg.PublicExitDownLimit,
		"PUBLIC_EXIT_QUOTA":            &cfg.PublicExitQuota,
		"PUBLIC_EXIT_PER_CLIENT_LIMIT": &cfg.PublicExitPerClientLimit,
	} {
		if v := strings.TrimSpace(os.Getenv(env)); v != "" {
			*dst = v
		}
	}
	if v := strings.TrimSpace(os.Getenv("STATIC_PUBLIC_EXITS")); v != "" {
		cfg.StaticPublicExits = nil
		for _, ep := range strings.Split(v, ",") {
			if ep = strings.TrimSpace(ep); ep != "" {
				cfg.StaticPublicExits = append(cfg.StaticPublicExits, ep)
			}
		}
	}
	if v := strings.TrimSpace(os.Getenv("PUBLIC_EXIT_MAX_CLIENTS")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			cfg.PublicExitMaxClients = n
		}
	}
	if v := strings.TrimSpace(os.Getenv("RELAY_UP_LIMIT")); v != "" {
		cfg.RelayUpLimit = v
	}
	if v := strings.TrimSpace(os.Getenv("RELAY_DOWN_LIMIT")); v != "" {
		cfg.RelayDownLimit = v
	}
	if v := strings.TrimSpace(os.Getenv("RELAY_QUOTA")); v != "" {
		cfg.RelayQuota = v
	}
	if v := strings.TrimSpace(os.Getenv("RELAY_QUOTA_DAYS")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			cfg.RelayQuotaDays = n
		}
	}
	if v := strings.TrimSpace(os.Getenv("RELAY_MAX_CIRCUITS")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			cfg.RelayMaxCircuits = n
		}
	}
	if v := strings.TrimSpace(os.Getenv("RELAY_MAX_PER_IP")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			cfg.RelayMaxPerIP = n
		}
	}
	if v := strings.TrimSpace(os.Getenv("RELAY_PER_CIRCUIT_LIMIT")); v != "" {
		cfg.RelayPerCircuitLimit = v
	}
	if env := strings.TrimSpace(os.Getenv("STATIC_RELAYS")); env != "" {
		for _, s := range strings.Split(env, ",") {
			if s = strings.TrimSpace(s); s != "" {
				cfg.StaticRelays = append(cfg.StaticRelays, s)
			}
		}
	}
	if env := strings.TrimSpace(os.Getenv("RENDEZVOUS_SERVERS")); env != "" {
		for _, s := range strings.Split(env, ",") {
			if s = strings.TrimSpace(s); s != "" {
				cfg.RendezvousServers = append(cfg.RendezvousServers, s)
			}
		}
	}
	if a, err := splitRendezvousAuth(cfg.RendezvousUser, cfg.RendezvousPassword, cfg.RendezvousToken); err != nil {
		log.Printf("config: %v — ignoring the split rendezvous sign-in", err)
	} else if a != "" {
		cfg.RendezvousAuth = a
	}
	// Rendezvous credential. RENDEZVOUS_AUTH takes the combined form
	// ("user:pass" or a bare token); the split forms exist because Kubernetes
	// Secrets usually project each field separately.
	if env := strings.TrimSpace(os.Getenv("RENDEZVOUS_AUTH")); env != "" {
		cfg.RendezvousAuth = env
	}
	if env := strings.TrimSpace(os.Getenv("RENDEZVOUS_TOKEN")); env != "" {
		cfg.RendezvousAuth = env
	}
	if u := strings.TrimSpace(os.Getenv("RENDEZVOUS_USER")); u != "" {
		if p := os.Getenv("RENDEZVOUS_PASSWORD"); p != "" {
			cfg.RendezvousAuth = u + ":" + p
		}
	}
	// Discovery switches (discovery.go). Same 1/0 spelling as DHT.
	if v := strings.TrimSpace(os.Getenv("RENDEZVOUS_ENABLED")); v != "" {
		b := envTrue(v)
		cfg.RendezvousEnabled = &b
	}
	if v := strings.TrimSpace(os.Getenv("TRACKERS_ENABLED")); v != "" {
		b := envTrue(v)
		cfg.TrackersEnabled = &b
	}
	if env := strings.TrimSpace(os.Getenv("EXTRA_CANDIDATES")); env != "" {
		cfg.ExtraCandidates = nil
		for _, c := range strings.Split(env, ",") {
			if c = strings.TrimSpace(c); c != "" {
				cfg.ExtraCandidates = append(cfg.ExtraCandidates, c)
			}
		}
	}
	if env := os.Getenv("ADVERTISE_PORT"); env != "" {
		if n, err := strconv.Atoi(env); err == nil && n > 0 && n < 65536 {
			cfg.AdvertisePort = n
		}
	}
	switch strings.ToLower(os.Getenv("PORT_PREDICTION")) {
	case "1", "true", "yes", "on":
		cfg.PortPrediction = true
	case "0", "false", "no", "off":
		cfg.PortPrediction = false
	}
	// SOCKS5 proxy. Env wins over the config file, matching every other
	// setting here, so a container can enable it without a rebuilt image.
	if v := strings.TrimSpace(os.Getenv("SOCKS5_LISTEN")); v != "" {
		cfg.Socks5Listen = v
	}
	if v := os.Getenv("SOCKS5_USER"); v != "" {
		cfg.Socks5User = v
	}
	if v := os.Getenv("SOCKS5_PASS"); v != "" {
		cfg.Socks5Pass = v
	}
	switch strings.ToLower(os.Getenv("SOCKS5_OVERLAY_ONLY")) {
	case "1", "true", "yes", "on":
		cfg.Socks5OverlayOnly = true
	case "0", "false", "no", "off":
		cfg.Socks5OverlayOnly = false
	}
	switch strings.ToLower(os.Getenv("EXIT_NODE")) {
	case "1", "true", "yes", "on":
		cfg.ExitNode = true
	}
	switch strings.ToLower(os.Getenv("USE_EXIT")) {
	case "1", "true", "yes", "on":
		cfg.UseExit = true
	}
	if v := os.Getenv("VPN_ROUTES"); v != "" {
		cfg.VPNRoutes = envTruthy(v)
	}
	// EXIT_PEER pins one specific node as the outproxy (overlay IP, friendly
	// name, base64 public key, or key-fingerprint prefix). Blank = fastest.
	if env := strings.TrimSpace(os.Getenv("EXIT_PEER")); env != "" {
		cfg.ExitPeer = env
	}
	if env := os.Getenv("KEEPALIVE_SECONDS"); env != "" {
		if n, err := strconv.Atoi(env); err == nil && n > 0 {
			cfg.KeepaliveSeconds = n
		}
	}
	// OVERLAY_ADDRESS pins this node's overlay IP (static assignment),
	// overriding both tun.address_cidr and the key-derived auto IP.
	// Accepts "10.22.55.2" or "10.22.55.2/24"; a bare IP inherits the
	// subnet mask from overlay_cidr.
	if env := os.Getenv("OVERLAY_ADDRESS"); env != "" {
		cfg.Tun.AddressCIDR = env
	}
	if cfg.Compression {
		compressionCfg.Enabled = true
		log.Println("[config] compression enabled")
	} else {
		compressionCfg.Enabled = false
		log.Println("[config] compression disabled")
	}
	if cfg.MinAnnounceIntervalSeconds == 0 {
		cfg.MinAnnounceIntervalSeconds = 900
	}
	if cfg.TrackerMode == "" {
		cfg.TrackerMode = "bootstrap"
	}
	if cfg.TrackerMode != "bootstrap" && cfg.TrackerMode != "passive" {
		return nil, fmt.Errorf("tracker_mode must be \"bootstrap\" or \"passive\", got %q", cfg.TrackerMode)
	}
	if err := applyCipher(cfg.Cipher); err != nil {
		return nil, err
	}
	// NAT keepalive cadence: default 25s, clamped 5..120. A healthy session
	// receives the peer's keepalive every interval, so anything quiet for ~3
	// intervals is a dead path — that drives sessionStaleTimeout below.
	//
	// 20s instead of 10s: every keepalive a desktop/server sends also WAKES
	// the radio of every phone peer it has a session with, so mobile battery
	// is only as good as the chattiest node on the mesh. But stay BELOW 25s —
	// the sessions that matter here include ones to phones on carrier NAT,
	// which commonly expires UDP mappings around 30s; a missed mapping costs
	// a full re-punch. Matches the mobile core's default. Override with
	// keepalive_seconds if your NAT is unusually tight or unusually generous.
	if cfg.KeepaliveSeconds == 0 {
		// REVERTED from 20s. Raising this was a battery change, but the
		// keepalive is not just a battery knob — it is the clock the whole
		// liveness system is derived from:
		//
		//   routeLiveTimeout   = 2x  -> how long a dead route keeps being used
		//   desyncQuietPeriod  = 1.5x -> how long a desynced session blackholes
		//   NAT mapping refresh      -> how often the path is actually held open
		//
		// Doubling it doubled every one of those, and consumer/carrier NAT
		// mappings routinely expire between 20s beacons. The measurable
		// battery wins this session came from the allocation-free packet path,
		// the gated LAN sweep, and moving directory gossip to a slow tick —
		// none of which trade away connection quality. This one did, so it
		// goes back.
		cfg.KeepaliveSeconds = 10
	}
	if cfg.KeepaliveSeconds < 5 {
		cfg.KeepaliveSeconds = 5
	}
	if cfg.KeepaliveSeconds > 120 {
		cfg.KeepaliveSeconds = 120
	}
	gKeepaliveInterval = time.Duration(cfg.KeepaliveSeconds) * time.Second
	sessionStaleTimeout = 3*gKeepaliveInterval + 15*time.Second
	// Passive nodes poll trackers more aggressively because they are seekers,
	// not announcers. If the operator left the default 900s, drop it to 30s so
	// bootstrap peers are found quickly after startup or reconnect.
	if cfg.TrackerMode == "passive" && cfg.MinAnnounceIntervalSeconds >= 900 {
		cfg.MinAnnounceIntervalSeconds = 30
	}
	return &cfg, nil
}

// applyCipher selects the transport AEAD ("" = the default).
func applyCipher(name string) error {
	switch name {
	case "", "chacha", "chacha20poly1305":
		noiseCipher = noise.CipherChaChaPoly
		gCipherName = "chacha"
	case "aesgcm", "aes-gcm", "aes":
		noiseCipher = noise.CipherAESGCM
		gCipherName = "aesgcm"
		log.Println("[config] cipher=AES-GCM (hardware accelerated on x86)")
	default:
		return fmt.Errorf("cipher must be \"chacha\" or \"aesgcm\", got %q", name)
	}
	return nil
}

// deriveOverlayIP deterministically maps a node's public key to an address
// inside the overlay subnet. Every node runs the same computation on its
// own key, so no coordination, DHCP, or per-node config is required: bring
// a new machine up with the same network_name/PSK/overlay_cidr and it picks
// its own stable IP (e.g. 10.22.55.213/24). Network and broadcast addresses
// are never produced. With a /24 (253 usable hosts) the birthday-collision
// odds stay negligible for small fleets; if two nodes ever do collide, pin
// one of them with an explicit tun.address_cidr.
func deriveOverlayIP(cidr string, pub [32]byte) (string, error) {
	return deriveOverlayIPSalted(cidr, pub, 0)
}

// deriveOverlayIPSalted is deriveOverlayIP with a hop counter mixed into the
// hash. Salt 0 produces the classic (unchanged) derivation; salts 1..n give a
// deterministic sequence of alternative addresses used to self-heal when two
// nodes' derived IPs collide (see handleAddrConflict).
func deriveOverlayIPSalted(cidr string, pub [32]byte, salt int) (string, error) {
	_, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return "", fmt.Errorf("overlay_cidr: %w", err)
	}
	ip4 := ipnet.IP.To4()
	if ip4 == nil {
		return "", errors.New("overlay_cidr must be IPv4")
	}
	ones, bits := ipnet.Mask.Size()
	if bits != 32 || ones > 30 {
		return "", errors.New("overlay_cidr mask must be /30 or wider")
	}
	hostBits := uint(32 - ones)
	usable := (uint32(1) << hostBits) - 2 // exclude network + broadcast

	seed := append([]byte("OVLY-ip-v1:"), pub[:]...)
	if salt > 0 {
		seed = append(seed, []byte(fmt.Sprintf("|hop%d", salt))...)
	}
	h := sha256.Sum256(seed)
	hostNum := binary.BigEndian.Uint32(h[:4])%usable + 1 // 1 .. usable

	base := binary.BigEndian.Uint32(ip4)
	out := make(net.IP, 4)
	binary.BigEndian.PutUint32(out, base|hostNum)
	return fmt.Sprintf("%s/%d", out.String(), ones), nil
}

// --- overlay-IP conflict self-healing --------------------------------------

// addrAutoDerived marks that this node's overlay IP was auto-derived from its
// key (not pinned via config/env or assigned by an admin), so it is safe to
// hop to a different derived address when a collision is detected.
var (
	addrAutoDerived bool
	addrConflictMu  sync.Mutex
	addrHopSalt     int
	lastAddrHop     time.Time
)

// handleAddrConflict fires when a peer claims OUR overlay IP. Auto-derived
// addresses self-heal: hop deterministically to the next free derived address
// and re-announce, live (the other collider, if it also auto-derived and runs
// this build, hops to its own new address — both sides converge). Pinned or
// admin-assigned addresses never hop; that conflict is the operator's call.
func handleAddrConflict(raddr *net.UDPAddr, ip string) {
	// Record the claim against the claimant's KEY (not just its endpoint) and
	// route the decision through the common resolver, so the same yield rules
	// apply here as to a claim learned from roster or provision gossip: an
	// approved or admin-provisioned incumbent keeps the address, and the node
	// that moves records the change for its own UI. Only when we cannot
	// identify the claimant do we fall back to the endpoint-only handling.
	if GlobalSessions != nil {
		if s := GlobalSessions.GetByAddr(raddr); s != nil && s.Established() {
			setPeerOverlayIP(s.peerStatic, ip)
			resolveOverlayIPCollision("announce")
			return
		}
	}
	if !addrAutoDerived {
		log.Printf("[WARN] OVERLAY IP CONFLICT: peer %s claims OUR address %s! "+
			"Two nodes were assigned the same IP — fix one assignment (admin "+
			"panel, OVERLAY_ADDRESS, or tun.address_cidr).", raddr, ip)
		return
	}
	addrConflictMu.Lock()
	defer addrConflictMu.Unlock()
	if time.Since(lastAddrHop) < 30*time.Second {
		return // hop already in flight — let the mesh converge first
	}
	for i := 0; i < 8; i++ {
		addrHopSalt++
		cand, err := deriveOverlayIPSalted(overlayCIDR, gKP.pub, addrHopSalt)
		if err != nil {
			break
		}
		candIP := stripMask(cand)
		if candIP == myOverlayIP() || ipLearning.Lookup(candIP) != nil {
			continue // that one's taken too — keep hopping
		}
		lastAddrHop = time.Now()
		log.Printf("[conflict] overlay IP %s is also claimed by %s — self-healing: "+
			"hopping to %s (pin an IP via the admin panel to make this permanent)",
			ip, raddr, cand)
		applyAddressLive(cand)
		return
	}
	log.Printf("[WARN] OVERLAY IP CONFLICT: peer %s claims OUR address %s and no free "+
		"derived alternative was found — pin one node's IP via OVERLAY_ADDRESS.", raddr, ip)
}

// applyAddressLive re-addresses the overlay interface in place to a new
// admin-assigned CIDR, updates this node's overlay IP, clears the pending flag,
// and re-announces so peers relearn the mapping. Runs entirely in-process with
// the privileges the client already holds — no restart or prompt.
func applyAddressLive(newCIDR string) bool {
	oldIP := myOverlayIP()
	if err := reAddressTUN(oldIP, newCIDR); err != nil {
		log.Printf("[provision] live re-address to %s failed: %v (applies on next restart)", newCIDR, err)
		return false
	}
	if ip, _, err := net.ParseCIDR(newCIDR); err == nil && ip.To4() != nil {
		setMyOverlayIP(ip.To4().String())
	}
	pendingAddrMu.Lock()
	pendingAddress = ""
	pendingAddrMu.Unlock()
	log.Printf("[provision] overlay address changed %s -> %s (applied live)", oldIP, myOverlayIP())
	if GlobalSessions != nil && GlobalConn != nil {
		frame := buildAddrAnnounce()
		for _, addr := range GlobalSessions.EstablishedAddrs() {
			if s := GlobalSessions.GetByAddr(addr); s != nil && s.Established() {
				_ = sendPacket(GlobalConn, addr, s, frame)
			}
		}
	}
	return true
}

func deriveInfoHash(networkName string) []byte {
	h := sha1.Sum([]byte(networkName))
	out := make([]byte, 20)
	copy(out, h[:])
	return out
}

// buildPeerID returns a unique peer ID in the format "-OVLY01-<hex>".
// BitTorrent peer IDs MUST be exactly 20 bytes: 8-byte prefix + 6 random
// bytes → 12 hex chars. (The old 32-char ID was silently truncated on the
// UDP tracker path and rejected outright by strict HTTP trackers.)
func buildPeerID() string {
	prefix := "-OVLY01-"
	b := make([]byte, 6)
	_, err := io.ReadFull(crand.Reader, b)
	if err != nil {
		panic("crypto/rand failure")
	}
	return prefix + hex.EncodeToString(b)
}

// stunMagicCookie is the constant value at bytes [4..7] of every STUN
// message (RFC 5389 §6). The data-socket read loop uses this to recognize
// STUN responses arriving on the overlay UDP socket and route them away
// from the overlay handshake path.
var stunMagicCookie = [4]byte{0x21, 0x12, 0xA4, 0x42}

// stunPending holds the single in-flight STUN binding request, if any.
// The data-socket read loop checks this on every non-overlay packet; if
// the packet is a STUN response with a matching transaction id, it is
// handed to the callback. STUN queries are infrequent (~once per announce
// cycle), so one in-flight slot is plenty.
var (
	stunPendingMu sync.Mutex
	stunPendingCb func(reflexive string)
	stunPendingTx [12]byte
	// stunQueryMu serialises whole queries (see stunQueryOnSocket). Distinct
	// from stunPendingMu, which only guards the callback slot itself and must
	// stay free while a query is in flight so dispatchSTUN can deliver.
	stunQueryMu sync.Mutex
)

// dispatchSTUN parses a candidate STUN binding-response message and, if the
// transaction id matches our outstanding query, calls the registered
// callback with the reflexive endpoint (e.g. "1.2.3.4:51820"). Returns
// true if the packet was a STUN message (even if it didn't match or was an
// error response); the caller should NOT then try to process it as overlay
// traffic.
func dispatchSTUN(pkt []byte) bool {
	if len(pkt) < 20 {
		return false
	}
	// Verify the STUN magic cookie. Without this we cannot be sure it's
	// STUN at all — random UDP traffic could happen to start with any byte.
	if pkt[4] != stunMagicCookie[0] || pkt[5] != stunMagicCookie[1] ||
		pkt[6] != stunMagicCookie[2] || pkt[7] != stunMagicCookie[3] {
		return false
	}
	// Only "binding success response" (type 0x0101) is interesting. Drop
	// indications and error responses on the floor.
	msgType := binary.BigEndian.Uint16(pkt[0:2])
	if msgType != 0x0101 {
		return true
	}
	stunPendingMu.Lock()
	cb := stunPendingCb
	wantTx := stunPendingTx
	stunPendingMu.Unlock()
	if cb == nil {
		return true
	}
	// Transaction id must match.
	for i := 0; i < 12; i++ {
		if pkt[8+i] != wantTx[i] {
			return true
		}
	}
	// Walk attributes looking for XOR-MAPPED-ADDRESS (0x0020) or, as a
	// last resort, the legacy MAPPED-ADDRESS (0x0001).
	attrs := pkt[20:]
	for len(attrs) >= 4 {
		atyp := binary.BigEndian.Uint16(attrs[0:2])
		alen := int(binary.BigEndian.Uint16(attrs[2:4]))
		if 4+alen > len(attrs) {
			break
		}
		val := attrs[4 : 4+alen]
		padded := 4 + alen
		if padded%4 != 0 {
			padded += 4 - (padded % 4)
		}
		if atyp == 0x0020 && len(val) >= 8 && val[1] == 0x01 {
			// XOR-MAPPED-ADDRESS, IPv4 family. Port is XORed with the
			// first 2 bytes of the magic cookie; address is XORed with
			// the full cookie.
			xorPort := binary.BigEndian.Uint16(val[2:4])
			port := xorPort ^ binary.BigEndian.Uint16(stunMagicCookie[0:2])
			ip := make([]byte, 4)
			for i := 0; i < 4; i++ {
				ip[i] = val[4+i] ^ stunMagicCookie[i]
			}
			cb(fmt.Sprintf("%d.%d.%d.%d:%d", ip[0], ip[1], ip[2], ip[3], port))
			return true
		}
		if atyp == 0x0001 && len(val) >= 8 && val[1] == 0x01 {
			// Legacy MAPPED-ADDRESS, IPv4 family. No XOR.
			port := binary.BigEndian.Uint16(val[2:4])
			cb(fmt.Sprintf("%d.%d.%d.%d:%d", val[4], val[5], val[6], val[7], port))
			return true
		}
		if padded >= len(attrs) {
			break
		}
		attrs = attrs[padded:]
	}
	return true
}

// stunQueryOnSocket sends a STUN binding request from conn to stunServer
// and waits up to timeout for the response. The response is delivered via
// the dispatchSTUN path called by the main UDP read loop.
//
// CRITICAL: this MUST run on the same socket the overlay uses for data,
// otherwise the reflexive endpoint we discover belongs to a different NAT
// mapping than the one peers will hit when they try to reach us. That was
// the latent bug in the old fetchPublicEndpoint: it dialed a fresh
// ephemeral UDP socket, so STUN's reported port was useless for inbound
// peer traffic.
func stunQueryOnSocket(conn *net.UDPConn, stunServer string, timeout time.Duration) (string, error) {
	// One query at a time. There is a SINGLE pending-callback slot (dispatchSTUN
	// matches one transaction id), so two overlapping queries mean the second
	// one's registration displaces the first and the first can only time out.
	// That was survivable while the announce loop was effectively the only
	// caller; now that NAT probing also runs periodically on every node, the
	// two would collide on a regular cadence and each collision costs a real
	// STUN timeout — and a missed public endpoint on the announce path.
	// Serialising costs nothing: these are infrequent and short.
	stunQueryMu.Lock()
	defer stunQueryMu.Unlock()

	addr := stunServer
	if strings.HasPrefix(addr, "stun:") {
		addr = addr[5:]
	}
	raddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return "", err
	}

	var txid [12]byte
	if _, err := io.ReadFull(crand.Reader, txid[:]); err != nil {
		return "", err
	}

	// 20-byte STUN binding request header. No attributes.
	req := make([]byte, 20)
	binary.BigEndian.PutUint16(req[0:2], 0x0001) // Binding Request
	binary.BigEndian.PutUint16(req[2:4], 0)      // Attributes length
	copy(req[4:8], stunMagicCookie[:])
	copy(req[8:20], txid[:])

	resultCh := make(chan string, 1)
	stunPendingMu.Lock()
	stunPendingCb = func(reflexive string) {
		select {
		case resultCh <- reflexive:
		default:
		}
	}
	stunPendingTx = txid
	stunPendingMu.Unlock()
	defer func() {
		// Only clear the slot if it is still OURS. Two STUN queries can be in
		// flight at once (the announce loop and the session-lost re-poll both
		// call fetchPublicEndpoint); unconditionally nil-ing the callback here
		// silently cancelled whichever query registered after us.
		stunPendingMu.Lock()
		if stunPendingTx == txid {
			stunPendingCb = nil
		}
		stunPendingMu.Unlock()
	}()

	if _, err := conn.WriteToUDP(req, raddr); err != nil {
		return "", err
	}

	select {
	case reflexive := <-resultCh:
		noteOwnPublicEndpoint(reflexive)
		return reflexive, nil
	case <-time.After(timeout):
		return "", fmt.Errorf("stun timeout to %s", stunServer)
	}
}

// fetchPublicEndpoint discovers our externally-visible UDP endpoint by
// trying each configured STUN server in turn until one answers. Runs on
// the supplied overlay socket so the reflexive endpoint matches the NAT
// mapping peers will actually hit.
func fetchPublicEndpoint(conn *net.UDPConn, stunServers []string, timeout time.Duration) (string, error) {
	if len(stunServers) == 0 {
		return "", errors.New("no STUN servers configured")
	}
	perServer := timeout / time.Duration(len(stunServers))
	if perServer < 2*time.Second {
		perServer = 2 * time.Second
	}
	for _, s := range stunServers {
		ep, err := stunQueryOnSocket(conn, s, perServer)
		if err == nil && ep != "" {
			return ep, nil
		}
	}
	return "", errors.New("no STUN reflexive address")
}

// natMapping captures how this node's NAT allocates external ports, learned
// by querying several STUN servers on the SAME socket and comparing the
// external ports they each report.
//
//   - If every server reports the SAME external port, the NAT preserves the
//     port (full-cone / port-restricted / endpoint-independent). The single
//     STUN port is exactly what a peer should punch — no prediction needed.
//   - If the ports DIFFER, the NAT is symmetric: it hands out a new external
//     port per destination. The step between consecutive ports (often +1) is
//     the allocation stride, so the port it will open toward a NEW peer is
//     approximately lastPort + stride. We punch a spread around that guess.
type natMapping struct {
	ip        string // external IP (stable even on symmetric NATs)
	port      int    // most recently observed external port
	stride    int    // per-allocation port increment (0 = port-stable)
	symmetric bool
	// samples is how many STUN servers actually answered. Classification needs
	// at least TWO different servers: with one sample "all ports agree" is
	// vacuously true, and reporting that as a port-stable NAT is a lie that
	// hides the exact failure this struct exists to detect. Callers must treat
	// samples < 2 as UNKNOWN, not as port-stable.
	samples int
}

var (
	natMu   sync.Mutex
	natInfo natMapping
	// portPredictionOn is the EFFECTIVE state: forced on by config, or turned
	// on automatically once probing observes a symmetric NAT (see
	// startNATProbing). Behind a symmetric NAT prediction is not an optional
	// extra — it is the only thing that produces a punchable candidate — so
	// waiting for an operator to set a flag just means "everything is relayed"
	// with nothing in the log to say why.
	//
	// Atomic because the probe goroutine now flips it at runtime while the
	// connect-signaling path reads it on every candidate build.
	portPredictionOn atomic.Bool
	// portPredictionForced records the config/env setting, so the UI can tell
	// "operator asked for this" apart from "we detected a symmetric NAT".
	portPredictionForced atomic.Bool
)

// natTypeLabel is a short human classification of this node's NAT, for logs
// and the admin UI: "" (not probed yet), "unknown", "port-stable" or
// "symmetric". A node that shows "symmetric" cannot be hole-punched by another
// NATed peer using a single advertised endpoint — that pair falls back to
// relay — which is precisely the state that used to be invisible.
func natTypeLabel() string {
	natMu.Lock()
	m := natInfo
	natMu.Unlock()
	switch {
	case m.ip == "":
		return ""
	case m.samples < 2:
		return "unknown"
	case m.symmetric:
		return "symmetric"
	default:
		return "port-stable"
	}
}

// natSummary returns the machine-readable NAT state for /api/info.
func natSummary() map[string]any {
	natMu.Lock()
	m := natInfo
	natMu.Unlock()
	return map[string]any{
		"type":              natTypeLabel(),
		"external_ip":       m.ip,
		"external_port":     m.port,
		"stride":            m.stride,
		"stun_samples":      m.samples,
		"prediction_on":     portPredictionOn.Load(),
		"prediction_forced": portPredictionForced.Load(),
	}
}

// ipv6Enabled gates the dual-stack transport (bind ::, advertise/dial global
// IPv6). ON by default; set by config/env before the socket is opened.
var ipv6Enabled = true

// ipv6FromConfig resolves the IPv6 transport switch from the config key and the
// IPV6 env var. ON unless something explicitly disables it: an absent key, an
// empty env var or an unrecognised value all leave it on. The env var, when it
// is a recognised value, wins over the file.
func ipv6FromConfig(cfg *bool, env string) bool {
	on := cfg == nil || *cfg
	switch strings.ToLower(strings.TrimSpace(env)) {
	case "0", "false", "no", "off", "disabled":
		on = false
	case "1", "true", "yes", "on", "enabled":
		on = true
	}
	return on
}

// probeNAT queries up to 3 STUN servers on conn and infers the NAT mapping
// behaviour. Must run on the overlay socket so the observed mapping is the
// one peers will actually hit.
func probeNAT(conn *net.UDPConn, stunServers []string, timeout time.Duration) (natMapping, error) {
	if len(stunServers) == 0 {
		return natMapping{}, errors.New("no STUN servers configured")
	}
	perServer := timeout / 3
	if perServer < 2*time.Second {
		perServer = 2 * time.Second
	}
	var ports []int
	var ip string
	// Only count servers at DISTINCT addresses. A symmetric NAT is detected by
	// two different destinations producing two different external ports, so two
	// hostnames that resolve to the same anycast IP are one sample, not two —
	// counting them twice makes a symmetric NAT look port-stable.
	seenServer := map[string]bool{}
	for _, s := range stunServers {
		host := strings.TrimPrefix(s, "stun:")
		if ra, err := net.ResolveUDPAddr("udp", host); err == nil {
			if seenServer[ra.String()] {
				continue
			}
			seenServer[ra.String()] = true
		}
		ep, err := stunQueryOnSocket(conn, s, perServer)
		if err != nil || ep == "" {
			continue
		}
		host, portStr, err := net.SplitHostPort(ep)
		if err != nil {
			continue
		}
		p, err := strconv.Atoi(portStr)
		if err != nil {
			continue
		}
		ip = host
		ports = append(ports, p)
		if len(ports) >= 3 {
			break
		}
	}
	if len(ports) == 0 {
		return natMapping{}, errors.New("no STUN reflexive address")
	}
	m := natMapping{ip: ip, port: ports[len(ports)-1], samples: len(ports)}
	if len(ports) >= 2 {
		allSame := true
		for _, p := range ports[1:] {
			if p != ports[0] {
				allSame = false
				break
			}
		}
		if !allSame {
			m.symmetric = true
			// Average stride across the observed allocations. Round to at
			// least 1 so a symmetric NAT always yields a moving prediction.
			span := ports[len(ports)-1] - ports[0]
			m.stride = span / (len(ports) - 1)
			if m.stride == 0 {
				m.stride = 1
			}
			// Prediction is only honest when the allocation is ARITHMETIC.
			// Check every consecutive delta, not just the average: a NAT that
			// allocates randomly can still average out to a plausible-looking
			// stride. Observed in the wild behind a Kubernetes CNI masquerade,
			// which advertised ports 485 apart one cycle and 1 apart the next,
			// from a fresh random base each time — nine guesses per cycle,
			// every one of them wrong, on every peer in the mesh.
			//
			// stride 0 means "symmetric, but unpredictable": the NAT type is
			// still reported and logged, we simply stop pretending we can guess
			// the next port. Relay handles it, which is the honest outcome.
			uniform := true
			for i := 1; i+1 < len(ports); i++ {
				if ports[i+1]-ports[i] != ports[1]-ports[0] {
					uniform = false
					break
				}
			}
			if !uniform || m.stride > 64 || m.stride < -64 {
				m.stride = 0
			}
		}
	}
	return m, nil
}

// startNATProbing keeps natInfo fresh in the background so connect signaling
// always advertises current predictions. Runs on the overlay socket.
//
// This runs UNCONDITIONALLY — it is classification, not an optional feature.
// It used to be started only when port_prediction was configured on, which
// meant that on the two builds that can't set that flag (the desktop menu-bar
// app and the mobile app) a symmetric NAT was never probed, never logged and
// never shown. Moving onto a router with symmetric NAT therefore looked like
// "every peer is suddenly RELAYED" with an empty log and no way to tell why.
//
// Detection also ENABLES prediction by itself. Behind a symmetric NAT the
// single STUN endpoint we would otherwise advertise is valid only toward the
// STUN server, so a peer punching it always misses; predicted ports are the
// only candidates with any chance. The config flag stays as a way to force
// prediction on a NAT we classified as port-stable.
func startNATProbing(conn *net.UDPConn, stunServers []string) {
	var lastLabel string
	update := func() {
		m, err := probeNAT(conn, stunServers, 6*time.Second)
		if err != nil {
			return
		}
		natMu.Lock()
		natInfo = m
		natMu.Unlock()
		if m.symmetric && portPredictionOn.CompareAndSwap(false, true) {
			log.Printf("[nat] port prediction auto-enabled (symmetric NAT)")
		}
		// Log on CHANGE only: this ticks every 60s for the life of the
		// process, and two identical lines a minute apart taught nobody
		// anything while burying the lines that mattered.
		label := natTypeLabel()
		if label == lastLabel {
			return
		}
		lastLabel = label
		switch label {
		case "symmetric":
			log.Printf("[nat] SYMMETRIC NAT (ext %s, port ~%d, stride %d) — this router assigns a new external port per destination. "+
				"Peers behind their own NAT cannot hole-punch to us and will fall back to RELAY. "+
				"Fixes: forward UDP %d on the router, enable NAT-PMP/PCP on it, or enable IPv6.",
				m.ip, m.port, m.stride, myUDPPort)
		case "port-stable":
			log.Printf("[nat] port-stable NAT (ext %s:%d) — direct punch should work", m.ip, m.port)
		default:
			log.Printf("[nat] NAT type unknown: only %d STUN server(s) answered — need 2 at different addresses to classify", m.samples)
		}
	}
	// The first probe runs in the BACKGROUND. It costs a DNS resolve plus a
	// STUN round-trip per server — several seconds if the network is still
	// settling, which it usually is at this point in startup — and nothing
	// downstream needs the answer. Running it inline held up LAN discovery,
	// the first tracker announce and the peer-connect loop behind it, which
	// looked from the outside like a client that simply never came up.
	go func() {
		// Let startup finish first: the initial fetchPublicEndpoint, the first
		// tracker announce and LAN discovery all want the socket and the
		// resolver right now, and the NAT classification is not urgent.
		time.Sleep(5 * time.Second)
		update()
		ticker := time.NewTicker(60 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
			case <-natReprobe: // Refresh routes: classify now, not in a minute
			}
			update()
		}
	}()
}

// myConnectCandidates returns the comma-separated list of public endpoint
// candidates a peer should punch to reach us. For a port-stable NAT this is
// a single endpoint; for a symmetric NAT it's a spread of predicted ports
// around the next expected allocation. Falls back to the plain STUN
// reflexive endpoint if NAT probing hasn't produced anything yet.
// myUDPPort is our actual UDP listen port (no NAT translation on IPv6), used
// to build directly-dialable IPv6 candidates.
var myUDPPort int

// advertisePort is the configured known-good inbound port (0 = use STUN's).
var advertisePort int

// extraCandidates are operator-supplied endpoints we cannot observe ourselves.
var extraCandidates []string

// hasGlobalIPv6 reports whether this host currently has any global IPv6
// address (cached briefly — it's called on every connect attempt). Used to
// skip punching v6 candidates that can only fail with "no route to host".
var (
	v6CheckMu   sync.Mutex
	v6CheckAt   time.Time
	v6CheckHave bool
)

func hasGlobalIPv6() bool {
	v6CheckMu.Lock()
	defer v6CheckMu.Unlock()
	if time.Since(v6CheckAt) < 30*time.Second {
		return v6CheckHave
	}
	v6CheckAt = time.Now()
	v6CheckHave = len(globalIPv6Endpoints(1)) > 0
	return v6CheckHave
}

// Candidate budget, PER TIER rather than one global cap.
//
// A single overall limit looks tidy and is quietly dangerous: a multi-homed
// host (Wi-Fi + Ethernet + an iPhone-USB link + a VM bridge) can produce eight
// or more LAN addresses, and with one shared budget those fill the list and
// starve the PUBLIC endpoint — leaving a node advertising nothing an internet
// peer could ever dial. Budget each tier separately so no tier can crowd out
// another, and never cap the public endpoint at all.
const (
	maxLANCandidates = 3 // enough for Wi-Fi + Ethernet + one more
	// maxV6Candidates was 2, which is not enough on the machines that most
	// need IPv6. A host with two NICs up (Ethernet + Wi-Fi) gets a SLAAC
	// address and a privacy/temporary address on each, so the two slots could
	// be filled entirely by addresses on the interface that does not carry the
	// default route — advertising two dead endpoints and none of the working
	// ones. Four covers both interfaces; the cost of a spare is one handshake
	// that fails fast, against the benefit of a NAT-free path.
	maxV6Candidates = 4
	// predictedPortSpread is how many symmetric-NAT port guesses to advertise.
	// Was 8; that wide a spread buys very little hit rate and costs every peer
	// a burst of doomed handshakes.
	predictedPortSpread = 4
)

func myConnectCandidates() string {
	natMu.Lock()
	m := natInfo
	natMu.Unlock()

	var cands []string
	// addN appends up to n entries from one tier. The public endpoint uses
	// addAlways, so it can never be squeezed out by a chatty tier above it.
	tier := 0
	addN := func(s string, n int) {
		if tier < n {
			tier++
			cands = append(cands, s)
		}
	}
	addAlways := func(s string) { cands = append(cands, s) }

	// ORDER MATTERS, and it is deliberately cheapest-and-most-likely first.
	//
	// A peer punches this list; every entry it tries that cannot work is dead
	// weight. The pathological case is two devices on the SAME Wi-Fi behind a
	// symmetric NAT: port prediction fills the list with predicted ports on our
	// PUBLIC ip — which is also the peer's own public ip — so every one of them
	// trips the peer's same-site hairpin guard, which returns early for a
	// minute and then backs off exponentially. Putting the LAN address first
	// means the one candidate that can actually work is tried immediately
	// instead of queued behind nine that cannot.

	// 1. LAN: directly-attached addresses. No NAT, no traversal, lowest latency.
	//
	// The test is "on a network we are attached to", NOT IsPrivate(): Go's
	// IsPrivate covers only RFC1918, so on the two LAN styles fibre ISPs
	// actually ship — RFC6598 carrier space (100.64/10) and public addressing —
	// every LAN address was silently dropped and this path went dead.
	// 0. Operator-supplied endpoints we cannot observe ourselves (see
	// ExtraCandidates). First, because they are known-good by construction.
	// Operator-supplied endpoints FIRST — known-good by construction.
	//
	// This ordering is deliberate and was restored after an experiment:
	// overlay-subnet candidates (a Kubernetes pod advertising its node's
	// overlay address) were briefly demoted to the end of the list on the
	// theory that a mesh-nested path should be a last resort. Peers punch
	// every candidate in parallel with no cap, so the demotion bought
	// nothing measurable — and it was an unproven change to the exact path
	// that gives a pod its only direct session. Not worth the risk.
	for _, c := range extraCandidates {
		if c = strings.TrimSpace(c); c != "" && isPunchableAddr(c) {
			addAlways(c)
		}
	}

	if myUDPPort > 0 {
		for _, n := range localIPv4Nets() {
			ip4 := n.IP.To4()
			if ip4 == nil || !ip4.IsGlobalUnicast() || ip4.IsLinkLocalUnicast() {
				continue
			}
			addN(fmt.Sprintf("%s:%d", ip4, myUDPPort), maxLANCandidates)
		}
	}

	// 2. IPv6: no NAT anywhere on the path, so a v6-capable peer reaches us
	// directly at an address this host actually owns.
	//
	// Promoted ahead of every IPv4 form below (it used to sit after the
	// configured inbound port). A peer punches this list in order, and every
	// IPv4 entry depends on a NAT mapping that some router owns and can drop,
	// renumber or reassign at any time; the v6 entry depends on nothing. When
	// both work, the one that keeps working should be tried first — otherwise
	// the v4 path wins the race, ip_learning makes it sticky, and the v6
	// address is never used at all.
	if myUDPPort > 0 {
		tier = 0
		for _, ep := range globalIPv6Endpoints(myUDPPort) {
			addN(ep, maxV6Candidates)
		}
	}

	// 3. A configured, known-good inbound port (Kubernetes hostPort, manual
	// port-forward). This beats the STUN-observed endpoint because it was set
	// up deliberately and does not change per destination — which is exactly
	// what a masquerading CNI or a symmetric NAT breaks about the observed one.
	if advertisePort > 0 {
		if host := publicIPOnly(); host != "" {
			addAlways(net.JoinHostPort(host, strconv.Itoa(advertisePort)))
		}
	}

	// 4. A router-granted (NAT-PMP/PCP) pinhole — a real, stable inbound port.
	if me := getMappedEndpoint(); me != "" {
		addAlways(me)
	}

	// 5. The observed public endpoint.
	if m.ip == "" {
		if ep := currentPublicEndpoint(); ep != "" {
			addAlways(ep)
		}
	} else {
		addAlways(fmt.Sprintf("%s:%d", m.ip, m.port))
	}

	// 6. Our public IP paired with our OWN LISTEN PORT.
	//
	// STUN can only ever report the port our NAT chose for the packet we sent
	// TO STUN. That is the right answer behind a plain home router and the
	// wrong answer whenever the real inbound path was configured rather than
	// negotiated — a forwarded port, a DMZ host, or a Kubernetes hostPort.
	//
	// In all three of those cases inbound traffic to <public ip>:<listen port>
	// is delivered to us untouched, and because conntrack reverses the mapping
	// our replies leave from that same port. The path works in both directions
	// and is completely stable. It was simply never advertised, so no peer ever
	// tried it — which is how a node with a perfectly good forwarded port sits
	// on relay forever, and why a CNI-masqueraded pod looks unreachable despite
	// having a hostPort that works.
	//
	// Cost when there is no such path: one extra candidate that fails its
	// handshake and backs off, exactly like a wrong predicted port — except
	// this one is a real configured endpoint rather than a guess, so it is
	// tried BEFORE the predictions.
	if m.ip != "" && myUDPPort > 0 && m.port != myUDPPort {
		addAlways(fmt.Sprintf("%s:%d", m.ip, myUDPPort))
	}

	// 7. LAST: predicted ports for a symmetric NAT. These are guesses — most
	// are wrong by construction — so they go behind everything that is known
	// to be real. The spread is deliberately small: a wide spray buys very
	// little extra hit rate and costs every peer a burst of doomed handshakes.
	if m.ip != "" && portPredictionOn.Load() && m.symmetric && m.stride != 0 {
		for k := 1; k <= predictedPortSpread; k++ {
			p := m.port + k*m.stride
			if p > 0 && p < 65536 {
				addAlways(fmt.Sprintf("%s:%d", m.ip, p))
			}
		}
	}
	// 8. Our NAT class, so the peer can tell a punchable pairing from an
	// impossible one BEFORE spending minutes discovering it (relaypolicy.go).
	// This is a token, not an endpoint: every existing build runs each
	// candidate through isPunchableAddr, whose SplitHostPort rejects it, so
	// older peers skip it silently and behave exactly as they did before.
	if tok := natTokenFor(m); tok != "" {
		addAlways(tok)
	}

	return strings.Join(cands, ",")
}

// punchCandidates fires a handshake attempt at each comma-separated
// candidate endpoint. On a symmetric peer only one will match the real
// mapping; the rest fail quickly and back off. Invalid entries are skipped.
// Unlike tracker peer lists (isValidPeer), candidates from a relayed connect
// frame legitimately include PRIVATE addresses — that's the same-LAN direct
// path. A stale/foreign private address just fails its handshake and backs
// off, so accepting them is safe (the Noise handshake authenticates peers,
// not the transport address).
// peerOverlayIP is the peer's overlay address, used to key the per-peer relay
// policy (relaypolicy.go). Pass "" from call sites that genuinely do not know
// it; the policy then simply never suppresses a punch.
func punchCandidates(peerOverlayIP, candidateList string, kp keypair, psk []byte) {
	// NAT-PAIRING CHECK, BEFORE ANY HANDSHAKE IS SPENT.
	//
	// A symmetric NAT on one side and a symmetric or port-restricted NAT on
	// the other cannot be punched from either end: each side would have to
	// address a mapping that the other's NAT has already moved. Recognising
	// that from the candidate exchange turns four hours of "no handshake
	// reply" into one relayed session that works immediately.
	//
	// This suppresses the DIRECT punch only. The relay path still forms, and
	// relayUpgradeProbe keeps testing for a direct path in the background, so
	// a phone that joins Wi-Fi is promoted within the minute.
	punchDirect := true
	if peerOverlayIP != "" {
		rememberCandidates(peerOverlayIP, candidateList)
		punchDirect = noteConnectCandidates(peerOverlayIP, candidateList)
		if !punchDirect && !shouldProbeDirect(peerOverlayIP) {
			return
		}
	}

	// IS THIS PEER AT OUR SITE? If any candidate it advertises carries our
	// OWN public IP, we sit behind the same NAT, and its private addresses
	// may well be routable from here — real sites routinely span several
	// subnets or VLANs (192.168.20.x and 192.168.30.x behind one address).
	//
	// If it is NOT same-site, its private candidates are unreachable BY
	// DEFINITION: we are not on that LAN and never will be. Dialing them
	// anyway was not merely wasted effort — addKnownPeer below makes every
	// candidate PERMANENT, so holePunchRetryLoop re-dialed each dead address
	// every 10s forever (backoff caps at 60s). One peer advertising four
	// foreign LAN addresses therefore bought a periodic burst of Noise
	// handshakes — an X25519 keygen and DH apiece, with retransmits — for
	// the life of the process. On a phone that is a radio wake and a CPU
	// spike every few seconds, which is felt as a connection that is fast
	// and then jittery. handlePeerExchange has always applied this rule; the
	// punch path simply never did.
	sameSite := false
	if selfPub := currentPublicEndpoint(); selfPub != "" {
		if selfIP, _, err := net.SplitHostPort(selfPub); err == nil && selfIP != "" {
			for _, c := range strings.Split(candidateList, ",") {
				if h, _, err := net.SplitHostPort(strings.TrimSpace(c)); err == nil && h == selfIP {
					sameSite = true
					break
				}
			}
		}
	}
	for _, c := range strings.Split(candidateList, ",") {
		c = strings.TrimSpace(c)
		if c == "" || !isPunchableAddr(c) {
			continue
		}
		addr, _ := net.ResolveUDPAddr("udp", c)
		if addr == nil {
			continue
		}
		if !punchCandidateDialable(c, addr, sameSite) {
			continue
		}
		addKnownPeer(c)
		// The peer is punching back right now: a backoff from earlier,
		// uncoordinated failures must not swallow this attempt (LiftBackoff).
		GlobalSessions.LiftBackoff(addr)
		go connectToPeer(c, kp, psk)
	}
}

// punchCandidateDialable reports whether a punch candidate could possibly be
// reached from this host: public endpoints always, private ones only when they
// are on a subnet we are attached to, or when the peer shares our public IP.
func punchCandidateDialable(c string, addr *net.UDPAddr, sameSite bool) bool {
	return isValidPeer(c) || isAttachedLANAddr(addr) || sameSite
}

// NOTE ON A FILTER THAT USED TO BE HERE
//
// This function once dropped any private candidate that was not on one of our
// directly-attached subnets, to stop peers wasting handshakes on addresses like
// a Kubernetes pod IP (10.42.x.y) that exist only inside someone else's cluster.
// The reasoning was wrong, and the bug it caused is worth remembering.
//
// "Private and not on my subnet" does NOT mean unreachable. A pod reaches the
// node's LAN through its node's gateway; a host on a VPN reaches the far side;
// an office machine reaches a second subnet through a router. The case that
// broke: an APGO pod scheduled onto a node on the SAME LAN as a laptop. The
// working path was pod -> laptop, egressing via the node and SNAT'd to the
// node's LAN address — a genuine direct connection. The laptop's candidate
// (192.168.30.60) is private and is not on the pod's 10.42.1.0/24, so the filter
// discarded it and the pair fell back to relay. The one path that worked was
// the one thrown away.
//
// The asymmetry matters: trying an unreachable candidate costs one packet and a
// back-off entry, and says so in the log. Discarding a reachable one costs the
// direct path entirely and is completely silent. Candidate lists are already
// bounded per tier, and duplicate connect frames are deduplicated in
// shouldHandleConnect, so the noise this was meant to solve is solved where it
// actually originated. Do not reintroduce a reachability heuristic here.

// isPunchableAddr validates a punch candidate: well-formed host:port, not
// loopback/unspecified/multicast — private LAN addresses allowed.
func isPunchableAddr(addr string) bool {
	h, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(h)
	if ip == nil || ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() ||
		ip.IsLinkLocalUnicast() {
		return false
	}
	// THE OVERLAY IS NEVER A TRANSPORT. An address inside the overlay subnet
	// is something the tunnel CARRIES; it is not a place the tunnel can be
	// reached. This single rule is what keeps a node's advertised endpoint
	// honest, and it is enforced at every entry point (here, isValidPeer,
	// addKnownPeer, connectToPeer, and the PEX gossip).
	//
	// The failure it prevents, seen in this project: a Kubernetes pod whose
	// k3s node-IP is itself an overlay address advertised "reach me at
	// 10.22.55.7:6970" — another node's address. Desktops COULD dial it (a
	// desktop's own sockets do traverse its TUN), so a session formed and
	// looked "direct". But that path is a lie in three ways: every dashboard
	// showed the pod living at an IP it does not own, the route silently
	// depended on a third node's client staying up, and phones could not use
	// it at all (a tunnel process's sockets bypass its own tunnel), so they
	// were relayed forever with no explanation.
	//
	// Allowing it was tried and reverted. A node must be reachable at an
	// address it OWNS: its public endpoint (STUN + advertise_port) or its
	// LAN address. If neither works, relay is the honest answer.
	if isOverlayTransportAddr(ip) {
		return false
	}
	p, err := strconv.Atoi(portStr)
	return err == nil && p > 0 && p <= 65535
}

// isOverlayTransportAddr reports whether ip falls inside the overlay subnet —
// i.e. it is an overlay-layer address and therefore invalid as a transport
// (UDP dial) endpoint.
func isOverlayTransportAddr(ip net.IP) bool {
	return overlayNet != nil && ip != nil && overlayNet.Contains(ip)
}

// firstPublicExtraCandidateHost returns the host of the first operator-supplied
// candidate that is a genuinely public address — skipping overlay addresses
// (mesh-nested, desktop-only) and private/LAN ones (not reachable off-site).
// "" when none is configured. Used to override a misleading STUN result.
func firstPublicExtraCandidateHost() string {
	for _, c := range extraCandidates {
		h, _, err := net.SplitHostPort(strings.TrimSpace(c))
		if err != nil {
			continue
		}
		ip := net.ParseIP(h)
		if ip == nil || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() ||
			isOverlayTransportAddr(ip) {
			continue
		}
		return h
	}
	return ""
}

type TrackerResponse struct {
	Interval int      `json:"interval"`
	Peers    []string `json:"peers"`
}

func percentEncode(b []byte) string {
	var buf strings.Builder
	buf.Grow(len(b) * 3)
	for _, c := range b {
		fmt.Fprintf(&buf, "%%%02X", c)
	}
	return buf.String()
}

func doHTTPTrackerAnnounce(trackerURL string, infoHash []byte, peerID string, port int) (TrackerResponse, error) {
	u, err := url.Parse(trackerURL)
	if err != nil {
		return TrackerResponse{}, err
	}
	raw := fmt.Sprintf(
		"info_hash=%s&peer_id=%s&port=%d&uploaded=0&downloaded=0&left=0&compact=1&numwant=50",
		percentEncode(infoHash),
		url.QueryEscape(peerID),
		port,
	)
	// BEP7: advertise our global IPv6 so the tracker lists us in peers6 and
	// other v6-capable nodes can reach us with no NAT. Best-effort — trackers
	// that ignore it simply don't include the param.
	if v6s := globalIPv6Endpoints(port); len(v6s) > 0 {
		if host, _, err := net.SplitHostPort(v6s[0]); err == nil {
			raw += "&ipv6=" + url.QueryEscape(host)
		}
	}
	if u.RawQuery != "" {
		u.RawQuery += "&" + raw
	} else {
		u.RawQuery = raw
	}

	client := &http.Client{Timeout: 10 * time.Second, Transport: ownHTTP}
	resp, err := client.Get(u.String())
	if err != nil {
		return TrackerResponse{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return TrackerResponse{}, fmt.Errorf("tracker status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return TrackerResponse{}, err
	}
	// Real BitTorrent HTTP trackers reply with bencode (BEP 3). Fall back
	// to JSON only for legacy custom trackers.
	tr, bencErr := parseTrackerBencode(body)
	if bencErr == nil {
		return tr, nil
	}
	if jsonErr := json.Unmarshal(body, &tr); jsonErr == nil {
		return tr, nil
	}
	return TrackerResponse{}, fmt.Errorf("tracker response parse: %w", bencErr)
}

// defaultTrackers is the curated set of currently-reachable public UDP trackers
// (kept in sync with ios/core and the top of config/trackers.txt). The old dead
// entries (openbittorrent / leechers-paradise / pomeranian) are deliberately
// omitted — they only produce failed lookups and slow discovery.
func defaultTrackers() []string {
	return []string{
		"udp://tracker.opentrackr.org:1337/announce",
		"udp://open.demonii.com:1337/announce",
		"udp://open.stealth.si:80/announce",
		"udp://exodus.desync.com:6969/announce",
		"udp://tracker.torrent.eu.org:451/announce",
		"udp://explodie.org:6969/announce",
		"udp://opentracker.io:6969/announce",
		"udp://tracker.dler.org:6969/announce",
	}
}

func doUDPTrackerAnnounce(tracker string, infoHash []byte, peerID string, port int) (TrackerResponse, error) {
	s := strings.TrimPrefix(strings.ToLower(tracker), "udp://")
	hostPort := s
	if i := strings.IndexByte(s, '/'); i >= 0 {
		hostPort = s[:i]
	}
	raddr, err := net.ResolveUDPAddr("udp", hostPort)
	if err != nil {
		return TrackerResponse{}, err
	}
	// Unconnected socket so it can be pinned to the physical interface in
	// full-VPN mode — otherwise the announce would be routed into the overlay
	// TUN (and dropped) before an exit is even selected, deadlocking bootstrap.
	conn, err := net.ListenUDP("udp", nil)
	if err != nil {
		return TrackerResponse{}, err
	}
	defer conn.Close()
	pinAuxUDPSocket(conn) // no-op unless full-tunnel routes are active
	conn.SetDeadline(time.Now().Add(5 * time.Second))

	var txid [4]byte
	if _, err := io.ReadFull(crand.Reader, txid[:]); err != nil {
		return TrackerResponse{}, err
	}

	connID := uint64(0x41727101980)
	buf := make([]byte, 16)
	binary.BigEndian.PutUint64(buf[0:8], connID)
	binary.BigEndian.PutUint32(buf[8:12], 0)
	binary.BigEndian.PutUint32(buf[12:16], binary.BigEndian.Uint32(txid[:]))
	if _, err := conn.WriteToUDP(buf, raddr); err != nil {
		return TrackerResponse{}, err
	}

	resp := make([]byte, 2048)
	n, _, err := conn.ReadFromUDP(resp)
	if err != nil || n < 16 {
		return TrackerResponse{}, fmt.Errorf("udp connect failed")
	}
	if binary.BigEndian.Uint32(resp[0:4]) != 0 || binary.BigEndian.Uint32(resp[4:8]) != binary.BigEndian.Uint32(txid[:]) {
		return TrackerResponse{}, fmt.Errorf("bad connect response")
	}
	connectionID := make([]byte, 8)
	copy(connectionID, resp[8:16])

	pkt := make([]byte, 98)
	copy(pkt[0:8], connectionID)
	binary.BigEndian.PutUint32(pkt[8:12], 1)
	binary.BigEndian.PutUint32(pkt[12:16], binary.BigEndian.Uint32(txid[:])+1)
	copy(pkt[16:36], infoHash)

	peerIDb := []byte(peerID)
	if len(peerIDb) < 20 {
		peerIDb = append(peerIDb, make([]byte, 20-len(peerIDb))...)
	}
	if len(peerIDb) > 20 {
		peerIDb = peerIDb[:20]
	}
	copy(pkt[36:56], peerIDb)

	binary.BigEndian.PutUint32(pkt[80:84], 2)
	binary.BigEndian.PutUint32(pkt[84:88], 0)

	if _, err := io.ReadFull(crand.Reader, pkt[88:92]); err != nil {
		binary.BigEndian.PutUint32(pkt[88:92], binary.BigEndian.Uint32(txid[:]))
	}
	binary.BigEndian.PutUint32(pkt[92:96], 0xFFFFFFFF)
	binary.BigEndian.PutUint16(pkt[96:98], uint16(port))

	if _, err := conn.WriteToUDP(pkt, raddr); err != nil {
		return TrackerResponse{}, err
	}
	n, _, err = conn.ReadFromUDP(resp)
	if err != nil || n < 20 {
		return TrackerResponse{}, fmt.Errorf("udp announce failed")
	}
	if binary.BigEndian.Uint32(resp[0:4]) != 1 || binary.BigEndian.Uint32(resp[4:8]) != (binary.BigEndian.Uint32(txid[:])+1) {
		return TrackerResponse{}, fmt.Errorf("bad announce response")
	}
	interval := int(binary.BigEndian.Uint32(resp[8:12]))

	var trpeers []string
	if n > 20 {
		body := resp[20:n]
		var r2 TrackerResponse
		if jsonErr := json.Unmarshal(body, &r2); jsonErr == nil && len(r2.Peers) > 0 {
			trpeers = parsePeersFromTracker(r2)
		} else if raddr.IP.To4() == nil {
			// Announced over IPv6 (BEP-15 over v6): the swarm list is compact
			// 18-byte [ip6][port] entries. Parsing them as 6-byte v4 records
			// (the old behavior) shredded every v6 peer — which matters, since
			// v6 endpoints have no NAT and connect directly.
			trpeers = parseCompactPeers6(body)
		} else {
			trpeers = parseCompactPeers(body)
		}
	}
	return TrackerResponse{Interval: interval, Peers: trpeers}, nil
}

func parsePeersFromTracker(resp TrackerResponse) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, p := range resp.Peers {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

func parseCompactPeers(body []byte) []string {
	var peers []string
	for i := 0; i+6 <= len(body); i += 6 {
		ip := net.IPv4(body[i], body[i+1], body[i+2], body[i+3])
		port := int(binary.BigEndian.Uint16(body[i+4 : i+6]))
		peers = append(peers, net.JoinHostPort(ip.String(), fmt.Sprintf("%d", port)))
	}
	return peers
}

// parseCompactPeers6 decodes BEP7 compact IPv6 peers: 18 bytes each (16-byte
// address + 2-byte port). Over IPv6 there is no NAT, so these endpoints are
// directly dialable — this is the serverless path that fixes CGNAT.
func parseCompactPeers6(body []byte) []string {
	var peers []string
	for i := 0; i+18 <= len(body); i += 18 {
		ip := make(net.IP, 16)
		copy(ip, body[i:i+16])
		port := int(binary.BigEndian.Uint16(body[i+16 : i+18]))
		peers = append(peers, net.JoinHostPort(ip.String(), fmt.Sprintf("%d", port)))
	}
	return peers
}

// globalIPv6Endpoints returns this node's globally-routable IPv6 endpoints
// (as "[addr]:port") — skipping link-local, ULA, loopback, and deprecated
// temporary addresses. Because IPv6 has no NAT, these are what we advertise so
// other v6-capable nodes can reach us directly with no hole punching.
func globalIPv6Endpoints(port int) []string {
	var out []string
	ifOf := map[string]string{}
	if !ipv6Enabled {
		return out // IPv6 turned off for this node
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		if isVirtualInterface(iface.Name) {
			continue // never advertise ZeroTier/Tailscale/overlay addresses
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			// isGlobalIPv6 rejects IPv4, v4-mapped v6, ULA (fc00::/7) and
			// fe80:: link-local in one place, shared with routeClass so the
			// address we ADVERTISE and the address we PREFER are decided by
			// the same rule.
			if !isGlobalIPv6(ipnet.IP) {
				continue
			}
			ep := net.JoinHostPort(ipnet.IP.String(), strconv.Itoa(port))
			out = append(out, ep)
			ifOf[ep] = iface.Name
		}
	}
	// Rank before the caller's per-tier budget truncates the list. The OS
	// keeps DEPRECATED addresses on an interface after a network goes away
	// and Go does not expose the flag that says so, so a phone that has left
	// a Wi-Fi network still lists that network's addresses here. Asking the
	// kernel which source it would actually use puts the working address
	// first, instead of letting four ghosts of a dead interface consume the
	// whole v6 budget (v6preferred.go).
	return rankV6Endpoints(out, ifOf)
}

// reportIPv6Reachability logs, once at startup, whether this node has a
// globally-routable IPv6 address — and says so plainly when it does not.
//
// This exists because the absence of IPv6 is invisible: everything keeps
// working over NAT'd IPv4, a little worse, forever. IPv6 is the only path
// here that needs no hole punching, no port mapping and no relay — a peer
// dials the address directly — so whether a node has one is the single most
// useful fact about its reachability, and it was nowhere in the log.
func reportIPv6Reachability(port int) {
	if !ipv6Enabled {
		log.Printf("[v6] IPv6 is DISABLED in this node's config (ipv6: false). " +
			"Every path to this node must therefore survive NAT: consider enabling it.")
		return
	}
	eps := globalIPv6Endpoints(port)
	if len(eps) == 0 {
		log.Printf("[v6] no global IPv6 address on any physical interface — this node " +
			"is reachable over NAT'd IPv4 only (hole punching + relay). If your ISP " +
			"offers IPv6, enabling it on the router removes NAT from this node's paths " +
			"entirely and is the single biggest reachability win available.")
		return
	}
	log.Printf("[v6] reachable over IPv6 at %s — peers that also have IPv6 will "+
		"connect directly, with no NAT, no port mapping and no relay", strings.Join(eps, ", "))
}

type keypair struct{ priv, pub [32]byte }

func loadOrCreateKey(path string) (keypair, error) {
	var kp keypair
	// An empty file is a creation that was cut short. It holds no identity, so
	// nothing is lost by starting over; refusing it left the node unable to
	// start at all.
	if fi, err := os.Stat(path); err == nil && fi.Size() > 0 {
		b, err := readStateFile(path)
		if err != nil {
			return kp, err
		}
		// The key is written as 32 RAW random bytes. Only a file that is not
		// exactly that is treated as text (hex, possibly with a trailing
		// newline): trimming a raw key first stripped any leading or trailing
		// byte that happens to be whitespace (~1 key in 20) and left the node
		// unable to start after its first restart.
		if len(b) != 32 {
			b = bytes.TrimSpace(b)
		}
		if len(b) == 64 {
			decoded, hexErr := hex.DecodeString(string(b))
			if hexErr != nil {
				return kp, fmt.Errorf("invalid hex key: %w", hexErr)
			}
			b = decoded
		}
		if len(b) != 32 {
			return kp, fmt.Errorf("invalid key length: %d (want 32-byte raw or 64-char hex)", len(b))
		}
		copy(kp.priv[:], b)
	} else {
		if _, err := io.ReadFull(crand.Reader, kp.priv[:]); err != nil {
			return kp, err
		}
		// Whole or not at all: this file is who the device is.
		if err := writeFileNoFollow(path+".tmp", kp.priv[:], 0600); err != nil {
			return kp, err
		}
		if err := os.Rename(path+".tmp", path); err != nil {
			return kp, err
		}
		log.Printf("Generated new X25519 key at %s", path)
	}
	pub, err := curve25519.X25519(kp.priv[:], curve25519.Basepoint)
	if err != nil {
		return kp, err
	}
	copy(kp.pub[:], pub)
	return kp, nil
}

func parsePSK(pskStr string) ([]byte, error) {
	if pskStr == "" {
		return nil, nil
	}
	if strings.HasPrefix(pskStr, "base64:") {
		return base64.StdEncoding.DecodeString(pskStr[7:])
	}
	return nil, fmt.Errorf("unsupported PSK format; use base64:<...>")
}

// setSocketBuffers raises the UDP socket buffers from the OS default.
//
// Darwin's default receive buffer is ~42 KB — at overlay speed-test rates
// that is about ONE MILLISECOND of traffic. Any scheduling hiccup (a GC
// cycle, another goroutine, thread preemption) overflows it, the kernel
// silently drops the excess, and TCP inside the tunnel interprets the loss as
// congestion and collapses its window — a fast start decaying into a jittery
// sawtooth, with nothing in any log because the drop happens in the kernel.
// Large buffers are the standard fix for Go userspace tunnels (wireguard-go
// uses 7 MB). Descending attempts because the OS caps SO_RCVBUF/SO_SNDBUF
// (kern.ipc.maxsockbuf on Darwin) and the cap varies by platform.
func setSocketBuffers(c *net.UDPConn) {
	for _, sz := range []int{7 << 20, 4 << 20, 2 << 20, 1 << 20, 512 << 10} {
		if c.SetReadBuffer(sz) == nil {
			break
		}
	}
	for _, sz := range []int{7 << 20, 4 << 20, 2 << 20, 1 << 20, 512 << 10} {
		if c.SetWriteBuffer(sz) == nil {
			break
		}
	}
}

func udpListener(listenPort int) (*net.UDPConn, int, error) {
	// Bind the wildcard address (IP == nil) on network "udp": Go opens a
	// DUAL-STACK socket (IPV6_V6ONLY=0) where the OS supports it, so this one
	// socket receives BOTH IPv4 and IPv6 traffic. Incoming v4 peers arrive as
	// v4-mapped addresses whose .String() normalizes back to plain a.b.c.d, so
	// the rest of the code (which keys on the string form) is unaffected. This
	// is what lets the transport fall back to IPv6 — with no NAT — while the
	// overlay itself stays IPv4 (10.x) and nothing changes for the user.
	// IPv4-only when IPv6 is disabled.
	if !ipv6Enabled {
		conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: listenPort})
		if err != nil {
			return nil, 0, err
		}
		setSocketBuffers(conn)
		la := conn.LocalAddr().(*net.UDPAddr)
		return conn, la.Port, nil
	}
	addr := &net.UDPAddr{Port: listenPort}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		// Fall back to explicit IPv4 if dual-stack bind is unavailable.
		conn, err = net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: listenPort})
		if err != nil {
			return nil, 0, err
		}
	}
	setSocketBuffers(conn)
	la := conn.LocalAddr().(*net.UDPAddr)
	return conn, la.Port, nil
}

// ---------------------------------------------------------- listen port
//
// WHY THE DEFAULT PORT IS DERIVED FROM THE NODE KEY, and not a constant.
//
// A shared default (it was 6969) is the one configuration value that is
// guaranteed to collide, because the machines most likely to run this software
// are the several machines in one house — behind one router, sharing one
// public address.
//
// A home NAT preserves a source port when it can: an internal 6969 becomes an
// external 6969, so the node is reachable at <public ip>:6969 with no port
// forward, no NAT-PMP and no static IP, and its advertised endpoint stays true
// across restarts and idle periods. That is the whole basis of this project's
// "no port forwarding" claim, and it works for exactly ONE device per port per
// router. The second device asking for 6969 cannot have it, so the router
// gives it an arbitrary high port instead — an ephemeral mapping that is not
// predictable, expires on idle, and comes back DIFFERENT. From outside, that
// node is reachable for a few minutes at a time and then is not, while every
// other node in the house works perfectly. It also poisons two other things:
// the "public IP + own listen port" candidate now points at a DIFFERENT
// machine, and isSelf() treats the sibling that does hold the port as a ghost
// of ourselves and filters it out of tracker results.
//
// Deriving the port from the node's own public key fixes it without any
// configuration: every device gets a different port, each keeps it across
// restarts (so NAT mappings and tracker records stay valid), and the collision
// simply cannot happen. bindListenPort then VERIFIES the result against STUN
// and moves to another derived port if the mapping was not preserved after
// all, which also covers a collision with something else entirely — another
// application, or a node whose port was pinned by hand.
const (
	listenPortBase     = 41000
	listenPortSpan     = 20000
	listenPortAttempts = 3
	legacyDefaultPort  = 6969
)

// derivedListenPort returns a stable, per-node UDP port in
// [listenPortBase, listenPortBase+listenPortSpan). attempt lets the caller ask
// for a different one when the first turns out to be unusable; the result is
// still deterministic, so a node that had to move to attempt 1 lands on the
// same port every time it starts.
func derivedListenPort(pub [32]byte, attempt int) int {
	h := sha256.Sum256(append([]byte("apgo-listen-port:"+strconv.Itoa(attempt)+":"), pub[:]...))
	return listenPortBase + int(binary.BigEndian.Uint16(h[:2]))%listenPortSpan
}

// externalPortOf returns the port component of a STUN-reported endpoint.
func externalPortOf(endpoint string) int {
	_, p, err := net.SplitHostPort(endpoint)
	if err != nil {
		return 0
	}
	n, err := strconv.Atoi(p)
	if err != nil {
		return 0
	}
	return n
}

// bindListenPort opens the transport socket, choosing the port automatically
// unless the operator pinned one, and confirms with STUN that the NAT kept it.
//
// The verification is the part that matters. Binding a free LOCAL port proves
// nothing about reachability — the question is whether the router maps it
// straight through, and the only way to find that out is to ask a STUN server
// what it saw. When the answer is "no", trying another port is very likely to
// work, because the usual cause is one specific port already being spoken for.
// Three attempts, then keep the first socket: on a genuinely symmetric NAT no
// port is ever preserved and further attempts are wasted time.
func bindListenPort(cfg *ClientConfig) (*net.UDPConn, int, error) {
	if cfg.UDPListenPort > 0 {
		conn, port, err := udpListener(cfg.UDPListenPort)
		if err != nil {
			return nil, 0, err
		}
		// Honour the pin, but still say whether it actually works. A pinned
		// port that the NAT does not preserve is the exact failure described
		// above, and silence about it is what made this hard to find.
		if ep, serr := fetchPublicEndpoint(conn, cfg.STUNServers, 4*time.Second); serr == nil {
			if ext := externalPortOf(ep); ext != 0 && ext != port {
				log.Printf("[port] udp_listen_port %d is pinned in config, but this "+
					"router maps it to external port %d — it is NOT preserved, so the "+
					"endpoint peers are told about is an ephemeral mapping that changes "+
					"whenever it expires. The usual cause is another node on this LAN "+
					"already holding %d. Set udp_listen_port to 0 to let this node pick "+
					"a collision-free port automatically.", port, ext, port)
				if port == legacyDefaultPort {
					log.Printf("[port] (%d is the old built-in default, so every node "+
						"installed before automatic ports asks for it — the first one "+
						"to start wins and the rest get ephemeral mappings.)", legacyDefaultPort)
				}
			}
		}
		return conn, port, nil
	}

	var keepConn *net.UDPConn
	var keepPort int
	for attempt := 0; attempt < listenPortAttempts; attempt++ {
		want := derivedListenPort(gKP.pub, attempt)
		conn, port, err := udpListener(want)
		if err != nil {
			// Locally in use (a second node in this network namespace, or an
			// unrelated program). Deterministically try the next one.
			log.Printf("[port] cannot bind udp/%d (%v) — trying the next derived port", want, err)
			continue
		}
		ep, serr := fetchPublicEndpoint(conn, cfg.STUNServers, 4*time.Second)
		if serr != nil {
			log.Printf("[port] listening on udp/%d (derived from this node's key); "+
				"STUN did not answer, so NAT port preservation could not be verified", port)
			if keepConn != nil {
				keepConn.Close()
			}
			return conn, port, nil
		}
		ext := externalPortOf(ep)
		if ext == port {
			log.Printf("[port] listening on udp/%d (derived from this node's key) and "+
				"the NAT preserves it — peers can reach this node at %s with no port "+
				"forward and no port mapping", port, ep)
			if keepConn != nil {
				keepConn.Close()
			}
			return conn, port, nil
		}
		log.Printf("[port] udp/%d is mapped to external port %d — not preserved; "+
			"trying another port (attempt %d of %d)", port, ext, attempt+1, listenPortAttempts)
		if keepConn == nil {
			keepConn, keepPort = conn, port
		} else {
			conn.Close()
		}
	}
	if keepConn != nil {
		log.Printf("[port] no port survived translation on this network — it is a "+
			"symmetric NAT, so no fixed port can be preserved. Staying on udp/%d and "+
			"relying on port prediction, IPv6 where available, and relay.", keepPort)
		return keepConn, keepPort, nil
	}
	// Every derived port failed to bind locally. Fall back to whatever the OS
	// gives us rather than refusing to start.
	log.Printf("[port] no derived port could be bound; falling back to an ephemeral port")
	return udpListener(0)
}

// maxFrameSize bounds the reusable outbound datagram buffers: the 11-byte
// header, the largest payload we ever encrypt (a full 65535-byte IP packet
// plus the 9-byte relay wrapper), and the AEAD tag. Sizing them once means
// Encrypt never has to grow — and thus abandon — a pooled buffer.
const maxFrameSize = 11 + (65535 + 9) + aeadTagLen

var (
	// framePool recycles outbound datagram buffers so steady-state forwarding
	// allocates nothing per packet. A buffer returns to the pool as soon as
	// WriteToUDP has copied it into the kernel (which it does synchronously).
	framePool = sync.Pool{New: func() any { b := make([]byte, maxFrameSize); return &b }}
	// compressPool does the same for the compressor's output, which used to be
	// a fresh bytes.Buffer per packet.
	compressPool = sync.Pool{New: func() any { b := make([]byte, maxFrameSize); return &b }}
	// relayFramePool backs the discovery-flood frame built for every packet
	// that has no learned route.
	relayFramePool = sync.Pool{New: func() any { b := make([]byte, maxFrameSize); return &b }}
)

// compressSkip counts consecutive packets whose compression was not worth
// keeping. LZ4 cannot shrink already-compressed bytes, and a VPN mostly
// carries exactly that: TLS, video, a speed test's random payload. Without
// this gate every one of those packets paid a full compression pass whose
// output was then discarded — pure CPU and battery on a phone, right when
// throughput matters most. After a run of failures we stop trying for a
// while, then retry periodically so a stream that BECOMES compressible (or a
// different peer's traffic) is still picked up.
var compressSkip atomic.Int64

// Sentinel errors, not errors.New at each return: these fire on EVERY packet
// of an incompressible stream, and building a fresh error object per packet is
// an allocation on the hot path for a value nobody reads.
var (
	errPayloadTooSmall   = errors.New("payload below MinSize, skipping compression")
	errCompressBackedOff = errors.New("compression backed off: recent payloads were incompressible")
	errCompressNoGain    = errors.New("compression not beneficial for this payload")
)

const (
	compressGiveUpAfter = 32  // consecutive useless attempts before backing off
	compressRetryEvery  = 512 // packets to skip before sampling again
)

// compressWorthTrying gates the compressor on its recent hit rate.
func compressWorthTrying() bool {
	n := compressSkip.Load()
	if n < compressGiveUpAfter {
		return true
	}
	// Backing off: sample one packet in compressRetryEvery.
	return (n-compressGiveUpAfter)%compressRetryEvery == 0
}

func compressAndFrame(data []byte) ([]byte, error) {
	out, err := compressAndFrameTo(nil, data)
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), out...), nil
}

// compressAndFrameTo is compressAndFrame writing into a caller-supplied
// buffer (nil is allowed and allocates). The returned slice aliases dst.
func compressAndFrameTo(dst, data []byte) ([]byte, error) {
	if len(data) < compressionCfg.MinSize {
		return nil, errPayloadTooSmall
	}
	if !compressWorthTrying() {
		compressSkip.Add(1)
		return nil, errCompressBackedOff
	}

	if need := 8 + len(data); cap(dst) < need {
		dst = make([]byte, 0, need)
	}
	dst = append(dst[:0], compressedTag[:]...)
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(data)))
	out, err := lz4AppendFrame(dst, data)
	if err != nil || len(out) >= len(data) {
		compressSkip.Add(1)
		return nil, errCompressNoGain
	}
	compressSkip.Store(0)
	return out, nil
}

func decompressAndUnframe(data []byte) ([]byte, error) {
	if len(data) < 8 {
		return nil, errors.New("not a compressed frame: too short")
	}
	if !bytes.Equal(data[0:4], compressedTag[:]) {
		return nil, errors.New("not a compressed frame: wrong tag")
	}

	originalLen := binary.BigEndian.Uint32(data[4:8])
	if originalLen == 0 || originalLen > maxFrameSize {
		return nil, fmt.Errorf("compressed frame: impossible original length %d", originalLen)
	}
	out, err := lz4ReadFrame(data[8:], int(originalLen))
	if err != nil {
		return nil, fmt.Errorf("lz4 decode: %w", err)
	}
	return out, nil
}

// sendPacket frames a plaintext payload as
//
//	[PktData][8 bytes nonce][2 bytes length][ciphertext+MAC]
//
// then writes it to addr. The 1-byte type prefix lets the receiver
// disambiguate data packets from in-flight handshake messages. The explicit
// nonce lets the receiver decrypt out-of-order and lossy UDP streams: both
// sides no longer depend on counting packets in lockstep.
func sendPacket(conn *net.UDPConn, addr *net.UDPAddr, s *session, payload []byte) error {
	// An IPv4 packet never starts with 'O', so this costs data packets nothing.
	if len(payload) > 0 && payload[0] == ctlMagic[0] && s != nil && !ztMayTell(payload, s.peerStatic) {
		return nil
	}
	// Post-quantum: once the ML-KEM layer is established for this peer, wrap EVERY
	// frame in the ML-KEM AEAD — data, relayed packets, exit traffic, and the
	// control frames that gossip the admin key — so nothing on a direct session is
	// classical-only. The PQ negotiation frames themselves ('M'/'m'/'j') are excluded,
	// since they bootstrap the layer and must travel classically. pqWrap is a
	// no-op (returns !ok) until the layer is ready, so pre-PQ traffic is unchanged.
	sealed := false
	if pqEnabled && s != nil && !isPQNegotiation(payload) {
		pqb := pqWrapPool.Get().(*[]byte)
		defer pqWrapPool.Put(pqb)
		if w, ok := pqWrapTo((*pqb)[:0], s.peerStatic, payload); ok {
			payload, sealed = w, true
		}
	}
	toEncrypt := payload
	// What the post-quantum layer has sealed looks random: nothing to gain.
	if compressionCfg.Enabled && !sealed {
		cb := compressPool.Get().(*[]byte)
		defer compressPool.Put(cb)
		if compressed, err := compressAndFrameTo((*cb)[:0], payload); err == nil {
			toEncrypt = compressed
		}
	}

	// Reuse a pooled buffer for the whole datagram. The 11-byte header
	// ([type][8B nonce][2B len]) is laid down first, then the AEAD ciphertext
	// is appended in place directly after it: Encrypt appends to its out
	// argument, the tag length is fixed, and the pooled buffer is sized so
	// Encrypt never grows it — so the steady-state path allocates nothing and
	// avoids the separate ciphertext buffer and copy the original code did.
	const hdrLen = 11
	bufp := framePool.Get().(*[]byte)
	defer framePool.Put(bufp)
	frame := (*bufp)[:hdrLen]
	frame[0] = PktData

	// Serialize nonce allocation + encryption: the TUN reader and the
	// keepalive ticker share this cipher state.
	s.sendMu.Lock()
	nonce := s.sendNonce
	s.sendNonce++
	binary.BigEndian.PutUint64(frame[1:9], nonce)
	s.send.SetNonce(nonce)
	frame, err := s.send.Encrypt(frame, nil, toEncrypt)
	s.sendMu.Unlock()
	if err != nil {
		return err
	}

	binary.BigEndian.PutUint16(frame[9:11], uint16(len(frame)-hdrLen))
	// overlayWriteTo, not conn.WriteToUDP: a peer reachable only through a
	// public relay has a synthetic 240/4 address, and this is the single place
	// every encrypted data frame leaves the node.
	_, err = overlayWriteTo(conn, frame, addr)
	if err == nil {
		// Per-peer accounting, on the wire-format frame: this is the byte
		// count an ISP would bill for, which is what the dashboard's transfer
		// columns claim to show.
		peerStats.AddTx(s.peerStatic, len(frame))
	}
	return err
}

// recvPacket decodes a data frame body (the bytes AFTER the leading PktData
// type byte): an 8-byte nonce followed by a 2-byte length-prefixed
// ciphertext. The caller is responsible for having already verified the
// type byte is PktData. Duplicate/ancient nonces are dropped before
// decryption (replay defense).
func recvPacket(s *session, body []byte) ([]byte, error) {
	if len(body) < 10 {
		return nil, io.ErrUnexpectedEOF
	}

	nonce := binary.BigEndian.Uint64(body[:8])
	n := int(binary.BigEndian.Uint16(body[8:10]))
	if 10+n > len(body) {
		return nil, io.ErrUnexpectedEOF
	}

	if !s.replayCheck(nonce) {
		// Counted: a rising number here means the anti-replay window is too
		// narrow for the traffic, so legitimate reordering is being refused.
		statRxReplayDrop.Add(1)
		return nil, errors.New("replayed or expired nonce")
	}

	s.recv.SetNonce(nonce)
	// Decrypt in place over the ciphertext (dst == ciphertext[:0]): the AEAD
	// writes the plaintext back into the read buffer instead of allocating a
	// new one. The plaintext is consumed synchronously by the single UDP
	// reader before the buffer is reused for the next datagram, so reusing the
	// storage is safe.
	pt, err := s.recv.Decrypt(body[10:10], nil, body[10:10+n])
	if err != nil {
		return nil, err
	}
	s.replayMark(nonce)

	if len(pt) >= 8 && bytes.Equal(pt[:4], compressedTag[:]) {
		decompressed, err := decompressAndUnframe(pt)
		if err != nil {
			return nil, fmt.Errorf("decompression failed: %w", err)
		}
		return decompressed, nil
	}

	return pt, nil
}

// RoamData implements endpoint roaming (PEX). A data frame arrived from an
// address with no session. If it authenticates against an established session,
// that peer has moved to a new public endpoint (NAT rebind / network change):
// adopt the new address for the session and repoint its overlay-IP routing, so
// the tunnel recovers instantly without a tracker round-trip. Returns true if a
// session was roamed onto raddr.
//
// This is safe: a frame can only authenticate under a session key held solely
// by that peer. Trial decryption uses a throwaway buffer and does NOT touch the
// replay window — the real recvPacket that follows does — and recv cipher state
// is reset via SetNonce on every decrypt, so trialing other sessions is
// harmless. Only the single UDP read goroutine calls this and mutates recv
// state, so no lock is needed for the trial; the table re-key is done locked.
func (t *SessionTable) RoamData(raddr *net.UDPAddr, body []byte) bool {
	if len(body) < 10 {
		return false
	}
	nonce := binary.BigEndian.Uint64(body[:8])
	n := int(binary.BigEndian.Uint16(body[8:10]))
	if 10+n > len(body) {
		return false
	}
	ct := body[10 : 10+n]

	type cand struct {
		key string
		s   *session
	}
	t.mu.RLock()
	cands := make([]cand, 0, len(t.byAddr))
	for k, s := range t.byAddr {
		if s.established && s.recv != nil {
			cands = append(cands, cand{k, s})
		}
	}
	t.mu.RUnlock()

	for _, c := range cands {
		c.s.recv.SetNonce(nonce)
		if _, err := c.s.recv.Decrypt(nil, nil, ct); err != nil {
			continue
		}
		// Authenticated. Before assuming the peer MOVED, rule out the much
		// commoner case: it is still exactly where it was, and this frame
		// simply took a second path that also happens to reach us.
		//
		// A peer on the same LAN is reachable twice over — at its LAN address,
		// and through the router's hairpin at its public one. Both carry the
		// same session keys, so a hairpin duplicate authenticates here just as
		// convincingly as a genuine roam. Adopting it moved a live, same-wire
		// session onto the router path: everything in flight to the old
		// address was lost (the transfer stalls mid-stream), throughput
		// collapsed to hairpin speed, and NOTHING in any UI changed, because
		// it is the same session and the same peer key. ip_learning.Learn
		// refuses this exact downgrade (rule 4); this path was going around it.
		//
		// So: only decline when the incumbent is STILL LIVE and the candidate
		// is a strictly worse class of path. Genuine roaming is untouched —
		// when a peer really moves, the old address stops decrypting, goes
		// stale within routeLiveTimeout, and the next frame roams it. A
		// same-or-better path (public -> public NAT rebind, anything -> LAN)
		// is adopted immediately, as before.
		old := c.s.addr
		if old != nil && t.RouteIsLive(old) && routeClass(raddr) < routeClass(old) {
			logRoamRefused(old, raddr)
			return false
		}
		// This peer moved. Re-key the session onto raddr.
		t.mu.Lock()
		if cur, ok := t.byAddr[c.key]; ok && cur == c.s {
			delete(t.byAddr, c.key)
			c.s.addr = raddr
			t.byAddr[raddr.String()] = c.s
		}
		t.mu.Unlock()
		if old != nil {
			ipLearning.RemapAddr(old, raddr)
		}
		log.Printf("[roam] peer moved %v -> %v (endpoint roaming)", old, raddr)
		return true
	}
	return false
}

// logRoamRefused reports a declined downgrade, damped to one line per pair per
// minute. Undamped this fires at packet rate: the sender floods a relay-wrapped
// duplicate of every packet to every peer while a route is unproven, so a busy
// transfer produces thousands of these a second and the log becomes useless
// exactly when it is being read.
var (
	roamRefuseMu   sync.Mutex
	roamRefuseLast = map[string]time.Time{}
)

func logRoamRefused(old, cand *net.UDPAddr) {
	key := old.String() + ">" + cand.String()
	roamRefuseMu.Lock()
	last, seen := roamRefuseLast[key]
	if seen && time.Since(last) < time.Minute {
		roamRefuseMu.Unlock()
		return
	}
	roamRefuseLast[key] = time.Now()
	// Bounded: a node with many peers over a long uptime would otherwise grow
	// this map without limit. Cheap because it only trips on a cold entry.
	if len(roamRefuseLast) > 256 {
		cutoff := time.Now().Add(-5 * time.Minute)
		for k, t := range roamRefuseLast {
			if t.Before(cutoff) {
				delete(roamRefuseLast, k)
			}
		}
	}
	roamRefuseMu.Unlock()
	log.Printf("[roam] declined %v -> %v: incumbent is live and on a better path "+
		"(class %d vs %d) — this is a second path to the same peer, not a move",
		old, cand, routeClass(old), routeClass(cand))
}

// buildAddrAnnounce returns an "OVLYCTL1A<ip>" control payload advertising
// this node's overlay IP. Sent right after every handshake and as the 20s
// keepalive, so peers always have a fresh overlay-IP -> endpoint mapping
// (which is also what the relay path routes with).
func buildAddrAnnounce() []byte {
	return append(append(append([]byte{}, ctlMagic...), 'A'), []byte(myOverlayIP())...)
}

// buildKeepalive returns the keepalive payload: [0x00][our 4-byte overlay IPv4].
func buildKeepalive() []byte {
	keepalive := []byte{0x00}
	if ip := net.ParseIP(myOverlayIP()); ip != nil && ip.To4() != nil {
		keepalive = append(keepalive, ip.To4()...)
	}
	return keepalive
}

// handleControl processes a decrypted control payload from raddr.
// body is everything after the ctlMagic prefix.
func handleControl(body []byte, raddr *net.UDPAddr) {
	// Control frames carry untrusted, peer-supplied bytes. Never let a malformed
	// frame or a handler bug crash the whole node — contain it to this frame.
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[control] recovered from panic handling a frame from %s: %v", raddr, r)
		}
	}()
	// Every frame carries at least one payload byte — except the exit
	// announce/withdraw ('E'/'U') sent by earlier builds, which are one byte
	// long and were silently dropped here, so no device ever saw an exit.
	if len(body) < 2 && !(len(body) == 1 && (body[0] == 'E' || body[0] == 'U')) {
		return
	}
	// Zero trust: an unadmitted peer may only send signed records and the
	// post-quantum negotiation (ztcore.go).
	if ztActive() {
		var peer [32]byte
		s := GlobalSessions.GetByAddr(raddr)
		if s != nil {
			peer = s.peerStatic
		}
		if !ztControlAllowed(body[0], peer, s != nil) {
			if body[0] == 'A' && s != nil {
				greetUncertifiedPeer(raddr, s) // a device that has just connected
			}
			return
		}
	}
	// Signed records are verified and applied on their own goroutine
	// (sigwork.go), so this packet reader never waits on them.
	if isSignedRecordFrame(body[0]) {
		queueSignedRecord(body, raddr)
		return
	}
	dispatchControl(body, raddr)
}

// dispatchControl handles one control frame that passed handleControl's
// checks. Signed records reach it from the record worker (sigwork.go).
func dispatchControl(body []byte, raddr *net.UDPAddr) {
	switch body[0] {
	case ztFrame:
		// Zero-trust record: delegation, device certificate, mode, or access
		// rules — verified against the admin key, newest wins, re-flooded.
		handleZTGossip(body[1:])
		noteZTModeFrom(raddr, body[1:])
		return
	case 'P':
		// Peer seeds the network admin public key (trust-on-first-use). Adopted
		// only if we don't already trust one.
		adoptSeededAdminPub(string(body[1:]), adminSourceLabel(raddr))
		return
	case 'Q':
		// Peer seeds the password-encrypted admin key blob (superseded by epoch).
		// Never under zero trust, even before it is enforced.
		if ztRequired() {
			return
		}
		if storeSealedAdminKey(body[1:], true) {
			log.Printf("[adminkey] sealed admin key received from peer %s", adminSourceLabel(raddr))
		}
		return
	case 'N':
		// Peer announces its friendly name; record it against its static key.
		if s := GlobalSessions.GetByAddr(raddr); s != nil {
			ztNotePeerName(s.peerStatic, string(body[1:]))
		}
		return
	case 'V':
		// Admin-signed provision (IP/name assignment), gossiped across the mesh.
		handleProvision(body[1:])
		return
	case 'W':
		// Admin-signed revocation/restore, gossiped across the mesh.
		handleRevocationGossip(body[1:])
		return
	case 'Y':
		// Admin-signed device approval (admission control), gossiped.
		handleApprovalGossip(body[1:])
		return
	case 'G':
		// Admin-signed network name/PSK rotation, gossiped. Restarts this node.
		handleNetConfigGossip(body[1:])
		return
	case 'D':
		// Admin-signed network policy (e.g. post-quantum on/off), applied live.
		handlePolicyGossip(body[1:])
		return
	case 'F':
		// Admin-signed per-node runtime config (nodeconfig.go): DHT, relay
		// participation, public-relay and exit-node duty plus their bandwidth
		// budgets. Same trust model as 'D' policy frames -- verified against
		// the admin key, epoch-superseded, re-flooded on adoption.
		handleNodeConfigGossip(body[1:])
		return
	case 'S':
		// Admin-signed network share/unshare (join or leave a secondary
		// network), gossiped. Applied by the target's main instance.
		handleNetShareGossip(body[1:])
		return
	case 'p':
		// Peer advertises its live post-quantum state (for the admin per-node view).
		if s := GlobalSessions.GetByAddr(raddr); s != nil && len(body) >= 2 {
			setPeerPQ(s.peerStatic, body[1] == 1)
			if body[1] == 1 && !pqReady(s.peerStatic) {
				pqOfferStartOver(s.peerStatic)
			}
		}
		return
	case 'M':
		// Post-quantum ML-KEM public-key offer (initiator → us). Encapsulate and
		// reply with the ciphertext.
		if s := GlobalSessions.GetByAddr(raddr); s != nil {
			if reply := handlePQOffer(s.peerStatic, body[1:]); reply != nil {
				_ = sendPacket(GlobalConn, raddr, s, reply)
			}
		}
		return
	case 'm':
		// Post-quantum ML-KEM ciphertext reply (responder → us). Decapsulate.
		if s := GlobalSessions.GetByAddr(raddr); s != nil {
			handlePQReply(s.peerStatic, body[1:])
		}
		return
	case quietFrame:
		// A sleeping phone asks us to wake it less (quietpeer.go).
		handleQuietFrame(body[1:], raddr)
		return
	case pqResetFrame:
		// The peer lost our shared ML-KEM key and asks for a fresh exchange.
		handlePQResetRequest(raddr)
		return
	case pathFrame:
		handlePathReport(raddr, body[1:]) // forwarder.go
		return
	case 'X':
		// Peer exchange: dial any public peers we're told about.
		//
		// ADMISSION GATE. This one is not about protecting our data — it is
		// that the frame makes US DIAL an address of the sender's choosing.
		// An unapproved device sitting in the pending list could hand this
		// node a list of arbitrary endpoints and have it send UDP to every one
		// of them, which is both an outbound-traffic primitive we never agreed
		// to give a stranger and a way to seed the mesh with junk endpoints
		// that then spread by gossip.
		if s := GlobalSessions.GetByAddr(raddr); s == nil || !admissionOK(s.peerStatic, "peer-exchange") {
			return
		}
		handlePeerExchange(body[1:], gKP, gPSK)
		return
	case 'T':
		// Roster gossip: the sender and its direct peers (network directory).
		//
		// ADMISSION GATE: the roster is what the dashboard renders as "the
		// network". An unapproved device could otherwise write entries into
		// every node's directory — inventing peers, or restating real ones
		// with names and addresses of its choosing — and an operator reading
		// that list has no way to tell which rows came from a device they
		// have not approved.
		s := GlobalSessions.GetByAddr(raddr)
		if s == nil || !admissionOK(s.peerStatic, "roster") {
			return
		}
		handleRoster(body[1:], s.peerStatic)
		return
	case 'E':
		// Peer advertises it's an internet exit node.
		//
		// ADMISSION GATE, and this is the most serious of the three. An exit
		// node carries this device's INTERNET traffic. Accepting the
		// advertisement from an unapproved peer means a device that an admin
		// has explicitly not approved can volunteer to be the egress for
		// everything this node sends to the internet, and automatic selection
		// (fastest exit wins) may well pick it.
		if s := GlobalSessions.GetByAddr(raddr); s == nil || !admissionOK(s.peerStatic, "exit-announce") {
			return
		}
		handleExitAnnounce(raddr)
		return
	case 'e':
		// Exit latency ping — reply with a pong echoing the timestamp.
		// Gated with 'E': these measurements feed exit SELECTION, so leaving
		// them open would let an unapproved peer keep influencing the choice
		// even once its advertisement is refused.
		if s := GlobalSessions.GetByAddr(raddr); s == nil || !admissionOK(s.peerStatic, "exit-ping") {
			return
		}
		handleExitPing(raddr, body[1:])
		return
	case 'r':
		// Exit latency pong — record the round-trip time.
		if s := GlobalSessions.GetByAddr(raddr); s == nil || !admissionOK(s.peerStatic, "exit-pong") {
			return
		}
		handleExitPong(raddr, body[1:])
		return
	case 'I':
		// The node at a service address says where copies of its service run
		// (replicas.go). Gated like 'E': an unapproved node must not steer
		// anyone's traffic. The sender must also be the node at the address.
		if s := GlobalSessions.GetByAddr(raddr); s != nil && s.Established() && admissionOK(s.peerStatic, "replica-announce") {
			handleReplicaAnnounce(s.peerStatic, body[1:])
		}
		return
	case 'A':
		// Peer announces its overlay IP. The claim is only believed if the
		// announcing KEY owns the address (ipbinding.go) — otherwise any
		// admitted node could announce someone else's IP and have their
		// traffic routed to it.
		ip := string(body[1:])
		if net.ParseIP(ip) == nil {
			return
		}
		s := GlobalSessions.GetByAddr(raddr)
		if ip == myOverlayIP() {
			// A collision is only real if the claimant can prove the address
			// (a derived collision or a provision); an unprovable claim to our
			// address must never make us hop.
			if s != nil && ipBindings.OwnedBy(s.peerStatic, ip, false) {
				handleAddrConflict(raddr, ip)
			} else if s != nil {
				statRxDropIPBinding.Add(1)
				ipBindings.noteRejected(s.peerStatic, ip)
			}
			return
		}
		// Only LEARN a route to an ADMITTED peer. approvals.go promises an
		// unapproved node's overlay IP is not learned, and an ipLearning entry
		// is exactly what makes this node (and anything relaying through it)
		// willing to send to that peer. The identity binding below still runs
		// either way, so a pending device shows up correctly in the dashboard
		// with its announced address — it just isn't routable yet.
		if s != nil {
			if ipBindings.OwnedBy(s.peerStatic, ip, true) {
				if admissionOK(s.peerStatic, "announce") {
					ipLearning.Learn(ip, raddr)
				}
				notePeerAddress(s.peerStatic, ip) // + roster push if new
			} else {
				statRxDropIPBinding.Add(1)
			}
		}
		// A peer just announced itself (right after a handshake) — hand it our
		// peer list AND the node roster so a node with fewer connections
		// catches up immediately, and push the full admin/network state so it
		// converges without waiting for the slow gossip tick.
		sendPeerExchangeTo(raddr)
		sendRosterTo(raddr)
		syncAdminStateTo(raddr)
	case 'U':
		// Peer withdrew its exit-node offer (exit.go). Admission-exempt like
		// the other exit control frames: a node telling us to STOP using it is
		// never something to gate.
		handleExitWithdraw(raddr)
		return
	case 'R':
		// Legacy PLAINTEXT relay frame. It carried the raw packet, so every
		// relay could read it. Refused: relayed traffic must use the
		// end-to-end sealed 'Z' frame (e2erelay.go).
		refuseLegacyRelay(raddr)
		return
	case e2eFrameType:
		// End-to-end sealed relay frame: deliver if it is for us (after
		// authenticating the original sender), otherwise forward the
		// ciphertext one hop to the destination's own session.
		handleE2EFrame(body, raddr)
		return

	case 'C', 'K':
		// Coordinated-connect signaling. Either destined for us (punch!) or
		// to be relayed one hop toward its target overlay IP.
		parts := strings.SplitN(string(body[1:]), "|", 3)
		if len(parts) != 3 {
			return
		}
		dstIP, srcIP, srcCands := parts[0], parts[1], parts[2]

		if dstIP != myOverlayIP() {
			// We're the relay: forward the intact frame one hop toward
			// dstIP, unicast-only (never re-broadcast — loop prevention).
			full := append(append([]byte{}, ctlMagic...), body...)
			forwardControlToward(dstIP, full)
			return
		}

		// This signaling is for us. Reaching us at all proves srcIP is alive
		// AND that a relay path to it exists right now — which is the only
		// evidence we get for a node that holds no direct sessions of its own,
		// since nothing gossips such a node into our roster and ip_learning
		// forgets it between bursts of traffic. Record it so the peer list can
		// show it as relayed rather than omitting it entirely. See heard.go.
		noteHeardFrom(srcIP, relayViaLabel(raddr))

		// Drop duplicate copies of the same signalling event (see
		// shouldHandleConnect). The relay fan-out delivers one per relay.
		if !shouldHandleConnect(body[0], srcIP, srcCands) {
			return
		}

		// Punch at every candidate endpoint the peer advertised (a spread of
		// predicted ports if it's behind a symmetric NAT).
		if body[0] == 'C' {
			log.Printf("[connect] punch-request from %s (candidates: %s); punching + acking", srcIP, srcCands)
		} else {
			log.Printf("[connect] punch-ack from %s (candidates: %s); punching", srcIP, srcCands)
		}
		punchCandidates(srcIP, srcCands, gKP, gPSK)

		// On a request, reply with OUR candidate set so the initiator
		// punches back at the same time (relayed the reverse way).
		if body[0] == 'C' {
			if myCands := myConnectCandidates(); myCands != "" {
				ack := buildConnectFrame('K', srcIP, myOverlayIP(), myCands)
				sendControlToward(srcIP, ack)
			}
		}
	}
}

// udpDispatchMu serializes dispatchUDPDatagram. The overlay's anti-replay
// windows are written without a lock because there was exactly one reader
// goroutine; a punched auxiliary socket (natspray.go) is a second one, so the
// invariant is restored here rather than by adding a lock to every window.
// Uncontended in the steady state: auxiliary sockets are rare and idle.
var udpDispatchMu sync.Mutex

// gUDPDemux is the receive path installed by the transport reader. It is a
// closure because the overlay handler it ends in closes over the reader's
// state (the TUN, the keypair, the session table), and hoisting all of that
// to package scope to publish one function would be a worse trade.
var gUDPDemux func(pkt []byte, raddr *net.UDPAddr)

// dispatchUDPDatagram is the receive path for EVERY socket this node reads
// overlay traffic on: the main one, and any auxiliary socket promoted by
// natspray.go.
func dispatchUDPDatagram(pkt []byte, raddr *net.UDPAddr) {
	f := gUDPDemux
	if f == nil || len(pkt) < 1 {
		return
	}
	udpDispatchMu.Lock()
	defer udpDispatchMu.Unlock()
	f(pkt, raddr)
}

func extractIPv4Src(pkt []byte) string {
	if len(pkt) < 20 || (pkt[0]>>4) != 4 {
		return ""
	}
	return net.IPv4(pkt[12], pkt[13], pkt[14], pkt[15]).String()
}

func extractIPv4Dst(pkt []byte) string {
	if len(pkt) < 20 || (pkt[0]>>4) != 4 {
		return ""
	}
	return net.IPv4(pkt[16], pkt[17], pkt[18], pkt[19]).String()
}

// isIPv4Packet returns true if pkt looks like a parseable IPv4 datagram.
// Used to filter noop keepalives (1-byte 0x00) and other non-IP payloads
// out of the TUN write path.
func isIPv4Packet(pkt []byte) bool {
	return len(pkt) >= 20 && (pkt[0]>>4) == 4
}

func loadTrackerList(cfg *ClientConfig) []string {
	// If an admin has managed the tracker list (added/removed via the dashboard),
	// the managed file is authoritative — it fully replaces the config list so
	// removals stick.
	if mf := managedTrackerFile(); mf != "" {
		if b, err := readStateFile(mf); err == nil {
			out := []string{}
			seen := map[string]bool{}
			for _, line := range strings.Split(string(b), "\n") {
				s := strings.TrimSpace(line)
				// Only tracker URLs: this list is shown in the panels, so it
				// must not echo whatever else the file might contain.
				if s == "" || seen[s] || !isTrackerURL(s) {
					continue
				}
				seen[s] = true
				out = append(out, s)
			}
			if len(out) > 0 {
				return out // authoritative
			}
		}
	}
	list := make([]string, 0, len(cfg.Trackers)+8)
	list = append(list, cfg.Trackers...)
	// Union in the curated defaults so a flaky/dead tracker never starves
	// discovery. The old inline list included openbittorrent / leechers-paradise
	// / pomeranian, all long dead (NXDOMAIN) — exactly the failing lookups in
	// the logs. Dedup happens below.
	list = append(list, defaultTrackers()...)
	m := map[string]bool{}
	out := []string{}
	for _, t := range list {
		if !m[t] {
			m[t] = true
			out = append(out, t)
		}
	}
	return out
}

func controllerHeartbeatLoop(baseURL, peerID string) {
	if baseURL == "" {
		return
	}
	log.Printf("Heartbeat enabled, URL: %s", baseURL)
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		mu.Lock()
		pub := lastPublicIP
		mu.Unlock()

		client := &http.Client{Timeout: 5 * time.Second, Transport: ownHTTP}
		resp, err := client.Post(
			baseURL+"/api/heartbeat",
			"application/json",
			bytes.NewReader([]byte(fmt.Sprintf(`{"NodeID":"%s","PublicEP":"%s"}`, peerID, pub))),
		)
		if err != nil {
			log.Printf("heartbeat to controller failed: %v", err)
		} else if resp != nil {
			resp.Body.Close()
		}
	}
}

// knownPeers remembers every peer endpoint we have ever learned (from
// trackers, LAN discovery, or static config) with the time we last saw it
// advertised. NAT hole punching only succeeds when BOTH sides are sending
// at the same time, so a single connection attempt at discovery time is
// nearly useless — the retry loop re-dials every known-but-unconnected
// peer until the two sides' attempts finally overlap.
var (
	knownPeersMu sync.Mutex
	knownPeers   = map[string]time.Time{}
)

const knownPeerExpiry = 30 * time.Minute

func addKnownPeer(p string) {
	// Never MEMORISE an overlay-subnet endpoint. This is the step that made a
	// bad endpoint outlive its cause: once dialled, it lived in knownPeers and
	// holePunchRetryLoop re-established it every 10 seconds, so fixing the
	// config that first advertised it changed nothing until every client was
	// restarted. Refusing it here means a corrected mesh converges by itself.
	if h, _, err := net.SplitHostPort(strings.TrimSpace(p)); err == nil {
		if isOverlayTransportAddr(net.ParseIP(h)) {
			return
		}
	}
	// Nor an endpoint WE announced recently. Memorising one is what made this
	// self-inflicted: the retry loop then re-dials our own dead past address
	// on every pass, forever.
	if wasSelfEndpoint(strings.TrimSpace(p)) {
		return
	}
	knownPeersMu.Lock()
	knownPeers[p] = time.Now()
	knownPeersMu.Unlock()
}

// rememberLostRoute puts the endpoint of an ESTABLISHED session that just
// went silent back into knownPeers, so holePunchRetryLoop keeps re-dialling it.
//
// Without this, a lost route was retried only while some discovery source had
// advertised it in the last knownPeerExpiry. A long-lived session to a remote
// node (one behind NAT with no port forward, reached only on its punched
// mapping) usually outlives that window, so after the teardown nothing on this
// side dialled it again: the link stayed down until the far side happened to
// call back, which took from 2 to 36 minutes in practice, and longer whenever
// the rendezvous server was unreachable at the same time. MarkRouteLost makes
// the retries run every lostRouteRetryEvery for lostRouteFastWindow (both ends
// do this, so their punches overlap), then at the normal known-good cap of
// 60s; the entry expires knownPeerExpiry after the loss unless it is
// re-advertised. addKnownPeer still refuses overlay and self endpoints.
func rememberLostRoute(addr *net.UDPAddr) {
	// A relay circuit's synthetic 240/4 address is not dialable: the relay
	// client re-opens circuits itself.
	if addr == nil || addr.IP == nil || addr.Port == 0 || isSyntheticRelayAddr(addr) {
		return
	}
	// Only routes lost to liveness (MarkRouteLost, called by the session
	// table before this callback runs). The same callback fires when a peer
	// is REVOKED, and a revoked peer must not be re-dialled.
	if !GlobalSessions.RouteJustLost(addr) {
		return
	}
	addKnownPeer(addr.String())
}

func knownPeerList() []string {
	knownPeersMu.Lock()
	defer knownPeersMu.Unlock()
	now := time.Now()
	out := make([]string, 0, len(knownPeers))
	for p, seen := range knownPeers {
		if now.Sub(seen) > knownPeerExpiry {
			delete(knownPeers, p)
			continue
		}
		out = append(out, p)
	}
	return out
}

// holePunchRetryLoop periodically re-attempts handshakes to every known
// peer that doesn't have an established session yet. Combined with msg1
// retransmits (300ms for 8s per attempt) and the peer running the same
// loop, the two sides' windows overlap within a few cycles and the NAT
// pinholes open.
func holePunchRetryLoop(kp keypair, psk []byte) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		for _, p := range knownPeerList() {
			addr, _ := net.ResolveUDPAddr("udp", p)
			if addr == nil {
				continue
			}
			if s := GlobalSessions.GetByAddr(addr); s != nil && s.Established() {
				continue
			}
			if GlobalSessions.ShouldSkip(addr) {
				continue
			}
			// A lost route whose peer is back on another address (or was
			// revoked) needs no re-punch; see LostRouteCovered.
			if GlobalSessions.LostRouteCovered(addr) {
				continue
			}
			go connectToPeer(p, kp, psk)
		}
	}
}

func isValidPeer(addr string) bool {
	h, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(h)
	if ip == nil || ip.IsUnspecified() || ip.IsLoopback() || ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return false
	}
	// Tracker/rendezvous peer lists are PUBLIC endpoint directories: an
	// overlay address arriving from one is always junk (a node that
	// mis-advertised, or a stale record), never a route this node could use.
	// Punch candidates are different — see isPunchableAddr, which allows them.
	if isOverlayTransportAddr(ip) {
		return false
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p <= 0 || p > 65535 {
		return false
	}
	return true
}

func isSelf(addr string, stunEndpoint string, listenPort int) bool {
	if addr == stunEndpoint {
		return true
	}
	// A FORMER incarnation of ourselves is still ourselves. Our UDP port is
	// chosen fresh each start, but the endpoint we announced last time lives
	// on in the tracker swarm for its whole announce interval — so without
	// this we read our own dead address back and dial it (see
	// selfendpoints.go). Restart-heavy hosts, i.e. every phone, accumulate
	// several such ghosts at once.
	if wasSelfEndpoint(addr) {
		return true
	}
	if stunEndpoint == "" {
		return false
	}
	host, _, err := net.SplitHostPort(stunEndpoint)
	if err != nil {
		return false
	}
	return addr == net.JoinHostPort(host, strconv.Itoa(listenPort))
}

var (
	sameSiteMu        sync.Mutex
	sameSiteFirstSeen = map[string]time.Time{}
	sameSiteLastTry   = map[string]time.Time{}
	sameSiteTries     = map[string]int{}
)

const (
	// Give LAN discovery + relay this long before resorting to a hairpin dial
	// of a same-site peer's public endpoint.
	//
	// 25s (was 60s): when LAN discovery is dead — AP isolation, or an iPhone
	// whose Local Network permission got reset by a reinstall — this grace is
	// the FLOOR on how long two same-Wi-Fi devices stay relay-only. A minute
	// of "why won't my own devices connect" is a long minute; one hairpin
	// attempt 25s in is cheap, and the exponential ladder below still quiets
	// routers whose NAT loopback misbehaves.
	sameSiteHairpinGrace = 25 * time.Second
	// Retry ladder bounds. A router without clean NAT loopback would re-form
	// and desync the session on a tight loop — the exact churn hairpin dialing
	// was disabled to avoid — so attempts back off exponentially from the
	// minimum to the maximum. The old flat 10-minute window meant a peer whose
	// FIRST attempt was lost stayed invisible for 10+ minutes even though it
	// was reachable the whole time.
	sameSiteHairpinRetryMin = 30 * time.Second
	sameSiteHairpinRetryMax = 10 * time.Minute
)

// allowSameSiteHairpin reports whether to attempt a LAST-RESORT hairpin dial of
// a same-site peer's public endpoint (its IP equals our own public IP). Same-
// site peers are normally reached over the LAN (+ relay), so we skip the
// hairpin during a grace window to let that happen. But when the LAN path never
// forms — client isolation, or the peer sits on a different subnet/VLAN this
// device can't sweep — the hairpin is the ONLY route to a DIRECT session;
// without it the peer stays relay-only and never appears in the peer list. We
// then allow one attempt per retry window so a misbehaving router can't churn.
func allowSameSiteHairpin(key string) (firstTry, ok bool) {
	now := time.Now()
	sameSiteMu.Lock()
	defer sameSiteMu.Unlock()
	// Bound the ladder state: same-site candidates churn with tracker noise,
	// and these three maps were never pruned (a slow leak on long-lived nodes).
	if len(sameSiteFirstSeen) > 1024 {
		cutoff := now.Add(-2 * time.Hour)
		for k, f := range sameSiteFirstSeen {
			if lt, ok := sameSiteLastTry[k]; f.Before(cutoff) && (!ok || lt.Before(cutoff)) {
				delete(sameSiteFirstSeen, k)
				delete(sameSiteLastTry, k)
				delete(sameSiteTries, k)
			}
		}
	}
	first, seen := sameSiteFirstSeen[key]
	if !seen {
		sameSiteFirstSeen[key] = now
		return false, false
	}
	if now.Sub(first) < sameSiteHairpinGrace {
		return false, false
	}
	// Exponential ladder: 1m, 2m, 4m, 8m, then every 10m. Fast enough to
	// surface a same-site peer within a couple of minutes when a single
	// attempt is lost, while still quieting a router whose NAT loopback
	// misbehaves (each failed attempt widens the window).
	wait := sameSiteHairpinRetryMin << sameSiteTries[key]
	if wait <= 0 || wait > sameSiteHairpinRetryMax {
		wait = sameSiteHairpinRetryMax
	}
	if last, ok := sameSiteLastTry[key]; ok && now.Sub(last) < wait {
		return false, false
	}
	sameSiteTries[key]++
	sameSiteLastTry[key] = now
	return sameSiteTries[key] == 1, true
}

// connectToPeer is the worker spawned per tracker-discovered candidate.
func connectToPeer(annPeer string, kp keypair, psk []byte) {
	addr, _ := net.ResolveUDPAddr("udp", annPeer)
	if addr == nil {
		return
	}
	// IPv6 target but we have no global IPv6 ourselves: the write can only
	// fail ("no route to host"), and peers roaming between cellular and Wi-Fi
	// leave a trail of stale v6 endpoints in trackers/PEX that used to spam
	// the log with pointless punches every cycle. Skip silently.
	if v4 := addr.IP.To4(); v4 == nil && !hasGlobalIPv6() {
		return
	}
	// The overlay is never a transport (see isPunchableAddr). A desktop CAN
	// physically dial such an address — it routes into our own TUN — which is
	// exactly why it must be refused explicitly here: the resulting session
	// would advertise another node's address as this peer's endpoint.
	if isOverlayTransportAddr(addr.IP) {
		return
	}
	// Same-site candidate: this endpoint is on OUR OWN public IP — a LAN-mate
	// seen from the outside (trackers list every node's reflexive endpoint,
	// including our neighbors'). Dialing it requires NAT hairpin, which home
	// routers either drop (endless "no handshake reply" retries against our
	// own IP) or bounce back WITHOUT rewriting the source — so the two ends
	// classify the SAME session differently (they see our private address,
	// we dialed their public one), make opposite keep/drop decisions, and
	// enter a perpetual key-desync/teardown cycle. Same-site peers are
	// reached via LAN discovery and the relay path instead; punch candidate
	// lists also carry the LAN address, which is not filtered here.
	mu.Lock()
	pubSelf := lastPublicIP
	mu.Unlock()
	if pubSelf != "" {
		if host, _, err := net.SplitHostPort(pubSelf); err == nil && addr.IP.String() == host {
			// Same-site peer. Prefer LAN discovery + relay; only once that has
			// clearly failed to produce a path (grace elapsed, no session yet)
			// do we fall back to a hairpin dial so the peer can still form a
			// DIRECT session and show up, instead of staying relay-only and
			// invisible in the peer list.
			if lanMateReached(addr.String()) {
				return
			}
			first, ok := allowSameSiteHairpin(addr.String())
			if !ok {
				return
			}
			// Said once. This is mostly an old public address of a device that
			// is connected over the LAN already, so it is no sign of trouble.
			if first {
				log.Printf("[same-site] %s is a public address of a device behind our own internet address, probably one "+
					"already connected over the LAN: trying it once in a while", annPeer)
			}
		}
	}
	if GlobalSessions.ShouldSkip(addr) {
		return
	}
	if s := GlobalSessions.GetByAddr(addr); s != nil && s.Established() {
		return
	}
	s, err := GlobalSessions.EnsureSession(addr, kp, psk)
	if err == nil {
		log.Printf("handshake to %s established", annPeer)
		GlobalSessions.RecordSuccess(addr)
		// Announce our overlay IP immediately so the peer can route to us
		// (and act as our relay) without waiting for the first keepalive.
		if s != nil && s.Established() && myOverlayIP() != "" {
			_ = sendPacket(GlobalConn, addr, s, buildAddrAnnounce())
			// The roster too: it is how the peer learns the keys of nodes it can
			// only reach through us, and relayed traffic cannot be sealed without
			// them. Sent by both ends, so it arrives even if one announce is lost.
			sendRosterTo(addr)
		}
		// Kick off the post-quantum handshake right away so the PQ layer is up
		// within one round-trip (not waiting for the 20s keepalive tick).
		if s != nil && s.Established() && pqEnabled && pqInitiator(s.peerStatic) && !pqReady(s.peerStatic) {
			if offer := buildPQOffer(s.peerStatic); offer != nil {
				_ = sendPacket(GlobalConn, addr, s, offer)
			}
		}
		return
	}
	// Lost a race to another goroutine, or lost the simultaneous-init
	// tiebreak (the responder path is completing the handshake): not a
	// real failure. Stay silent and don't increment back-off.
	if errors.Is(err, ErrHandshakeInProgress) || errors.Is(err, ErrHandshakeAborted) {
		return
	}
	log.Printf("handshake to %s failed: %v", annPeer, err)
	GlobalSessions.RecordFailure(addr)
}

// announceAndConnect announces to every tracker and spawns handshake
// attempts for each peer returned. Returns the minimum tracker interval
// reported.
//
// The announced port is taken from pubEndpoint (our STUN-discovered
// reflexive endpoint) when available, NOT the local listen port. This is
// critical: when NAT remaps source ports — common on CGNAT and some
// consumer routers — our public-facing port differs from the local port.
// Peers must connect to us at the public-facing port, so that's what we
// publish to the tracker.
func announceAndConnect(trackers []string, infoHash []byte, peerID string,
	port int, pubEndpoint string, kp keypair, psk []byte, passive bool) int {

	// A CONFIGURED public candidate wins over the STUN-observed IP.
	//
	// STUN reports where our packets APPEAR TO COME FROM, which is not always
	// where we can be REACHED. The case that breaks badly: a Kubernetes pod
	// published on a hostPort, in a cluster whose egress leaves through a
	// different node than the one the pod runs on. STUN then reports the
	// egress node's address, the pod announces it, and every peer dials a
	// machine that has no DNAT rule for this pod — so they all fall back to
	// relay while the endpoint looks perfectly plausible in the dashboard.
	//
	// An operator-supplied candidate (EXTRA_CANDIDATES) is a deliberate
	// statement of "this is where I am reachable", so it outranks inference.
	if h := firstPublicExtraCandidateHost(); h != "" && h != publicIPOnly() {
		if pubEndpoint != "" {
			log.Printf("[announce] using configured public address %s instead of the STUN-observed %s "+
				"(STUN sees our egress, which is not where our inbound port lives)", h, publicIPOnly())
		}
		pubEndpoint = net.JoinHostPort(h, strconv.Itoa(port))
	}

	announcePort := port
	// A CONFIGURED inbound port wins outright: it was set up on purpose and is
	// stable, whereas the reflexive port is only whatever the NAT happened to
	// pick for the STUN probe. Behind a masquerading CNI those differ on every
	// destination, so announcing the observed one publishes an endpoint that
	// can never be reached.
	if advertisePort > 0 {
		announcePort = advertisePort
	} else if pubEndpoint != "" {
		if _, portStr, err := net.SplitHostPort(pubEndpoint); err == nil {
			if p, err := strconv.Atoi(portStr); err == nil && p > 0 {
				announcePort = p
			}
		}
	}
	if passive {
		announcePort = 0
	}

	// Announce to trackers CONCURRENTLY (bounded). Sequential announces
	// took minutes across a long tracker list — each dead tracker costs
	// 5-10s of timeout — which delayed peer discovery so badly that the
	// two sides' hole-punch windows never overlapped.
	var (
		respMu      sync.Mutex
		seenPeers   = map[string]struct{}{}
		minInterval int
	)
	// Tracker discovery can be switched off from the node's settings while the
	// list is kept (see trackers.go). Checked here, at the announce, rather
	// than by emptying the list -- so turning it back on needs no retyping,
	// and an operator relying on the DHT or a rendezvous server can stop
	// publishing this node's address to public trackers.
	if !trackersEnabled() {
		return 0
	}
	sem := make(chan struct{}, 20)
	var wg sync.WaitGroup
	for _, tr := range trackers {
		tr := tr
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()

			var trResp TrackerResponse
			var err error
			if strings.HasPrefix(strings.ToLower(tr), "udp://") {
				trResp, err = doUDPTrackerAnnounce(tr, infoHash, peerID, announcePort)
			} else {
				trResp, err = doHTTPTrackerAnnounce(tr, infoHash, peerID, announcePort)
			}
			if err != nil {
				log.Printf("tracker %s failed, skipping: %v", tr, err)
				return
			}

			log.Printf("tracker %s interval=%ds peers=%d", tr, trResp.Interval, len(trResp.Peers))

			var fresh []string
			respMu.Lock()
			if trResp.Interval > 0 && (minInterval == 0 || trResp.Interval < minInterval) {
				minInterval = trResp.Interval
			}
			for _, p := range trResp.Peers {
				if !isValidPeer(p) || isSelf(p, pubEndpoint, port) {
					continue
				}
				if _, dup := seenPeers[p]; dup {
					continue
				}
				seenPeers[p] = struct{}{}
				fresh = append(fresh, p)
			}
			respMu.Unlock()

			for _, p := range fresh {
				// Remember the peer for the hole-punch retry loop AND
				// try immediately.
				addKnownPeer(p)
				go connectToPeer(p, kp, psk)
			}
		}()
	}
	wg.Wait()
	return minInterval
}

// localDiscoveryPort derives a stable LAN broadcast port from the infohash
// so that nodes on the same network automatically find the right port without
// any configuration. Range 40000-49999.
func localDiscoveryPort(infoHash []byte) int {
	return 40000 + (int(infoHash[0])<<8|int(infoHash[1]))%10000
}

// startLocalDiscovery broadcasts this node's presence on the LAN (how often: see
// lanPace) and connects to any overlay peer it hears from. This solves the NAT hairpin
// problem when two nodes share the same public IP — they find each other via
// their private LAN addresses instead of going through the router.
//
// Beacon format (plain text, no auth needed — the Noise handshake provides
// authentication):
//
//	OVLY1:<hex_infohash>:<udp_port>\n
func startLocalDiscovery(infoHash []byte, udpPort int, kp keypair, psk []byte) {
	discPort := localDiscoveryPort(infoHash)
	infoHashHex := hex.EncodeToString(infoHash)
	beacon := fmt.Sprintf("OVLY1:%s:%d\n", infoHashHex, udpPort)

	// Listen for beacons from peers on the same LAN.
	listenAddr := &net.UDPAddr{IP: net.IPv4zero, Port: discPort}
	ln, err := net.ListenUDP("udp4", listenAddr)
	if err != nil {
		log.Printf("[local-discovery] listen on :%d failed: %v (LAN discovery disabled)", discPort, err)
		return
	}
	log.Printf("[local-discovery] listening on :%d (infohash %s)", discPort, infoHashHex[:8])

	// Receiver goroutine.
	go func() {
		buf := make([]byte, 256)
		// Per-sender reply damping (receiver is single-threaded — plain map).
		lastReply := map[string]time.Time{}
		for {
			n, raddr, err := ln.ReadFromUDP(buf)
			if err != nil {
				return
			}
			line := strings.TrimSpace(string(buf[:n]))
			// Format: OVLY1:<infohash>:<port>
			parts := strings.Split(line, ":")
			if len(parts) != 3 || parts[0] != "OVLY1" {
				continue
			}
			if parts[1] != infoHashHex {
				// Different overlay network — ignore.
				continue
			}
			peerPort, err := strconv.Atoi(parts[2])
			if err != nil || peerPort <= 0 || peerPort > 65535 {
				continue
			}
			// Use the sender's LAN IP with the port they advertised.
			peerAddr := net.JoinHostPort(raddr.IP.String(), strconv.Itoa(peerPort))
			// Don't connect to ourselves.
			if peerPort == udpPort {
				localIPs := localInterfaceIPs()
				isSelfIP := false
				for _, lip := range localIPs {
					if lip == raddr.IP.String() {
						isSelfIP = true
						break
					}
				}
				if isSelfIP {
					continue
				}
			}
			addKnownPeer(peerAddr)
			// The beacon repeats. Skip (and don't log) if we already
			// have a live session to this peer — otherwise it spams the log and
			// re-kicks a connect that just no-ops.
			if ua, err := net.ResolveUDPAddr("udp", peerAddr); err == nil {
				if GlobalSessions.GetByAddr(ua).Established() {
					continue
				}
			}
			// Reply with our own beacon (unicast, damped to one per sender
			// per 5s) so discovery converges even when only ONE side's probes
			// get through — e.g. an iPhone that heard our sweep/broadcast but
			// whose own probes were lost (iOS can't broadcast at all without
			// Apple's multicast entitlement).
			if t, ok := lastReply[raddr.IP.String()]; !ok || time.Since(t) > 5*time.Second {
				lastReply[raddr.IP.String()] = time.Now()
				_, _ = ln.WriteToUDP([]byte(beacon), &net.UDPAddr{IP: raddr.IP, Port: discPort})
			}
			log.Printf("[local-discovery] found LAN peer %s", peerAddr)
			go connectToPeer(peerAddr, kp, psk)
		}
	}()

	// Broadcaster goroutine — send to 255.255.255.255.
	go func() {
		broadcastAddr := &net.UDPAddr{
			IP:   net.IPv4bcast,
			Port: discPort,
		}
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		var pace lanPace
		var last time.Time
		for range ticker.C {
			if now := time.Now(); now.Sub(last) < pace.beacon(now) {
				continue
			} else {
				last = now
			}
			// Use a fresh socket per broadcast to avoid send/recv
			// collision on the same fd.
			bc, err := net.DialUDP("udp4", nil, broadcastAddr)
			if err != nil {
				continue
			}
			pinAuxUDPSocket(bc) // keep LAN discovery off the VPN routes
			enableBroadcast(bc)
			bc.SetDeadline(time.Now().Add(time.Second))
			bc.Write([]byte(beacon))
			bc.Close()
			// Also send to each interface's subnet-directed broadcast
			// (e.g. 192.168.20.255). Some APs/switches drop the limited
			// 255.255.255.255 broadcast but pass subnet-directed ones.
			for _, ba := range subnetBroadcastAddrs() {
				sc, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: ba, Port: discPort})
				if err != nil {
					continue
				}
				pinAuxUDPSocket(sc) // keep LAN discovery off the VPN routes
				enableBroadcast(sc)
				sc.SetDeadline(time.Now().Add(time.Second))
				sc.Write([]byte(beacon))
				sc.Close()
			}
		}
	}()

	// Unicast sweep goroutine — reaches peers that can't hear broadcast at
	// all. iOS 14+ blocks sending AND receiving UDP broadcast unless the app
	// holds Apple's restricted multicast entitlement, and some APs filter
	// broadcast frames ("AP/client isolation" light). So probe every host
	// on our directly-attached /24-or-smaller subnets with the same beacon as
	// plain unicast, which is never filtered by iOS. A phone that hears it
	// connects back exactly as it would for a broadcast beacon.
	go func() {
		// Two paced passes per sweep: Wi-Fi (especially phone radios in
		// power-save) drops bursts of small UDP, so a single probe per host
		// per sweep made discovery hit-or-miss.
		sweep := func() {
			targets := sweepTargets()
			if len(targets) == 0 {
				return
			}
			// One throwaway socket per sweep, pinned like the broadcaster so
			// probes never get routed into our own (or any) VPN tunnel.
			sc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
			if err != nil {
				return
			}
			pinAuxUDPSocket(sc) // keep LAN discovery off the VPN routes
			for pass := 0; pass < 2; pass++ {
				for _, dst := range targets {
					_, _ = sc.WriteToUDP([]byte(beacon), &net.UDPAddr{IP: dst, Port: discPort})
					time.Sleep(2 * time.Millisecond) // pace: don't burst the AP
				}
				time.Sleep(time.Second)
			}
			sc.Close()
		}
		// Cadence: see lanPace.
		time.Sleep(2 * time.Second)
		sweepNo := 0
		var pace lanPace
		for {
			sweepNo++
			targets := sweepTargets()
			sweep()
			// Periodic, self-explaining status. LAN discovery used to fail
			// completely silently: if no beacon was ever heard and no sweep
			// reply came back, the log said nothing at all and the only symptom
			// was two devices on one Wi-Fi staying relayed forever. There is no
			// way to tell "the AP is filtering us", "we are alone on this
			// subnet" and "discovery never started" apart without this line.
			if sweepNo%6 == 0 || sweepNo == 1 {
				log.Printf("[local-discovery] status: %d sweep target(s) on our subnet(s), established LAN peer=%v (port %d)",
					len(targets), hasEstablishedLANPeer(), discPort)
				if len(targets) == 0 {
					log.Printf("[local-discovery] no sweep targets — no usable IPv4 subnet found; LAN peers can only be reached via relay")
				}
			}
			for done := time.Now(); time.Since(done) < pace.sweep(time.Now()); {
				time.Sleep(5 * time.Second)
			}
		}
	}()
}

// lanPace is how often this node calls out on its own network.
//
// Every call reaches every device there. A broadcast wakes all phones on the
// Wi-Fi, and a sweep makes the router ask for each unused address by broadcast
// too. Doing that every 5 and 30 seconds, all day, from every node, cost the
// phones in the house more battery than their own overlay traffic.
//
// It is the NEW device that has to be found, and that one calls out fast by
// itself: a node that has just started, woken up or changed network, and a phone
// when it connects, changes network or its app is opened. The others hear it and
// answer.
type lanPace struct {
	nets  string    // our networks when we last looked
	since time.Time // and since when we have been on them
	seen  time.Time // when we last looked: a long gap means that we were asleep
}

const (
	lanFastFor      = 2 * time.Minute
	lanBeaconFast   = 5 * time.Second
	lanBeaconSlow   = time.Minute
	lanSweepFast    = 5 * time.Second
	lanSweepAlone   = time.Minute // without any peer: somebody may be there
	lanSweepSettled = 15 * time.Minute
)

func (p *lanPace) fast(now time.Time) bool {
	var nets []string
	for _, n := range localIPv4Nets() {
		nets = append(nets, n.String())
	}
	sort.Strings(nets)
	now = now.Round(0) // wall clock: the monotonic one stops while asleep
	if key := strings.Join(nets, ","); key != p.nets || now.Sub(p.seen) > time.Minute {
		p.nets, p.since = key, now
	}
	p.seen = now
	return now.Sub(p.since) < lanFastFor
}

func (p *lanPace) beacon(now time.Time) time.Duration {
	if p.fast(now) || connectedPeers() == 0 {
		return lanBeaconFast
	}
	return lanBeaconSlow
}

func (p *lanPace) sweep(now time.Time) time.Duration {
	switch {
	case p.fast(now):
		return lanSweepFast
	case connectedPeers() == 0:
		return lanSweepAlone
	}
	return lanSweepSettled
}

// connectedPeers counts the established sessions.
func connectedPeers() int {
	if GlobalSessions == nil {
		return 0
	}
	return len(GlobalSessions.EstablishedAddrs())
}

// localIPv4Nets returns the IPv4 subnet of every up, non-virtual interface.
//
// CACHED, because this is no longer a cold-path helper. isAttachedLANAddr —
// and through it isPrivateUDPAddr — calls it to decide whether an endpoint is
// on a directly-attached network, and those run inside the ip_learning write
// lock on the packet path and inside the peer-list sort comparator. The
// uncached form issues a routing-table syscall (sysctl NET_RT_IFLIST on
// macOS/BSD, a netlink dump on Linux) and allocates on every call; doing that
// per packet and per comparison stalled the data path and made the peer list
// API crawl. Interface addresses change on the order of seconds at worst (a
// Wi-Fi roam or a DHCP renew), so a short TTL costs nothing in accuracy.
const localNetsCacheTTL = 2 * time.Second

var (
	localNetsMu  sync.Mutex
	localNetsVal []*net.IPNet
	localNetsAt  time.Time
)

func localIPv4Nets() []*net.IPNet {
	localNetsMu.Lock()
	defer localNetsMu.Unlock()
	if time.Since(localNetsAt) < localNetsCacheTTL && localNetsVal != nil {
		return localNetsVal
	}
	localNetsVal = scanLocalIPv4Nets()
	localNetsAt = time.Now()
	return localNetsVal
}

func scanLocalIPv4Nets() []*net.IPNet {
	var out []*net.IPNet
	ifaces, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || isVirtualInterface(iface.Name) {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok || ipnet.IP.IsLoopback() || ipnet.IP.To4() == nil {
				continue
			}
			out = append(out, ipnet)
		}
	}
	return out
}

// hasEstablishedLANPeer reports whether any established session's endpoint is
// on one of our directly-attached subnets (i.e. LAN discovery already worked).
func hasEstablishedLANPeer() bool {
	if GlobalSessions == nil {
		return false
	}
	nets := localIPv4Nets()
	if len(nets) == 0 {
		return false
	}
	for _, addr := range GlobalSessions.EstablishedAddrs() {
		ip := addr.IP.To4()
		if ip == nil {
			continue
		}
		for _, n := range nets {
			if n.Contains(ip) {
				return true
			}
		}
	}
	return false
}

// sweepTargets returns every host address on our attached subnets that are
// /24 or smaller (≤254 hosts), excluding our own IPs and the network and
// broadcast addresses. Larger subnets are skipped — sweeping a /16 would be
// 65k packets.
func sweepTargets() []net.IP {
	self := map[string]bool{}
	for _, ip := range localInterfaceIPs() {
		self[ip] = true
	}
	// A sleeping phone we already have a session with: don't wake it.
	if GlobalSessions != nil {
		for _, a := range GlobalSessions.EstablishedAddrs() {
			if GlobalSessions.GetByAddr(a).quietEvery() > 0 {
				self[a.IP.String()] = true
			}
		}
	}
	var out []net.IP
	for _, n := range localIPv4Nets() {
		ones, bits := n.Mask.Size()
		if bits != 32 {
			continue
		}
		if ones < 24 {
			// Wide LAN (/16, /22, multi-VLAN Wi-Fi): sweeping 65k hosts is a
			// non-starter, but SKIPPING (the old behavior) meant no unicast
			// discovery at all — fatal for iOS, which can't send or receive
			// broadcast, so a phone and a Mac on a wide subnet could NEVER
			// find each other (the tracker path can't help: same-site public
			// endpoints are hairpin traps and are deliberately not dialed).
			// Sweep the /24 slice around our own address instead — devices
			// on the same AP almost always land in the same DHCP range.
			ones = 24
		}
		ip4 := n.IP.To4()
		if ip4 == nil {
			continue
		}
		base := uint32(ip4[0])<<24 | uint32(ip4[1])<<16 | uint32(ip4[2])<<8 | uint32(ip4[3])
		base &= ^uint32(0) << (32 - ones)
		size := uint32(1) << (32 - ones)
		for i := uint32(1); i < size-1; i++ {
			v := base + i
			ip := net.IPv4(byte(v>>24), byte(v>>16), byte(v>>8), byte(v)).To4()
			if self[ip.String()] {
				continue
			}
			out = append(out, ip)
		}
	}
	return out
}

// localInterfaceIPs returns all non-loopback addresses on this machine — IPv6
// as well as IPv4.
//
// It used to be v4-only, and that silently disabled two things for every IPv6
// path. rememberSelfEndpointsAt records "every address this host answers on"
// so a stale tracker/PEX record of ourselves is recognised as a ghost rather
// than dialled as a peer; with v6 omitted, our own v6 endpoint was never
// remembered and every restart left a ghost of it that we then punched at.
// handlePeerExchange uses the same list to avoid dialling itself when a
// same-site peer gossips our address back to us. Both now cover v6.
func localInterfaceIPs() []string {
	var out []string
	ifaces, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil || ip.IsLoopback() {
				continue
			}
			if ip4 := ip.To4(); ip4 != nil {
				out = append(out, ip4.String())
				continue
			}
			// Link-local (fe80::) is excluded deliberately: it is scoped to an
			// interface, is never announced, and would only add noise.
			if ip.IsGlobalUnicast() && !ip.IsLinkLocalUnicast() {
				out = append(out, ip.String())
			}
		}
	}
	return out
}

// isVirtualInterface reports whether an interface is a virtual/overlay device
// we must NOT use for LAN discovery or as a transport candidate — ZeroTier,
// Tailscale, WireGuard, Docker/bridges, and our own tun. Broadcasting or
// advertising on these makes APGO recursively discover itself across another
// overlay (e.g. ZeroTier), which we never want.
func isVirtualInterface(name string) bool {
	n := strings.ToLower(name)
	prefixes := []string{
		"zt",         // ZeroTier (Linux)
		"feth",       // ZeroTier (macOS)
		"tailscale",  // Tailscale
		"utun",       // macOS tun (our overlay + other VPNs)
		"tun", "tap", // generic tun/tap
		"ovl",                                                      // our overlay interface
		"apg",                                                      // our other networks' interfaces (multinet.go)
		"wg",                                                       // WireGuard
		"docker", "br-", "veth", "virbr", "cni", "flannel", "cali", // containers/bridges
		"ppp", "ipsec", "gpd0", "tap-",
	}
	for _, p := range prefixes {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	return false
}

// subnetBroadcastAddrs returns the directed broadcast address of every
// non-loopback physical IPv4 interface (e.g. 192.168.20.255 for 192.168.20.203/24).
// Used as a fallback for LAN peer discovery on networks that drop
// 255.255.255.255. Virtual/overlay interfaces are excluded.
func subnetBroadcastAddrs() []net.IP {
	var out []net.IP
	ifaces, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagBroadcast == 0 {
			continue
		}
		if isVirtualInterface(iface.Name) {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok || ipnet.IP.IsLoopback() {
				continue
			}
			ip4 := ipnet.IP.To4()
			if ip4 == nil {
				continue
			}
			mask := ipnet.Mask
			if len(mask) != 4 {
				continue
			}
			bc := make(net.IP, 4)
			for i := 0; i < 4; i++ {
				bc[i] = ip4[i] | ^mask[i]
			}
			out = append(out, bc)
		}
	}
	return out
}

func main() {
	if isCLI(os.Args) {
		os.Exit(runCLI(clientCLI(), os.Args[1:]))
	}
	// Secondary-network child instances tag every log line so the shared log
	// stays readable when several networks write to it (see multinet.go).
	if id := os.Getenv("APGO_NET_CHILD"); id != "" {
		log.SetPrefix("[net:" + id + "] ")
	}
	// Survive losing stdout/stderr (a dead conmon, a closed terminal): see
	// logout.go. Must come before the first log line.
	ignoreSIGPIPE()
	log.SetOutput(newLogWriter(nil))
	// Optional file logging: when LOG_FILE is set (the admin dashboard tails
	// this shared file), mirror all log output to it in addition to stderr so
	// `docker logs` still works.
	if lf := os.Getenv("LOG_FILE"); lf != "" {
		if f, ferr := os.OpenFile(lf, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); ferr == nil {
			log.SetOutput(newLogWriter(f))
		} else {
			log.Printf("[log] cannot open LOG_FILE %s: %v", lf, ferr)
		}
	}

	// Run ahead of other work on the host, so overlay packets are not left
	// waiting for a CPU (prio_linux.go).
	raiseProcessPriority()

	// Before the first state file is read.
	initStateKey()

	cfg, err := loadConfig()
	if err != nil {
		log.Fatalf("load config: %v", err)
	}

	// If the node has no network identity (no config file, no env/secret), fall
	// back to persisted web-setup, and if still unconfigured, serve the setup API
	// and wait for the admin dashboard to configure it (parity with the macOS app).
	applySetupFile(cfg)
	// An admin-signed network-name/PSK rotation (compromise recovery) overrides
	// the base config; applied before we decide whether we're configured.
	applyNetConfigFile(cfg)
	if needsSetup(cfg) {
		runSetupServerAndWait(os.Getenv("CONTROL_SOCKET")) // persists config + exits to restart configured
	}
	// Used by the admin control server to derive a peer's overlay IP from its
	// static key when no announced mapping is known yet.
	overlayCIDR = cfg.OverlayCIDR
	// Join details, exposed on the local control socket so an authenticated admin
	// panel can render a "join QR" for phones. Never leaves the localhost socket.
	gNetworkName = cfg.NetworkName
	setCurrentNetwork(cfg.NetworkName)
	gPSKString = cfg.PSK
	// Discovery (trackers, DHT, rendezvous): file + env are the base layer;
	// the panel's node settings and admin-signed records are merged over it
	// in discovery.go, once the node key is known (see recomputeDiscovery
	// below).
	setDiscoveryBase(cfg)
	// Tracker management (admin UI add/remove): the managed file, when present, is
	// authoritative over the config list.
	gConfigTrackers = cfg.Trackers
	gTrackerFile = cfg.TrackerListFile
	if gTrackerFile == "" {
		gTrackerFile = trackerFilePath()
	}
	// Hybrid post-quantum layer (ON by default — quantum-safe by default).
	pqEnabled = cfg.PostQuantum
	if v := os.Getenv("POST_QUANTUM"); v != "" {
		pqEnabled = v == "1" || v == "true" || v == "yes"
	}
	// Quantum-resistant handshake auth (XXpsk0). ON by default; must match on
	// every node — disable only for fleets with builds that predate it.
	pqAuth = cfg.PQAuth
	if v := os.Getenv("PQ_AUTH"); v != "" {
		pqAuth = v == "1" || v == "true" || v == "yes"
	}
	if pqAuth {
		log.Printf("[handshake] quantum-resistant PSK authentication ENABLED (XXpsk0) — all nodes must match")
	}
	applyIPBindingConfig(cfg.IPBinding)
	zeroTrustSet := cfg.ZeroTrust || envTruthy(os.Getenv("ZERO_TRUST"))
	selectTrustDir(cfg.NetworkName, cfg.AdminKeyFP, zeroTrustSet)
	applyAdminKeyPin(cfg.AdminKeyFP)
	// After the pin: a trust directory may say "follow the network", and a node
	// told to require zero trust itself still does.
	if zeroTrustSet {
		ztLocalRequired.Store(true)
		log.Printf("[zt] zero-trust rules required by local configuration")
	}
	// Dual-stack IPv6 transport (on by default). Must be set BEFORE udpListener.
	ipv6Enabled = ipv6FromConfig(cfg.IPv6, os.Getenv("IPV6"))
	// A panel-set persisted override (NODE_SETTINGS_FILE) is authoritative and
	// wins over config/env, so a toggle in any admin panel survives restarts.
	applyNodeSettings()
	if ipv6Enabled {
		log.Printf("[transport] IPv6 dual-stack ENABLED (direct v6 where available; overlay stays IPv4)")
	} else {
		log.Printf("[transport] IPv6 disabled — transport is IPv4 only")
	}

	// An admin-signed network policy (set from any admin panel) overrides the
	// local post_quantum default, so PQ can be toggled network-wide.
	applyPolicyFile()
	// Keeps an automatically-budgeted public relay at 80% of this node's
	// estimated capacity (relayshare.go). Harmless when no relay is running.
	startRelayShareGovernor()
	go warnOpenNetwork()
	if pqEnabled {
		log.Printf("[pq] hybrid post-quantum layer ENABLED (ML-KEM-768 over classical Noise)")
	}

	// Optional factory reset: wipe any persisted admin key/password state BEFORE
	// loading it, so a node can be started truly fresh even when its Docker
	// volume survived a `compose down`. Trigger with APGO_RESET_ADMIN=1 or by
	// dropping a file named RESET_ADMIN next to the sealed key. NOTE: to start
	// the whole NETWORK over, reset every node together (or rotate network_name)
	// — a peer that still holds the old key keeps offering it (adminoffer.go).
	factoryResetAdminIfRequested()

	// Load the trusted admin public key, then any persisted network-wide
	// revocations (re-verified against that key) before traffic starts.
	loadAdminPublicKey()
	// Admission approvals persist alongside revocations; default to the state dir
	// so admission control survives restarts even without explicit config.
	approvalsFile := os.Getenv("APPROVALS_FILE")
	if approvalsFile == "" {
		approvalsFile = "/state/approvals.json"
	}
	// Zero-trust records (delegations, device certificates, mode, access
	// rules): right after the admin key, and BEFORE the other signed stores,
	// because any of those may be signed by a delegate (ztcore.go).
	if os.Getenv("ZT_STATE_FILE") == "" && ztTrustDir() == "" {
		_ = os.Setenv("ZT_STATE_FILE", filepath.Join(filepath.Dir(approvalsFile), "zt-state.json"))
	}
	loadZTState()
	startTrustEnroller(cfg.NetworkName)
	if rf := os.Getenv("REVOCATIONS_FILE"); rf != "" {
		revocations.load(rf)
	}
	if pf := os.Getenv("PROVISIONS_FILE"); pf != "" {
		provisions.load(pf)
	}
	approvals.load(approvalsFile)
	// Adopt a previously-received sealed (password-encrypted) admin key so any
	// node's admin panel can sign with the admin password.
	loadSealedAdminKey()
	// Friendly name: config or FRIENDLY_NAME env (a signed provision can override
	// it below and at runtime).
	myFriendlyName = sanitizeName(cfg.FriendlyName)
	if env := strings.TrimSpace(os.Getenv("FRIENDLY_NAME")); env != "" {
		myFriendlyName = sanitizeName(env)
	}

	// Key must be loaded BEFORE the TUN is created: when no explicit
	// tun.address_cidr is configured, this node's overlay IP is derived
	// from its public key inside overlay_cidr.
	kp, err := loadOrCreateKey(cfg.NodePrivateKey)
	if err != nil {
		log.Fatalf("key: %v", err)
	}
	psk, err := parsePSK(cfg.PSK)
	if err != nil {
		log.Fatalf("psk: %v", err)
	}
	// Publish key + PSK for the control-frame handlers (coordinated connect).
	gKP = kp
	gPSK = psk

	// Now that our static key is known, apply any persisted per-node PQ policy
	// that targets this node.
	recomputeSelfPolicy()
	// Restore admin-signed per-node config (DHT / relay / exit duty and their
	// bandwidth budgets) before the transport starts, so a rebooted node keeps
	// what an admin gave it. This needs both keys: the admin key to verify the
	// records and our own to know which one is ours. It used to run before
	// either was loaded, so nothing was applied, and since the record was then
	// already stored, a peer repeating it was ignored as well.
	loadNodeConfigs()
	// ...and settle discovery: config/env, this node's panel settings and any
	// persisted admin-signed record (for this node or the whole network),
	// BEFORE the first announce, so a node told to stop using public trackers
	// does not announce to them once on every restart.
	recomputeDiscovery()

	// Apply any persisted admin-assigned overlay address / friendly name for this
	// node before the TUN address is chosen.
	adoptSelfProvisionAtStartup(cfg, kp.pub)
	if cfg.FriendlyName != "" {
		myFriendlyName = sanitizeName(cfg.FriendlyName)
	}

	if cfg.Tun.AddressCIDR == "" {
		if cfg.OverlayCIDR == "" {
			log.Fatalf("config: set overlay_cidr (or an explicit tun.address_cidr / OVERLAY_ADDRESS)")
		}
		derived, err := deriveOverlayIP(cfg.OverlayCIDR, kp.pub)
		if err != nil {
			log.Fatalf("derive overlay IP: %v", err)
		}
		cfg.Tun.AddressCIDR = derived
		addrAutoDerived = true // eligible for conflict self-healing (address hop)
		log.Printf("[overlay] TUN address %s (auto-derived from node key)", cfg.Tun.AddressCIDR)
	} else {
		// Static assignment. Allow a bare IP by inheriting the mask from
		// overlay_cidr (default /24) so operators can write just
		// OVERLAY_ADDRESS=10.22.55.2.
		if !strings.Contains(cfg.Tun.AddressCIDR, "/") {
			ones := 24
			if cfg.OverlayCIDR != "" {
				if _, ipnet, err := net.ParseCIDR(cfg.OverlayCIDR); err == nil {
					ones, _ = ipnet.Mask.Size()
				}
			}
			cfg.Tun.AddressCIDR = fmt.Sprintf("%s/%d", cfg.Tun.AddressCIDR, ones)
		}
		log.Printf("[overlay] TUN address %s (static)", cfg.Tun.AddressCIDR)
	}

	// SINGLE-INSTANCE GUARD, before anything with side effects.
	//
	// startControlServer already refuses to start when the control socket
	// answers — but it runs AFTER the TUN is created, the node key is
	// generated and the UDP port is bound. So a second instance would create
	// and configure a utun, mint a fresh X25519 identity, then discover the
	// conflict and exit, leaving the interface behind and the key file
	// possibly overwritten. Every retry leaked another utun.
	//
	// Two supervisors legitimately try to start this client: the boot
	// LaunchDaemon (KeepAlive) and the menu-bar app's Connect. Whichever is
	// second must be a clean no-op, not a partial start.
	if sock := os.Getenv("CONTROL_SOCKET"); anotherClientIsLive(sock) {
		log.Printf("[startup] another overlay client is already running (control socket %s is live) — exiting quietly.", sock)
		return
	}

	if err := createAndConfigureTUN(cfg); err != nil {
		log.Fatalf("create TUN: %v", err)
	}
	tunIF = globalTunIF

	// SOCKS5 proxy. Started AFTER the TUN and its route exist: the default
	// dialer is the kernel's, so a connection to an overlay address only
	// resolves once 10.x.y.0/24 points at the tunnel. Starting it earlier
	// would leave a window where the port is open and every dial fails.
	rememberSocks5Config(cfg)
	startSocks5(cfg)

	// This node's own overlay IP (package-level, set before any traffic
	// goroutine starts). Used to (a) tag keepalives and announces, (b)
	// filter inbound packets so only traffic addressed to us reaches the
	// TUN, and (c) detect address conflicts.
	if ip, _, err := net.ParseCIDR(cfg.Tun.AddressCIDR); err == nil && ip.To4() != nil {
		setMyOverlayIP(ip.To4().String())
	}
	// Copies of this node's service on other nodes (replicas.go). After our
	// own address is known: the announce names it.
	initReplicas(cfg)

	udpConn, port, err := bindListenPort(cfg)
	if err != nil {
		log.Fatalf("udp listen: %v", err)
	}
	defer udpConn.Close()
	myUDPPort = port
	// Say plainly whether this node has a NAT-free path available. Done here,
	// once the port is settled, so the addresses logged are the real ones.
	reportIPv6Reachability(port)

	GlobalSessions = NewSessionTable(udpConn)
	sessions = GlobalSessions
	GlobalConn = udpConn

	// Admin control socket (a unix socket on the shared volume) — lets the
	// separate overlay-admin container list and revoke sessions. Disabled
	// unless CONTROL_SOCKET is set; the compose file sets it.
	if sock := os.Getenv("CONTROL_SOCKET"); sock != "" {
		go startControlServer(sock)
	}

	// Secondary networks (guest networks): load any admin-signed share records,
	// re-apply the ones that target this device, then start one supervised
	// child instance per enabled secondary network. No-ops in child instances.
	netShares.load()
	applyStoredNetSharesAtStartup()
	startNetSupervisor(cfg)

	// Exit-node / full-VPN outproxy setup (NAT if we're an exit; selection loop
	// if we route our traffic through one). A panel-set exit pin persisted in
	// node settings overrides the file/env config, like the IPv6 toggle.
	if s := loadNodeSettings(); s.ExitPeer != nil {
		cfg.ExitPeer = *s.ExitPeer
	}
	initExit(cfg)
	go exitSelectionLoop()
	go routeProbeLoop()
	// Measures every service owner and its copies, and expires stale ones
	// (replicas.go). Idle when there are none.
	go replicaProbeLoop()

	// Full-VPN mode: keep the transport socket out of the tunnel (so encrypted
	// UDP to peers never loops back into the TUN), then steer internet-bound
	// traffic into the TUN. On Linux only with vpn_routes.
	// (fulltunnel.go — the same path the control API uses to switch it live.)
	prepareFullTunnel()
	if usingExit() {
		_ = applyUseExit(true, udpConn)
	}

	// Overlay/LAN subnet collision: a mesh whose overlay CIDR equals the
	// physical LAN's subnet half-works in confusing ways (wrong-looking peer
	// IPs, exits that NAT fine but can't route replies back into the tunnel).
	// Nothing in the data path can fix a config like that — detect it and
	// surface it in the log and every dashboard.
	// Two overlay clients in ONE network namespace (hostNetwork alongside an
	// existing client) would otherwise install two identical connected routes
	// for the overlay subnet, and the kernel would choose between them
	// arbitrarily. Detect that and switch to /32 + source-based policy
	// routing so both coexist. No-op when this is the only client here.
	setupOverlayCoexistence(cfg.Tun.AddressCIDR)

	if overlayLANConflict = detectOverlayLANConflict(); overlayLANConflict != "" {
		log.Printf("[config] WARNING: %s — pick an overlay subnet your networks don't use (e.g. 10.66.0.0/24), or overlay and LAN traffic will be indistinguishable and exit-node return routing will break", overlayLANConflict)
	}

	// When an admin assigns this node a new overlay IP, apply it live and
	// silently — the client already holds the interface, so no restart, prompt,
	// or privilege re-elevation is needed.
	onPendingAddress = func(a string) { applyAddressLive(a) }

	log.Printf("[config] compression=%v", compressionCfg.Enabled)

	passive := cfg.TrackerMode == "passive"
	if passive {
		log.Printf("[config] tracker_mode=passive (announcing port=0, polling every %ds)", cfg.MinAnnounceIntervalSeconds)
	} else {
		log.Printf("[config] tracker_mode=bootstrap (announcing port=%d)", port)
	}

	// Decrypt path (UDP -> TUN)
	go func() {
		buf := make([]byte, 65535)
		var readErrs int

		// handleTransportPacket is the whole receive path, factored out of
		// the read loop so that a frame arriving over a PUBLIC RELAY
		// CIRCUIT takes byte-for-byte the same path as one that arrived
		// directly — same handshake layer, same admission control, same
		// routing. A second implementation for relayed traffic is exactly
		// how a relayed peer ends up quietly exempt from a security check.
		handleTransportPacket := func(pkt []byte, raddr *net.UDPAddr) {
			if len(pkt) < 1 {
				return
			}
			typ := pkt[0]
			body := pkt[1:]

			delivered := GlobalSessions.Deliver(raddr, typ, body, kp, psk)
			if delivered {
				return
			}

			// Not consumed by the handshake layer → it's data destined
			// for an established session.
			s := GlobalSessions.GetByAddr(raddr)
			if s == nil || !s.Established() {
				// Endpoint roaming (PEX): if this frame authenticates against a
				// known session, that peer moved to a new address — adopt it for
				// an instant reconnect, no tracker round-trip.
				if typ == PktData && GlobalSessions.RoamData(raddr, body) {
					s = GlobalSessions.GetByAddr(raddr)
				}
				if s == nil || !s.Established() {
					// A data packet we can't place: a peer is talking to a session
					// we no longer have (classic post-restart state). Nudge a
					// re-announce/re-punch so we rejoin promptly instead of sitting
					// deaf until someone else initiates. Rate-limited inside; safe
					// (it never answers the sender).
					if typ == PktData {
						GlobalSessions.NudgeRediscovery()
					}
					return
				}
			}
			// While this session is failing, keep a copy: recvPacket decrypts in
			// place and a failed open wipes the buffer, and the second chance
			// below needs the original frame.
			var spare []byte
			if typ == PktData && GlobalSessions.SuspectDesync(s) {
				spare = append([]byte(nil), body...)
			}
			pt, err := recvPacket(s, body)
			viaPeerRoute := false
			if err != nil && spare != nil {
				// A multi-homed peer (two uplinks) sends from either public
				// address under ONE session: try its other sessions before
				// calling this a failure (DecryptViaPeerRoute).
				if alt, apt := GlobalSessions.DecryptViaPeerRoute(raddr, s, spare); alt != nil {
					s, pt, err = alt, apt, nil
					viaPeerRoute = true
				}
			}
			if err != nil {
				// A failed decrypt is usually garbage, forgery, or a replay,
				// so a single failure must never evict the session (a third
				// party that can spoof this peer's address could tear the
				// tunnel down). But when EVERYTHING fails for multiple
				// keepalive intervals the session keys are desynced —
				// NoteDecryptFailure tears down only in that case, forcing a
				// clean re-handshake instead of a minute-long blackhole.
				logDecryptError(raddr.String(), err)
				statRxDecryptFail.Add(1)
				GlobalSessions.NoteDecryptFailure(raddr)
				return
			}
			// Successful decrypt is also liveness; refresh idle timer. Not for
			// a frame opened by another of the peer's sessions: that one was
			// refreshed already, and touching the address's own (failing)
			// session would make a superseded session look alive.
			if !viaPeerRoute {
				GlobalSessions.TouchLastSeen(raddr)
			}
			statRxData.Add(1)
			noteNodeBytes(len(pt))
			// Per-peer accounting. Counted only AFTER the frame authenticates, so
			// forged or replayed packets from a third party cannot inflate a
			// peer's totals — a counter anyone on the internet can drive up is
			// not telemetry, it is a graph of who is attacking you.
			peerStats.AddRx(s.peerStatic, len(pkt))
			// Post-quantum: peel the ML-KEM AEAD layer FIRST (once it's up we wrap
			// EVERYTHING on a direct session — data, relayed/exit packets, and the
			// control frames that gossip the admin key), so both control and data
			// dispatch correctly below.
			if isPQPacket(pt) {
				if s := GlobalSessions.GetByAddr(raddr); s != nil {
					if inner, ok := pqUnwrap(s.peerStatic, pt); ok {
						pt = inner
						pqHealOpened(s.peerStatic)
					} else {
						// COUNTED. This drop used to be completely silent — no log,
						// no counter — so a node whose ML-KEM layer was keyed to a
						// superseded session generation discarded every frame while
						// still reporting a perfectly healthy peer list. A run of
						// these now renegotiates the layer (pqheal.go).
						statRxDropPQ.Add(1)
						pqHealUnopenable(s.peerStatic, raddr)
						return
					}
				} else {
					statRxDropNoSess.Add(1)
					return
				}
			} else if s != nil {
				// Unwrapped frame: from a peer that should be wrapping, a sign
				// it lost the shared ML-KEM key (pqheal.go).
				pqHealClassical(s.peerStatic, raddr, pt)
			}
			// Control frames (addr announces, relay requests, key gossip) ride
			// inside the tunnel with a magic prefix no IPv4 packet can have.
			if bytes.HasPrefix(pt, ctlMagic) {
				statRxCtl.Add(1)
				handleControl(pt[len(ctlMagic):], raddr)
				return
			}

			// ADMISSION CONTROL — enforced here, on the DATA path.
			//
			// Control frames above are deliberately EXEMPT from this: an
			// unapproved peer must still be able to exchange them, because
			// that is how it learns the admin key and its own approval record
			// (see approvals.go). Everything past this point is overlay data,
			// so a peer that is not admitted gets nothing — no TUN delivery,
			// no relay transit, and crucially no ipLearning entry, since
			// learning its overlay IP is what makes the rest of this node
			// willing to route to it.
			//
			// Before this existed, admitted() was consulted in exactly ONE
			// place — control.go's SessionInfo.Approved, i.e. the dashboard
			// badge — so admission control was purely cosmetic: a pending
			// device had full overlay access and could reach every other node
			// through this one's relay paths.
			//
			// Safe by construction on networks that never opted in: admitted()
			// returns true whenever admissionRequired() is false (no admin key
			// set), so this cannot lock anyone out of such a deployment.
			s = GlobalSessions.GetByAddr(raddr)
			if s == nil {
				statRxDropNoSess.Add(1)
				return
			} else if !admissionOK(s.peerStatic, "ingress") {
				statRxDropAdmit.Add(1)
				return
			}

			// Keepalive carrying the sender's overlay IP: [0x00][4-byte IPv4].
			// Learn the mapping so overlay-IP routing stays current even when
			// no data traffic flows (bare 1-byte noops from old versions fall
			// through to the non-IPv4 drop below). The address is only
			// believed if this session's key owns it (ipbinding.go).
			if len(pt) == 5 && pt[0] == 0x00 {
				statRxKeepalive.Add(1)
				srcIP := net.IPv4(pt[1], pt[2], pt[3], pt[4]).String()
				if srcIP == myOverlayIP() {
					if ipBindings.OwnedBy(s.peerStatic, srcIP, false) {
						handleAddrConflict(raddr, srcIP)
					} else {
						statRxDropIPBinding.Add(1)
						ipBindings.noteRejected(s.peerStatic, srcIP)
					}
					return
				}
				if !ipBindings.OwnedBy(s.peerStatic, srcIP, true) {
					statRxDropIPBinding.Add(1)
					return
				}
				ipLearning.Learn(srcIP, raddr)
				notePeerAddress(s.peerStatic, srcIP)
				return
			}
			if !isIPv4Packet(pt) {
				// Noops and other non-IP plaintext. Counted rather than dropped
				// silently: a framing or compression mismatch between builds lands
				// here in bulk and used to be invisible.
				statRxDropNotIPv4.Add(1)
				return
			}
			// SOURCE-ADDRESS BINDING. A peer may only send packets from an
			// overlay address its key owns (or, as our exit node, from internet
			// addresses). Without this any admitted node could forge another
			// node's source address and hijack its return route.
			ifIP := extractIPv4Src(pt)
			if !sourceAllowedFrom(s.peerStatic, ifIP) {
				statRxDropIPBinding.Add(1)
				return
			}
			if inOverlaySubnet(ifIP) {
				ipLearning.Learn(ifIP, raddr)
			}
			// We are an endpoint, not a router. When the sender doesn't yet
			// know which peer owns a destination IP it broadcasts to all
			// established sessions; without this filter every non-addressee
			// writes the packet to its TUN, and any host with IP forwarding
			// enabled re-injects it into the overlay — packets then loop
			// between nodes until TTL expiry (duplicate pings with stepped-
			// down TTLs, ICMP redirects).
			if myOverlayIP() != "" {
				if dst := extractIPv4Dst(pt); dst != "" && dst != myOverlayIP() {
					// As an exit node, forward internet-bound packets to the TUN so
					// the kernel routes + NATs them out (return traffic comes back
					// via the overlay). Otherwise it's not for us — drop it.
					if amExit && isInternetDst(dst) {
						// Internet only: an exit never forwards into its own
						// private networks unless exit_allow_lan (exit.go).
						if !exitForwardAllowed(dst) {
							statRxDropExitPolicy.Add(1)
							return
						}
						// Zero trust: this node's certificate must allow exit
						// duty, and the access rules the peer's internet use.
						if !ztExitForwardAllowed(s.peerStatic, pt) {
							statRxDropExitPolicy.Add(1)
							return
						}
						// Meter it. This is the outbound half of exit traffic:
						// a client's packet heading for the internet on our
						// link and our IP. Over budget, it is dropped here --
						// deliberately silently, as a dropped packet, because
						// that is what a congested link looks like and TCP
						// backs off correctly in response. Sending an ICMP
						// rejection instead would tell an unmetered client to
						// keep hammering.
						if !exitAllowOut(len(pt)) {
							return
						}
						tunIF.Write(pt)
						return
					}
					// Plaintext data addressed to another overlay node is never
					// forwarded. Relayed traffic travels only as end-to-end sealed
					// 'Z' frames (e2erelay.go), so a relay never holds a readable
					// copy; the old raw "return path" forwarding is gone.
					statRxDropNotForUs.Add(1)
					noteNotForUs(dst)
					return
				}
			}

			// THE FRAME IS FOR US — hand it to the OS tunnel.
			//
			// This line is the whole point of the receive path, and it was
			// missing. When the read loop was refactored into
			// handleTransportPacket, every `continue` became a `return`; the
			// delivery was not a statement inside the loop body but its
			// FALL-THROUGH, so there was no `continue` to convert and nothing
			// flagged its absence. The function simply ended after the
			// not-for-us branch and every packet addressed to this node was
			// dropped on the floor.
			//
			// It compiled, every test passed, and the failure was close to
			// invisible: sessions establish, keepalives flow, control traffic
			// works in both directions, sends succeed, routes are learned. Only
			// payload disappears. Outbound looks broken too, because replies
			// arrive and are discarded here rather than reaching ping.
			// statRxDelivered stayed 0 forever, which read as "nothing is
			// arriving" when it actually meant "nothing is being delivered".
			//
			// Guard rails, so this cannot silently regress again: the write
			// error is checked rather than discarded, and datapath_test.go
			// asserts that a frame addressed to this node reaches the TUN.
			//
			// A reply from a service copy we sent a connection to goes up as
			// a reply from the service address the application dialled
			// (replicas.go). The source check above already ran against the
			// copy's own address, which is what the packet carries on the wire.
			// Zero trust: the access rules (or a reply to a connection we
			// opened) must allow it (ztacl.go).
			if !ztIngressAllowed(s.peerStatic, pt) {
				statRxDropAdmit.Add(1)
				return
			}
			replicaRewriteIn(pt)
			statRxDelivered.Add(1)
			if _, err := tunIF.Write(pt); err != nil {
				statTxError.Add(1)
				logTunWriteError(err)
			}
		}
		// Relay-delivered frames re-enter through the same handler.
		gTransportDeliver = handleTransportPacket

		// Demux for every socket that carries overlay traffic. Run dispatchSTUN
		// first — byte[0] overlaps with overlay types (0x01 is both PktMsg1 and
		// the high byte of STUN 0x0101), and dispatchSTUN verifies the magic
		// cookie at bytes 4-7 before claiming a packet.
		//
		// The DHT (dht.go) and the public relay (publicrelay.go) share this
		// socket with the overlay transport. All three demux on the first byte
		// with no ambiguity: overlay frames are 0x01-0x05, relay frames are
		// 0x10, and a KRPC message is always a bencode dict ('d'). Sharing one
		// socket is not a space optimisation — it is what makes the NAT mapping
		// the DHT keeps warm the SAME mapping peers hole-punch to.
		gUDPDemux = func(pkt []byte, raddr *net.UDPAddr) {
			if dispatchSTUN(pkt) {
				return
			}
			if pkt[0] == 'd' {
				dhtHandlePacket(pkt, raddr)
				return
			}
			if pkt[0] == PktRelay {
				handleRelayPacket(pkt, raddr)
				return
			}
			// Public exit nodes (pubexit_*.go): a separate protocol for
			// strangers. It never reaches the overlay handlers below.
			if pkt[0] == PktPubExit {
				handlePubExitPacket(pkt, raddr)
				return
			}
			// NAT-spray probes and replies (natspray.go) are plaintext frames
			// from a peer we have no session with yet — that is the point of
			// them — so they are demuxed here rather than in handleControl,
			// which only sees decrypted session payloads. The PSK-keyed MAC is
			// checked before this node answers anything.
			if isNATSprayDatagram(pkt) {
				handleNATSprayDatagram(pkt, raddr, GlobalConn)
				return
			}
			if !IsOverlayPacket(pkt[0]) {
				return
			}
			handleTransportPacket(pkt, raddr)
		}

		for {
			n, raddr, err := udpConn.ReadFromUDP(buf)
			if err != nil {
				// Intentional shutdown closed the socket — exit cleanly.
				if errors.Is(err, net.ErrClosed) {
					return
				}
				// Transient error: an ICMP port-unreachable surfacing on recv,
				// or the socket hiccuping across a sleep/wake or network change.
				// Do NOT kill the loop — that would leave the client permanently
				// deaf until a process restart (the classic "lost the network
				// after my laptop woke up"). Keep reading; a short backoff avoids
				// a busy-spin if the condition persists, and the announce/keepalive
				// loops re-punch sessions once packets flow again.
				readErrs++
				if readErrs <= 3 || readErrs%2000 == 0 {
					log.Printf("[transport] UDP read error (recovering, not fatal): %v", err)
				}
				time.Sleep(50 * time.Millisecond)
				continue
			}
			readErrs = 0
			if n < 1 {
				// Empty datagram. Some NATs send these as keep-alives;
				// ignore.
				continue
			}

			dispatchUDPDatagram(buf[:n], raddr)
		}
	}()

	// Encrypt path (TUN -> UDP)
	go func() {
		pkt := make([]byte, 65535)
		var tunErrs int
		for {
			n, err := tunIF.Read(pkt)
			if err != nil {
				// A silently-exited TUN reader leaves a half-dead node: the
				// process looks healthy (announces, keepalives) but forwards
				// nothing. Retry transient errors; if the device is truly
				// gone, exit so the supervisor (Kubernetes/compose) restarts
				// us with a fresh interface instead of blackholing traffic.
				tunErrs++
				if tunErrs <= 3 || tunErrs%50 == 0 {
					log.Printf("[tun] read error (%d consecutive; recovering): %v", tunErrs, err)
				}
				if tunErrs >= 100 {
					log.Fatalf("[tun] persistent TUN read failure (%v) — exiting for a clean supervisor restart", err)
				}
				time.Sleep(20 * time.Millisecond)
				continue
			}
			tunErrs = 0
			ip := pkt[:n]

			// The overlay carries IPv4 only — drop IPv6 immediately instead of
			// letting it fall through to the relay-flood path (pure waste).
			if n > 0 && ip[0]>>4 == 6 {
				if usingExit() && vpnRoutes.Load() {
					if no := rejectIPv6(ip); no != nil {
						_, _ = globalTunIF.Write(no)
					}
				}
				continue
			}
			// Replies for public-exit clients (their private pool addresses)
			// belong to pubexit_server.go and never touch overlay routing.
			if pubExitFromTUN(ip) {
				continue
			}
			dst := extractIPv4Dst(ip)

			// Revoked peer: drop everything destined for its overlay IP so a
			// revoked node is fully cut off (no direct path, no relay path) —
			// you can't even ping it.
			if dst != "" && isOverlayIPRevoked(dst) {
				continue
			}
			// Zero trust: remember the flow so its replies are let back in
			// without an access rule for them (ztacl.go).
			ztNoteEgress(ip)

			// Exit metering, RETURN direction: we are an exit node and this
			// packet came off the TUN from the internet, addressed to one of
			// our overlay clients. Identified by its SOURCE being outside the
			// overlay while its destination is inside it -- our own traffic
			// has an overlay source, so it is not charged to the exit budget.
			// Charged in both directions because an exit pays for both, and a
			// download-heavy client would otherwise be metered at nearly zero.
			if amExit && dst != "" && !isInternetDst(dst) {
				if src := extractIPv4Src(ip); src != "" && isInternetDst(src) {
					if !exitAllowIn(n) {
						continue
					}
				}
			}

			// Full-VPN mode: internet-bound packets go to the selected exit node
			// — an internal exit when one is available, otherwise a public exit
			// if this device allows them (pubexit_client.go).
			if usingExit() && isInternetDst(dst) {
				if ea, es := currentExit(); ea != nil {
					_ = sendPacket(udpConn, ea, es, ip)
				} else {
					_ = pxClientSend(ip)
				}
				// No exit available (or still selecting) — drop rather than leak
				// onto the overlay broadcast path.
				continue
			}

			// Service copies (replicas.go): when a copy of dst's service on
			// another node is faster than dst itself, the packet is rewritten
			// to that node here and routed below like any packet for it.
			if dst != "" {
				if node, ok := replicaRewriteOut(ip, dst); ok {
					dst = node
				}
			}

			// Fast path: we know which endpoint owns dst and have a live
			// session — unicast directly.
			//
			// "Live" must mean PROVEN live (RouteIsLive), not just
			// Established(). An established session whose return path has
			// died — an expired or per-destination NAT mapping, which is the
			// normal failure mode behind a symmetric NAT such as the CNI
			// bridge — keeps this branch taking `continue` for up to
			// sessionStaleTimeout, blackholing every packet while the relay
			// path that would have delivered them is never attempted. When
			// the route is unproven we send direct AND fall through to the
			// relay/discovery flood: whichever copy lands first wins, and the
			// duplicate costs one packet.
			if dst != "" {
				if a := ipLearning.Lookup(dst); a != nil {
					// Admission is belt-and-braces here — an unadmitted peer
					// should never have got an ipLearning entry in the first
					// place — but the table can also be seeded from provisions
					// (control.go), so gate the send itself rather than trust
					// every writer of the table.
					if s := GlobalSessions.GetByAddr(a); s != nil && s.Established() && admissionOK(s.peerStatic, "egress") {
						// PQ wrapping (if enabled + ready) happens inside sendPacket.
						// If the next hop is a RELAY rather than the destination
						// itself, the packet is sealed end-to-end for the
						// destination first (e2erelay.go).
						sent, err := sendOverlayViaSession(udpConn, a, s, ip, dst)
						if err != nil {
							noteSendError("direct", a, err)
						}
						if sent {
							statTxDirect.Add(1)
							noteNodeBytes(len(ip))
						}
						if sent && GlobalSessions.RouteIsLive(a) {
							continue
						}
						// Unproven: fall through to the relay fallback, but
						// only as an occasional PROBE. Duplicating every
						// packet here is what turned a quiet route into a
						// broadcast storm (see shouldProbeUnprovenRoute).
						if !shouldProbeUnprovenRoute(dst) {
							continue
						}
						logUnprovenRoute(dst, a)
					} else {
						// Stale mapping (peer's NAT endpoint changed and the
						// old session died). Forget it and fall through to
						// discovery below.
						ipLearning.ForgetAddr(a)
					}
				}
			}

			// Unknown or unreachable destination: an END-TO-END SEALED copy to
			// every direct peer (e2erelay.go). A peer that IS the destination
			// opens it; a peer with a direct session to the destination forwards
			// the ciphertext ONE hop; every other peer sees only ciphertext it
			// cannot open. Whichever copy arrives first teaches the destination
			// our return path, and its reply teaches us the forward path — so
			// the mesh converges on the fastest working route automatically.
			//
			// No verifiable key for the destination means nothing is flooded:
			// sending the packet readable to every peer is exactly what this
			// replaced. The connect request below still goes out, and roster
			// gossip supplies the key within a gossip tick.
			relayFrame, sealed := buildE2EFrame(ip)

			// Coordinated-connect: while relaying keeps traffic flowing,
			// also try to UPGRADE to a direct path. Emit a connect-request
			// toward dst (throttled) carrying our public endpoint; the
			// relay forwards it, dst punches back, and a direct session
			// forms — after which the fast path above takes over and the
			// relay falls silent.
			var connectReq []byte
			if dst != "" && dst != myOverlayIP() {
				// Cheap gate first: shouldTryConnect is a map+clock check that
				// rejects almost always (one attempt per destination per 15s),
				// while myConnectCandidates enumerates every interface and
				// builds a string. Evaluating it first collapsed a
				// per-packet interface walk during discovery floods into one
				// per 15s.
				if shouldTryConnect(dst) {
					if myCands := myConnectCandidates(); myCands != "" {
						connectReq = buildConnectFrame('C', dst, myOverlayIP(), myCands)
					}
				}
			}

			for _, addr := range floodTargets(dst) {
				// This is a BROADCAST of real payload to every direct peer, so
				// it is the easiest place to leak data to a pending device.
				// Admitted peers only.
				if s := GlobalSessions.GetByAddr(addr); s != nil && s.Established() && admissionOK(s.peerStatic, "egress-flood") {
					if sealed {
						if err := sendPacket(udpConn, addr, s, relayFrame); err != nil {
							noteSendError("flood", addr, err)
						}
						statTxFlood.Add(1)
					}
					if connectReq != nil {
						_ = sendPacket(udpConn, addr, s, connectReq)
					}
				}
			}
		}
	}()

	infoHash := deriveInfoHash(cfg.NetworkName)
	peerID := buildPeerID()
	log.Printf("info_hash=%x peer_id=%s udp_port=%d", infoHash, peerID, port)

	// Open the port in the host firewall where that is both necessary and
	// possible (Windows only — see firewall_windows.go for why this is not
	// something the installer can do).
	ensureFirewallRules(port)

	// Per-peer traffic rates (peerstats.go). A rate needs two samples over a
	// known interval, so this runs continuously rather than being computed
	// when the dashboard asks.
	startPeerRateSampler()

	// Periodic self-diagnosis into the log (selfcheck.go): interfaces, learned
	// routes, sessions, and where undelivered frames were addressed. A log tail
	// is then a complete picture instead of the start of a question-and-answer
	// session across several machines.
	startSelfCheck()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)

	loadSelfEndpoints()
	rememberSelfEndpointsAt("", port)

	pub, err := fetchPublicEndpoint(udpConn, cfg.STUNServers, 10*time.Second)
	if err == nil {
		lastPublicIP = pub
		rememberSelfEndpointsAt(pub, port)
		log.Printf("Public endpoint: %s", pub)
	} else {
		log.Printf("STUN failed: %v (will announce with local port %d as fallback)", err, port)
		// If the router granted us a NAT-PMP/PCP mapping, announce that instead
		// of a useless local port.
		if me := getMappedEndpoint(); me != "" {
			lastPublicIP = me
			log.Printf("Using router-mapped endpoint for announce: %s", me)
		}
	}

	// NAT classification ALWAYS runs. It is what tells a symmetric NAT apart
	// from a port-stable one, and a symmetric NAT is the single most common
	// reason a node that used to hold direct sessions suddenly shows every
	// peer as RELAYED after moving to a different router. Gating the probe on
	// the port_prediction flag (the old behaviour) meant that exact failure
	// produced no log line at all. The flag now only FORCES prediction on;
	// probing turns it on by itself when it sees a symmetric NAT.
	// Keep only candidates that can actually be dialled. An unusable entry
	// here is not harmless: it is advertised AHEAD of everything STUN-derived,
	// so peers spend their punch attempts on it. The two that show up in the
	// wild are an unexpanded/blank template (":6970" from an empty
	// NODE_PUBLIC_IP) and an OVERLAY address (a Kubernetes node whose k3s
	// node-IP is itself an overlay address) — both are dropped, loudly,
	// rather than quietly poisoning discovery.
	extraCandidates = nil
	for _, c := range cfg.ExtraCandidates {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		if !isPunchableAddr(c) {
			if h, _, err := net.SplitHostPort(c); err == nil && h == "" {
				log.Printf("[config] ignoring extra candidate %q — no address in it (unexpanded template?)", c)
			} else {
				log.Printf("[config] ignoring malformed extra candidate %q", c)
			}
			continue
		}
		if h, _, err := net.SplitHostPort(c); err == nil && isOverlayTransportAddr(net.ParseIP(h)) {
			// An OVERLAY address here is nearly always a misconfiguration —
			// classically a Kubernetes pod whose node-IP is itself an overlay
			// address, told to advertise "$(NODE_IP):port". Advertising it
			// publishes ANOTHER node's address as our own endpoint: every
			// dashboard then shows this node at an IP it does not own,
			// desktops reach us only by nesting the transport inside the
			// overlay (an extra hop, dead if that node's client stops), and
			// phones cannot use it at all because a tunnel process's sockets
			// bypass its own tunnel.
			//
			// A node must only ever advertise an address it OWNS, so this is
			// dropped rather than published. Set the candidate to this host's
			// real public/LAN address, or leave it unset and let STUN +
			// advertise_port derive the correct endpoint automatically.
			log.Printf("[config] IGNORING extra candidate %q — that is an address inside the overlay "+
				"subnet (%s), i.e. another node's overlay IP, not an endpoint this host owns. "+
				"Leave it unset to advertise <public IP>:<advertise_port> instead.", c, overlayNet)
			continue
		}
		extraCandidates = append(extraCandidates, c)
	}
	if len(extraCandidates) > 0 {
		log.Printf("[config] extra_candidates=%s — advertised to peers ahead of anything STUN-derived",
			strings.Join(extraCandidates, ","))
	}
	advertisePort = cfg.AdvertisePort
	if advertisePort > 0 {
		log.Printf("[config] advertise_port=%d — peers will be told to reach us here, not at the STUN-observed port", advertisePort)
	}
	portPredictionForced.Store(cfg.PortPrediction)
	portPredictionOn.Store(cfg.PortPrediction)
	if cfg.PortPrediction {
		log.Printf("[config] port_prediction=on (forced)")
	}
	startNATProbing(udpConn, cfg.STUNServers)

	mu.Lock()
	lastAnnounceTime = time.Now().Add(-time.Duration(cfg.MinAnnounceIntervalSeconds) * time.Second)
	mu.Unlock()

	controllerURL := os.Getenv("CONTROLLER_BASE_URL")
	if controllerURL == "" {
		controllerURL = cfg.ControllerURL
	}
	go controllerHeartbeatLoop(controllerURL, peerID)

	// Start LAN broadcast discovery — handles same-NAT peers that the
	// tracker path cannot reach due to hairpin limitations.
	startLocalDiscovery(infoHash, port, kp, psk)

	// Serverless reachability: ask our own router (NAT-PMP/PCP) to open an
	// inbound pinhole for our listen port. On a home node this makes us
	// dialable with no port-forward, no static IP, and no VPS — roaming/CGNAT
	// peers then reach us outbound and the relay heals the rest. Best-effort:
	// silently falls back to hole punching + relay if the router says no.
	go startPortMapping(port)

	// Attempt any static peers from config immediately. They also join the
	// known-peer registry so the retry loop keeps dialing them.
	for _, p := range cfg.StaticPeers {
		peer := p
		addKnownPeer(peer)
		go func() {
			wantPath(peer) // a name may take a while to look up
			connectToPeer(peer, kp, psk)
		}()
	}

	// Persistent hole-punch retries: without this, a peer discovered while
	// the other side wasn't simultaneously dialing gets exactly one 8s
	// attempt and is then forgotten until the next tracker announce.
	go holePunchRetryLoop(kp, psk)

	// On session loss: always drop overlay-IP mappings that point at the
	// dead endpoint (stale mappings blackhole the send path after the peer
	// reconnects from a new address), and keep re-dialling the lost endpoint
	// (rememberLostRoute). In passive mode, additionally re-poll all trackers
	// immediately rather than waiting for the next tick.
	GlobalSessions.SetSessionLostCallback(func(addr *net.UDPAddr) {
		ipLearning.ForgetAddr(addr)
		rememberLostRoute(addr)
		if !passive {
			return
		}
		log.Printf("session to bootstrap %s lost, re-polling trackers immediately", addr)
		go func() {
			pubNow, _ := fetchPublicEndpoint(udpConn, cfg.STUNServers, 8*time.Second)
			if pubNow == "" {
				mu.Lock()
				pubNow = lastPublicIP
				mu.Unlock()
			}
			announceAndConnect(loadTrackerList(cfg), infoHash, peerID, port, pubNow, kp, psk, true)
			for _, p := range cfg.StaticPeers {
				peer := p
				go connectToPeer(peer, kp, psk)
			}
		}()
	})

	// Self-rediscovery: when peers keep sending us overlay data we have no
	// session for (we restarted; they still hold the old session), re-announce
	// to trackers and re-punch so we climb back onto the mesh in seconds rather
	// than waiting for the periodic loop or an inbound handshake. Rate-limited
	// inside NudgeRediscovery; applies to every node, not just bootstraps.
	GlobalSessions.SetRediscoveryCallback(func() {
		log.Printf("[rejoin] receiving overlay traffic with no matching session — re-announcing and re-punching")
		pubNow, _ := fetchPublicEndpoint(udpConn, cfg.STUNServers, 8*time.Second)
		if pubNow == "" {
			mu.Lock()
			pubNow = lastPublicIP
			mu.Unlock()
		}
		announceAndConnect(loadTrackerList(cfg), infoHash, peerID, port, pubNow, kp, psk, true)
		for _, p := range cfg.StaticPeers {
			peer := p
			go connectToPeer(peer, kp, psk)
		}
	})

	// NAT keep-alive every gKeepaliveInterval (default 10s, configurable via
	// keepalive_seconds / KEEPALIVE_SECONDS), encrypted under the session's
	// send state. Payload is [0x00][our 4-byte overlay IPv4] so the receiver
	// can keep its overlay-IP -> endpoint mapping fresh even with no data
	// traffic — critical for recovering cleanly after a NAT endpoint change,
	// and for keeping short-timeout consumer/carrier NAT mappings open.
	go func() {
		ticker := time.NewTicker(gKeepaliveInterval)
		defer ticker.Stop()
		// The heavy admin-state frames (admin-key seed/blob and the ML-DSA-signed
		// records — sigs are ~3 KB each) are re-flooded roughly once a minute
		// instead of every keepalive tick. New peers converge instantly
		// (syncAdminStateTo on connect) and admin actions broadcast on change;
		// this periodic pass is a safety refresh that also catches a peer that
		// missed a packet, kept short enough that name/IP changes propagate
		// promptly.
		slowGossipEvery := int(time.Minute / gKeepaliveInterval)
		if slowGossipEvery < 1 {
			slowGossipEvery = 1
		}
		tickN := 0
		for {
			<-ticker.C
			tickN++
			// First tick + every ~minute. With slowGossipEvery == 1 (keepalive
			// ≥ 60s), tickN%1 is always 0 — the old `== 1` test meant heavy
			// gossip NEVER ran and admin state never re-flooded on such nodes.
			heavy := slowGossipEvery == 1 || tickN%slowGossipEvery == 1
			// Rebuild the keepalive payload each tick so a live address change
			// (admin provision) is reflected immediately.
			keepalive := buildKeepalive()
			targets := GlobalSessions.EstablishedAddrs()
			exitAd := buildExitAnnounce() // nil unless we're an exit node
			// nil unless copies of our service run elsewhere (replicas.go).
			// Re-sent every tick: it expires on the receiver after
			// replicaAnnounceTTL, so clients stop using copies of a node that
			// went away.
			replicaAd := buildReplicaAnnounce()
			// BATTERY (yes, on the desktop/server too): every packet this node
			// sends to a PHONE peer powers up that phone's radio. So the
			// mobile idle drain is bounded by the chattiest node on the mesh,
			// and trimming it here helps battery on devices this code never
			// runs on.
			//
			// Only the KEEPALIVE needs the keepalive cadence — that is what
			// holds the NAT mapping open. Peer exchange, roster and PQ status
			// are DIRECTORY state that nobody needs fresher than ~a minute.
			// Before: 4 packets per peer per tick. Now: 1, plus the directory
			// set once a minute.
			//
			// Frames identical for every recipient are also built ONCE per
			// tick (they used to be re-marshalled per peer).
			var rosterFrame, pqStatus, seed, sealed []byte
			warnIfSelfUnapproved()
			// A stale provision from a previous install of THIS machine silently
			// black-holes everything addressed to it — see overlayIPClaimants.
			resolveOverlayIPCollision("tick")
			checkSelfAddressVerifiable()
			if heavy {
				rosterFrame = buildRosterFrame()
				pqStatus = buildPQStatus()
				seed = buildAdminSeed()        // nil unless we trust an admin key
				sealed = buildSealedKeyFrame() // nil unless we hold the sealed blob
			}
			for _, addr := range targets {
				s := GlobalSessions.GetByAddr(addr)
				if s == nil || !s.Established() {
					continue
				}
				if s.quietEvery() > 0 {
					continue // a sleeping phone: it keeps the beat (quietpeer.go)
				}
				// Noop through the normal (nonce-framed, locked) send path.
				_ = sendPacket(GlobalConn, addr, s, keepalive)
				if seed != nil && adminSeedDue(s.peerStatic, seed) {
					_ = sendPacket(GlobalConn, addr, s, seed)
				}
				// The sealed admin key only goes to ADMITTED peers — never
				// hand a pending device an offline guess at the password.
				if mayReceiveAdminSecrets(s.peerStatic) {
					sendRecord(addr, s, sealed)
				}
				if heavy {
					sendRecord(addr, s, buildPathReport(addr))
				}
				if exitAd != nil {
					_ = sendPacket(GlobalConn, addr, s, exitAd)
				}
				if replicaAd != nil {
					_ = sendPacket(GlobalConn, addr, s, replicaAd)
				}
				// PEX carries ENDPOINTS — connectivity machinery, not display
				// state: it is how peers learn the addresses to punch, so it
				// stays on the fast tick. (Per-recipient: same-site peers also
				// get LAN endpoints.)
				if pex := buildPeerExchangeFor(addr); pex != nil {
					_ = sendPacket(GlobalConn, addr, s, pex)
				}
				// Roster + PQ status are DISPLAY state; new peers get the full
				// set instantly on connect, so a ~minute refresh is plenty.
				if heavy {
					if rosterFrame != nil {
						_ = sendPacket(GlobalConn, addr, s, rosterFrame)
					}
					if pqStatus != nil {
						_ = sendPacket(GlobalConn, addr, s, pqStatus)
					}
				}
				// Post-quantum NEGOTIATION is not directory state — it gates
				// encryption coming up and stops by itself once ready, so it
				// keeps the fast cadence.
				// A peer that never answered is only asked once a minute
				// (pqoffer.go).
				if pqEnabled && pqInitiator(s.peerStatic) && !pqReady(s.peerStatic) && (heavy || pqMayOfferFast(s.peerStatic)) {
					if offer := buildPQOffer(s.peerStatic); offer != nil {
						_ = sendPacket(GlobalConn, addr, s, offer)
					}
				}
			}
			// Upgrade roster-known nodes without a direct session to direct
			// (relayed punch signaling; throttled per node inside).
			// Upgrade roster-known nodes to direct sessions — every tick.
			// This is what converts relayed peers into direct ones; throttling
			// it to the slow tick stretched convergence from ~10s to a minute,
			// which phones feel constantly. shouldTryConnect already caps
			// attempts at one per node per 15s, so the usual call is a map
			// lookup with no packets sent.
			connectRosterNodes()
			if heavy {
				// Periodic safety refresh of the signed records (seq-deduped on
				// receipt); the primary delivery is on-connect + on-change.
				gossipSignedRecords(refreshTargets())
				requestMissingCert()
			}
		}
	}()

	// Fast post-quantum negotiation. The keepalive loop only re-offers every
	// ~10s, so a single dropped (large) ML-KEM handshake packet meant the
	// quantum-safe lock took tens of seconds to appear. Re-offer every ~1.5s
	// until PQ is up (idempotent offers don't race with in-flight replies),
	// then go quiet. Only runs while a peer isn't yet PQ-ready.
	go func() {
		if !pqEnabled {
			return
		}
		t := time.NewTicker(1500 * time.Millisecond)
		defer t.Stop()
		for range t.C {
			for _, addr := range GlobalSessions.EstablishedAddrs() {
				s := GlobalSessions.GetByAddr(addr)
				if s == nil || !s.Established() || !pqInitiator(s.peerStatic) || pqReady(s.peerStatic) || !pqMayOfferFast(s.peerStatic) {
					continue
				}
				if offer := buildPQOffer(s.peerStatic); offer != nil {
					_ = sendPacket(GlobalConn, addr, s, offer)
				}
			}
		}
	}()

	// Initial announce — registers this node with every tracker (in
	// parallel) and kicks off handshake attempts to every peer returned. Also
	// announce to any HTTP(S) rendezvous servers (works where BitTorrent is
	// blocked).
	announceAndConnect(loadTrackerList(cfg), infoHash, peerID, port, pub, kp, psk, passive)
	announceRendezvous(activeRendezvousServers(), infoHash, peerID, pub, kp, psk)

	// --- Serverless discovery + public relay --------------------------------
	//
	// Started AFTER the first tracker/rendezvous announce, deliberately: those
	// are the fast paths when they work, and the DHT's first lookup takes a
	// few seconds to walk the swarm. Started on the SAME socket, so the NAT
	// mapping all three keep warm is the one peers actually punch to.
	startDiscoveryAndRelay(cfg, udpConn, port, kp, psk)
	// Public exit nodes: using them (any device) and serving as one (only when
	// configured; requires the DHT and the public relay started just above).
	pxUsePublic.Store(cfg.UsePublicExits)
	pxManualNAT.Store(cfg.PublicExitManualNAT)
	if cfg.NATSpray != nil {
		natSprayEnabled.Store(*cfg.NATSpray)
	}
	startNATSprayJanitor()
	pxc := startPubExitClient()
	for _, ep := range cfg.StaticPublicExits {
		pxc.AddCandidate(ep)
	}
	if px := startPublicExit(udpConn, cfg); cfg.PublicExit {
		if err := px.SetEnabled(true); err != nil {
			log.Printf("[public-exit] public exit node NOT started: %v", err)
		}
	}
	// Everything a node record can switch exists now.
	restoreNodeConfig()
	mu.Lock()
	lastAnnounceTime = time.Now()
	mu.Unlock()

	// Re-poll scheduling. The old code waited for the tracker-reported
	// interval (~300-1800s) before polling AGAIN — but hole punching needs
	// both sides to learn about each other within a few seconds of each
	// other. A node that announced before its peer existed would not see
	// the peer for up to 30 minutes.
	//
	// New scheme: every MinAnnounceIntervalSeconds (e.g. 30s), announce to
	// a small ROTATING subset of trackers. Each individual tracker is only
	// hit every (list_len / subset) * tick ≈ 20+ minutes, which respects
	// per-tracker intervals, while this node discovers newly-announced
	// peers within one or two ticks. A full re-announce to every tracker
	// happens when our public IP changes or every 25 minutes (registration
	// refresh, since swarm entries expire after ~30-45 min).
	const trackersPerTick = 3
	baseTick := time.Duration(cfg.MinAnnounceIntervalSeconds) * time.Second
	// Self-heal cadence: while this node has ZERO established peers it is an
	// island — nothing can relay to it and nobody roams to it — so waiting out
	// a long configured tick (default 15 min) means staying invisible for up
	// to half an hour after a restart/port change. Poll fast (30s, rotating
	// subset) until the first session forms, then relax to the base tick.
	isolationTick := 30 * time.Second
	if baseTick < isolationTick {
		isolationTick = baseTick
	}

	// Wake/resume detector. A laptop that sleeps freezes the process, and the
	// monotonic clock pauses with it (on macOS AND Linux suspend), so the only
	// reliable "we just resumed" signal is a WALL-clock jump far larger than the
	// probe interval. On resume, every NAT mapping and session is stale, so we
	// signal wakeCh to interrupt the announce wait, drop stale sessions, and
	// re-announce immediately. Pure Go, no cgo — macOS, Windows and Linux.
	wakeCh := make(chan struct{}, 1)
	go func() {
		const probe = 15 * time.Second
		for {
			before := time.Now().Round(0) // .Round(0) strips monotonic → wall clock
			// NOTE: this loop must NOT select on the `stop` signal channel. A
			// signal is delivered to the channel ONCE; with two goroutines
			// receiving from it, this prober could consume the SIGTERM meant
			// for the main loop — the node would then ignore graceful shutdown
			// (Kubernetes would hang out the grace period and SIGKILL it).
			// Plain sleep instead; the goroutine dies with the process.
			time.Sleep(probe)
			if gap := time.Now().Round(0).Sub(before); gap > probe+20*time.Second {
				log.Printf("[wake] resumed after ~%v suspended — forcing reconnect", gap.Round(time.Second))
				select {
				case wakeCh <- struct{}{}:
				default:
				}
			}
		}
	}()

	for {
		wait := baseTick
		if awakeSessions() == 0 {
			wait = isolationTick
		}
		select {
		case <-stop:
			log.Println("shutdown requested")
			dropFullTunnelSteering(udpConn)
			GlobalSessions.Close()
			return
		case <-wakeCh:
			// Resume from sleep: drop every (now-stale) session so their dead
			// endpoints don't linger, then loop straight back — with zero peers
			// the node is "isolated", so it re-announces on the fast tick and
			// re-punches within seconds. Evict (not Revoke) just forgets the
			// session; it does NOT ban the peer, so we reconnect to them freely.
			addrs := GlobalSessions.EstablishedAddrs()
			log.Printf("[wake] dropping %d stale session(s) and re-announcing", len(addrs))
			for _, addr := range addrs {
				if GlobalSessions.GetByAddr(addr).held() {
					continue // a sleeping phone: silent by agreement, not stale
				}
				GlobalSessions.Evict(addr)
				ipLearning.ForgetAddr(addr)
			}
			continue
		case <-time.After(wait):
			pubNow, err := fetchPublicEndpoint(udpConn, cfg.STUNServers, 8*time.Second)
			if err != nil {
				// STUN couldn't reach any server. Don't break the
				// announce loop over it — fall back to the previous
				// pub (or empty), which will at least keep us using
				// the local port for tracker announces.
				mu.Lock()
				pubNow = lastPublicIP
				mu.Unlock()
			}
			isolated := awakeSessions() == 0
			mu.Lock()
			changed := pubNow != "" && pubNow != lastPublicIP
			staleRegistration := time.Since(lastAnnounceTime) > 25*time.Minute
			// Islanded node: refresh our registration on EVERY tracker every
			// couple of minutes (not just every 25) so peers whose entries for
			// us are stale re-learn the current endpoint quickly.
			needHeal := isolated && time.Since(lastAnnounceTime) > 2*time.Minute
			mu.Unlock()

			if changed {
				// Our public endpoint moved. Immediately blast a keepalive to
				// every live peer from the NEW source address so they roam our
				// session onto it instantly (PEX) — no tracker round-trip.
				ka := []byte{0x00}
				if ip := net.ParseIP(myOverlayIP()); ip != nil && ip.To4() != nil {
					ka = append(ka, ip.To4()...)
				}
				peers := GlobalSessions.EstablishedAddrs()
				for _, addr := range peers {
					if s := GlobalSessions.GetByAddr(addr); s != nil && s.Established() {
						_ = sendPacket(GlobalConn, addr, s, ka)
					}
				}
				log.Printf("[roam] public endpoint -> %s; notified %d peer(s) directly for instant roam", pubNow, len(peers))
			}

			trackers := loadTrackerList(cfg)
			var subset []string
			fullAnnounce := changed || staleRegistration || needHeal
			if fullAnnounce || len(trackers) <= trackersPerTick {
				// Also takes the empty/tiny-list path: rotating over a list the
				// admin emptied out used to divide by zero and crash the loop.
				subset = trackers
			} else {
				trackerOffsetMu.Lock()
				off := trackerOffset % len(trackers)
				trackerOffset += trackersPerTick
				trackerOffsetMu.Unlock()
				for i := 0; i < trackersPerTick && i < len(trackers); i++ {
					subset = append(subset, trackers[(off+i)%len(trackers)])
				}
			}

			announceAndConnect(subset, infoHash, peerID, port, pubNow, kp, psk, passive)
			announceRendezvous(activeRendezvousServers(), infoHash, peerID, pubNow, kp, psk)

			mu.Lock()
			if fullAnnounce {
				lastAnnounceTime = time.Now()
			}
			lastPublicIP = pubNow
			rememberSelfEndpointsAt(pubNow, myUDPPort)
			mu.Unlock()
		}
	}
}
