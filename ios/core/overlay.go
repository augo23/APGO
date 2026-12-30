package overlaymobile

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
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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
	NetworkName    string `yaml:"network_name"`
	NodePrivateKey string `yaml:"node_private_key"`
	PSK            string `yaml:"psk"`
	// FriendlyName is a human label this node advertises to peers (shown in the
	// admin dashboard). Optional; also settable remotely by an admin provision.
	FriendlyName string `yaml:"friendly_name"`
	// OverlayCIDR is the overlay subnet (e.g. "10.22.55.0/24"). Each node
	// derives its own address inside this subnet from its public key, so
	// no per-node IP configuration is needed. Overridable per node by
	// setting tun.address_cidr explicitly, and per deployment with the
	// OVERLAY_CIDR environment variable.
	OverlayCIDR            string    `yaml:"overlay_cidr"`
	Tun                    TunConfig `yaml:"tun"`
	UDPListenPort          int       `yaml:"udp_listen_port"`
	STUNServers            []string  `yaml:"stun_servers"`
	AnnounceOnlyOnIPChange bool      `yaml:"announce_only_on_ip_change"`
	Trackers               []string  `yaml:"trackers"`
	TrackerListFile        string    `yaml:"tracker_list_file"`
	RendezvousServers      []string  `yaml:"rendezvous_servers"`
	RendezvousAuth         string    `yaml:"rendezvous_auth"`
	// RendezvousEnabled / TrackersEnabled switch those discovery methods off
	// without forgetting their servers. Nil = on. See discovery.go.
	RendezvousEnabled          *bool  `yaml:"rendezvous_enabled"`
	TrackersEnabled            *bool  `yaml:"trackers_enabled"`
	DHT                        bool   `yaml:"dht"`
	ControllerURL              string `yaml:"controller_url"`
	MinAnnounceIntervalSeconds int    `yaml:"min_announce_interval_seconds"`
	Compression                bool   `yaml:"compression"`
	// Cipher selects the transport AEAD: "chacha" (default; fast in
	// software everywhere) or "aesgcm" (uses AES-NI hardware acceleration
	// on x86 — noticeably faster there). MUST be identical on every node.
	Cipher      string `yaml:"cipher"`
	PostQuantum bool   `yaml:"post_quantum"`
	PQAuth      bool   `yaml:"pq_auth"`
	IPBinding   string `yaml:"ip_binding"` // "strict" | "tofu" | "" (auto); see ipbinding.go
	// IPv6 enables the dual-stack transport (on by default). Overlay stays IPv4.
	IPv6 bool `yaml:"ipv6"`
	// PortPrediction enables symmetric-NAT hole punching: this node probes
	// its NAT's port-allocation pattern and advertises a spread of predicted
	// ports in connect signaling. Off by default (it emits a small burst of
	// packets that aggressive firewalls may flag). Toggle per node with the
	// PORT_PREDICTION environment variable. Only takes effect behind a
	// symmetric NAT; port-stable NATs ignore it.
	PortPrediction  bool     `yaml:"port_prediction"`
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
	// KeepaliveSeconds is the per-peer NAT keepalive interval. Default 10s,
	// clamped 5..120 — short enough to survive aggressive consumer/carrier
	// NATs whose UDP mappings expire in 15-30s.
	KeepaliveSeconds int  `yaml:"keepalive_seconds"`
	ExitNode         bool `yaml:"exit_node"`
	UseExit          bool `yaml:"use_exit"`
	// UsePublicExits lets full VPN fall back to PUBLIC exit nodes (other APGO
	// users sharing their connection) when no exit on this network is
	// reachable; exit_peer "public" uses public exits only.
	UsePublicExits    bool     `yaml:"use_public_exits"`
	StaticPublicExits []string `yaml:"static_public_exits"`
	// ExitPeer pins WHICH exit carries this node's internet traffic when
	// use_exit is on. Blank (default) = automatic: the fastest reachable exit.
	// Set it to a node's overlay IP, friendly name, base64 public key, or
	// key-fingerprint prefix to always egress through that one node (traffic
	// pauses — is never re-routed elsewhere — while it's unreachable).
	ExitPeer string `yaml:"exit_peer"`
	// UseRelays lets THIS node reach peers through public relays when no
	// direct path exists. Nil means enabled — the default has to be ON for a
	// phone, because the pairing it hits most (symmetric carrier NAT against
	// a port-restricted home router) has no direct path at all, and a
	// defaulted-off relay would leave the common case simply broken.
	//
	// This is the CLIENT half only: a phone never acts as a relay, so there
	// is no corresponding public_relay setting here.
	UseRelays *bool `yaml:"use_public_relays"`
	// StayReachable keeps an unused phone reachable from other networks, at the
	// cost of battery (power.go).
	StayReachable bool `yaml:"stay_reachable"`
	// StaticRelays are relay endpoints to use directly, skipping directory
	// discovery. Useful when an operator runs their own relay, and as a
	// fallback on networks where tracker traffic is filtered.
	StaticRelays []string `yaml:"static_relays"`
}

// myOverlayIP is this node's overlay address (no mask), set once in main()
// before any traffic goroutine starts. Announced to peers in control frames
// for routing and address-conflict detection.
var myOverlayIP string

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
	connectAttempt[dstIP] = time.Now()
	natWanted.Store(true)
	return true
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
func sendControlToward(overlayIP string, frame []byte) {
	if a := ipLearning.Lookup(overlayIP); a != nil {
		if s := GlobalSessions.GetByAddr(a); s != nil && s.Established() {
			_ = sendPacket(GlobalConn, a, s, frame)
			return
		}
	}
	for _, addr := range signalTargets() {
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

// forwardControlToward relays SOMEONE ELSE'S control frame one hop, and ONLY
// over a direct session to the destination. It never broadcasts: that would
// let two relays that both lack a direct route bounce the frame back and
// forth forever. If we don't have a direct session to overlayIP, we drop it
// — some other relay that does will carry it.
func forwardControlToward(overlayIP string, frame []byte) {
	if a := ipLearning.Lookup(overlayIP); a != nil {
		// Not to a phone whose session is on hold (see client/main.go).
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

func loadConfig() (*ClientConfig, error) {
	p := os.Getenv("CLIENT_CONFIG")
	if p == "" {
		p = "/config/client.yaml"
	}
	var cfg ClientConfig
	if f, err := os.Open(p); err == nil {
		defer f.Close()
		if err := yaml.NewDecoder(f).Decode(&cfg); err != nil {
			return nil, err
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}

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
	if cfg.OverlayCIDR == "" {
		cfg.OverlayCIDR = "10.22.55.0/24"
	}
	switch strings.ToLower(os.Getenv("PORT_PREDICTION")) {
	case "1", "true", "yes", "on":
		cfg.PortPrediction = true
	case "0", "false", "no", "off":
		cfg.PortPrediction = false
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
	switch cfg.Cipher {
	case "", "chacha", "chacha20poly1305":
		noiseCipher = noise.CipherChaChaPoly
		gCipherName = "chacha"
	case "aesgcm", "aes-gcm", "aes":
		noiseCipher = noise.CipherAESGCM
		gCipherName = "aesgcm"
		log.Println("[config] cipher=AES-GCM (hardware accelerated on x86)")
	default:
		return nil, fmt.Errorf("cipher must be \"chacha\" or \"aesgcm\", got %q", cfg.Cipher)
	}
	// NAT keepalive cadence: default 10s, clamped 5..120. A healthy session
	// receives the peer's keepalive every interval, so anything quiet for ~3
	// intervals is a dead path — that drives sessionStaleTimeout.
	if cfg.KeepaliveSeconds == 0 {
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
// hash. Salt 0 reproduces the classic (unchanged) derivation; salts 1..n give a
// deterministic sequence of alternative addresses, used to move off an address
// another node already holds (see ipclaim.go). Must stay byte-identical to
// client/main.go's copy: a phone and a desktop that disagree on this sequence
// would hop to different addresses from the same key.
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
	// caller; now that NAT probing also runs periodically, the two would
	// collide on a regular cadence and each collision costs a real STUN
	// timeout. Serialising costs nothing: these are infrequent and short.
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
		stunPendingMu.Lock()
		stunPendingCb = nil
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
	// portPredictionForced records the config setting, so the UI can tell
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

// ipv6Enabled gates the dual-stack transport. ON by default.
var ipv6Enabled = true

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

// natWanted is set when our punch candidates were sent to a peer.
var natWanted atomic.Bool

// startNATProbing keeps natInfo fresh in the background so connect signaling
// always advertises current predictions. Runs on the overlay socket.
//
// This runs UNCONDITIONALLY — it is classification, not an optional feature.
// It used to be started only when port_prediction was configured on, which the
// mobile app never sets, so a symmetric NAT was never probed, never logged and
// never shown. Joining a network behind such a router therefore looked like
// "every peer is suddenly RELAYED" with an empty log and no way to tell why.
//
// Detection also ENABLES prediction by itself. Behind a symmetric NAT the
// single STUN endpoint we would otherwise advertise is valid only toward the
// STUN server, so a peer punching it always misses; predicted ports are the
// only candidates with any chance.
func startNATProbing(conn *net.UDPConn, stunServers []string, stop <-chan struct{}) {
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
				"Peers behind their own NAT cannot hole-punch to us and will fall back to RELAY.",
				m.ip, m.port, m.stride)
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
		last := time.Now()
		ticker := time.NewTicker(60 * time.Second)
		defer ticker.Stop()
		for n := 1; ; n++ {
			pauseWhileDormant(stop)
			select {
			case <-stop:
				return
			case <-natKick: // the phone changed network (power.go)
				n = 0
			case <-ticker.C:
				if deviceQuiet() {
					continue
				}
				// BATTERY: a probe is a DNS lookup and a STUN exchange per
				// server. Its result is only used to tell a peer where to punch,
				// so after the first minutes keep it fresh only while we are
				// actually asking peers to; otherwise every 10 minutes.
				if n > 5 && !natWanted.Swap(false) && time.Since(last) < 10*time.Minute {
					continue
				}
			}
			update()
			last = time.Now()
		}
	}()
}

// myConnectCandidates returns the comma-separated list of public endpoint
// candidates a peer should punch to reach us. For a port-stable NAT this is
// a single endpoint; for a symmetric NAT it's a spread of predicted ports
// around the next expected allocation. Falls back to the plain STUN
// reflexive endpoint if NAT probing hasn't produced anything yet.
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
	// maxV6Candidates was 2, which is not enough on the devices that most need
	// IPv6. A phone with Wi-Fi and cellular both up has a SLAAC address and a
	// privacy/temporary address on each, so two slots could be filled entirely
	// by addresses on the interface that is not carrying traffic — advertising
	// dead endpoints and none of the working ones. Four covers both.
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
	if myUDPPort > 0 {
		for _, n := range localIPv4Nets() {
			ip4 := n.IP.To4()
			if ip4 == nil || !ip4.IsGlobalUnicast() || ip4.IsLinkLocalUnicast() {
				continue
			}
			addN(fmt.Sprintf("%s:%d", ip4, myUDPPort), maxLANCandidates)
		}
	}

	// 2. IPv6: no NAT at all, so a v6-capable peer reaches us directly.
	if myUDPPort > 0 {
		tier = 0
		for _, ep := range globalIPv6Endpoints(myUDPPort) {
			addN(ep, maxV6Candidates)
		}
	}

	// 3. The observed public endpoint. (No NAT-PMP step here: the mobile core
	// has no portmap.go — an iOS/Android device cannot usefully hold a router
	// pinhole open across sleep and network changes.)
	if m.ip == "" {
		if ep := currentPublicEndpoint(); ep != "" {
			addAlways(ep)
		}
	} else {
		addAlways(fmt.Sprintf("%s:%d", m.ip, m.port))
	}

	// 4. Our public IP paired with our OWN LISTEN PORT.
	//
	// STUN can only report the port our NAT chose for the packet we sent TO
	// STUN. That is right behind a plain home router and wrong whenever the
	// real inbound path was configured rather than negotiated — a forwarded
	// port, a DMZ host, or a Kubernetes hostPort. In those cases inbound to
	// <public ip>:<listen port> arrives untouched and conntrack sends our
	// replies back out of that same port, so the path works both ways and is
	// stable. It was simply never advertised, so no peer ever tried it.
	if m.ip != "" && myUDPPort > 0 && m.port != myUDPPort {
		addAlways(fmt.Sprintf("%s:%d", m.ip, myUDPPort))
	}

	// 5. LAST: predicted ports for a symmetric NAT. These are guesses — most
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
//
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
	// This is the phone's half of the fix. A symmetric carrier NAT against a
	// port-restricted home router cannot be punched from either end, and the
	// phone is the side that pays for trying: every doomed candidate is a
	// radio wake, an X25519 keygen and a DH, repeated on the retry ladder for
	// as long as the app is open. Recognising the pairing from the candidate
	// exchange replaces that with one relayed session that works immediately.
	//
	// Only the DIRECT punch is suppressed. The relay path still forms, and
	// shouldProbeDirect keeps retrying direct in the background, so walking
	// into Wi-Fi promotes the session within the minute.
	punchDirect := true
	if peerOverlayIP != "" {
		rememberCandidates(peerOverlayIP, candidateList)
		punchDirect = noteConnectCandidates(peerOverlayIP, candidateList)
		if !punchDirect && !shouldProbeDirect(peerOverlayIP) {
			return
		}
	}

	for _, c := range strings.Split(candidateList, ",") {
		c = strings.TrimSpace(c)
		if c == "" || !isPunchableAddr(c) {
			continue
		}
		addKnownPeer(c)
		GlobalSessions.HeardOf(c)
		go connectToPeer(c, kp, psk)
	}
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
	p, err := strconv.Atoi(portStr)
	return err == nil && p > 0 && p < 65535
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
	// BEP7: advertise our global IPv6 so the tracker lists us in peers6.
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

	client := &http.Client{Timeout: 10 * time.Second}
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
	conn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		return TrackerResponse{}, err
	}
	defer conn.Close()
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
	if _, err := conn.Write(buf); err != nil {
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

	if _, err := conn.Write(pkt); err != nil {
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
			// Announced over IPv6: compact 18-byte [ip6][port] entries. Parsing
			// them as 6-byte v4 records shredded every v6 peer — which matters,
			// since v6 endpoints have no NAT and connect directly.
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

// parseCompactPeers6 decodes BEP7 compact IPv6 peers (18 bytes each). Over v6
// there is no NAT, so these endpoints are directly dialable.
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

// isVirtualInterface reports whether an interface is a virtual/overlay device
// (ZeroTier, Tailscale, WireGuard, Docker/bridges, our own tun) that must not
// be used for LAN discovery or as a transport candidate.
func isVirtualInterface(name string) bool {
	n := strings.ToLower(name)
	prefixes := []string{
		"zt", "feth", "tailscale", "utun", "tun", "tap", "ovl", "apg", "wg",
		"docker", "br-", "veth", "virbr", "cni", "flannel", "cali",
		"ppp", "ipsec",
	}
	for _, p := range prefixes {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	return false
}

// globalIPv6Endpoints returns this node's globally-routable IPv6 endpoints
// (skipping link-local, ULA, loopback). Because IPv6 has no NAT, these are
// what we advertise so other v6-capable nodes can reach us directly.
func globalIPv6Endpoints(port int) []string {
	var out []string
	ifOf := map[string]string{}
	if !ipv6Enabled {
		return out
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
			continue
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
			// isGlobalIPv6 rejects IPv4, v4-mapped v6, ULA and link-local in
			// one place, shared with routeClass — so the address we ADVERTISE
			// and the address we PREFER are decided by the same rule.
			if !isGlobalIPv6(ipnet.IP) {
				continue
			}
			ep := net.JoinHostPort(ipnet.IP.String(), strconv.Itoa(port))
			out = append(out, ep)
			ifOf[ep] = iface.Name
		}
	}
	// Rank before the caller's per-tier budget truncates the list. iOS keeps
	// DEPRECATED privacy/SLAAC addresses on an interface after the network
	// goes away and Go does not expose the flag that says so, so a phone that
	// has left a Wi-Fi network still lists that network's addresses here —
	// four of them, in the field, crowding out the one candidate that worked.
	// Asking the kernel which source it would actually use puts the live
	// address first (v6preferred.go).
	return rankV6Endpoints(out, ifOf)
}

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

// myUDPPort is our actual UDP listen port (no NAT translation on IPv6).
var myUDPPort int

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

func udpListener(listenPort int) (*net.UDPConn, int, error) {
	// Wildcard bind on "udp" opens a DUAL-STACK socket (v4 + v6) where the OS
	// supports it, so the transport can fall back to IPv6 (no NAT) while the
	// overlay stays IPv4. Incoming v4 peers normalize back to a.b.c.d.
	if !ipv6Enabled {
		conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: listenPort})
		if err != nil {
			return nil, 0, err
		}
		la := conn.LocalAddr().(*net.UDPAddr)
		return conn, la.Port, nil
	}
	addr := &net.UDPAddr{Port: listenPort}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		conn, err = net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero, Port: listenPort})
		if err != nil {
			return nil, 0, err
		}
	}
	la := conn.LocalAddr().(*net.UDPAddr)
	return conn, la.Port, nil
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
)

// compressPool backs the compressor's output, which used to be a fresh
// bytes.Buffer per packet. A plain OUTPUT buffer with an explicit lifetime
// (sendPacket returns it once the datagram is written): it never aliases the
// receive buffer, unlike the receive-side changes reverted on 2026-08-10.
var compressPool = sync.Pool{New: func() any { b := make([]byte, maxFrameSize); return &b }}

// compressSkip counts consecutive packets whose compression was not worth
// keeping. BATTERY: LZ4 cannot shrink already-compressed bytes, and a phone's
// traffic is almost all exactly that: TLS, QUIC, video. Every one of those
// packets used to pay a full LZ4 pass whose output was thrown away, plus a
// fresh buffer and error object. After a run of failures stop trying, and
// sample one packet in compressRetryEvery so traffic that becomes
// compressible is still picked up. Same gate as the desktop client.
// Wire-compatible: the receiver already accepts compressed and uncompressed
// frames side by side.
var compressSkip atomic.Int64

// Sentinel errors: these fire on every packet of an incompressible stream.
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
	// Post-quantum: once the ML-KEM layer is up for this peer, wrap EVERY frame
	// (data, relayed/exit packets, and admin-key control frames) — except the PQ
	// negotiation frames themselves. pqWrap is a no-op until the layer is ready.
	sealed := false
	if pqEnabled && s != nil && !isPQNegotiation(payload) {
		// Pooled output buffer (pq.go pqWrapTo); returned when this
		// function has written the datagram.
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
	// relay circuit has a synthetic 240/4 address, and this is the single
	// send point that redirects those frames onto the circuit.
	_, err = overlayWriteTo(conn, frame, addr)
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
		// Authenticated → this peer moved. Re-key the session onto raddr.
		old := c.s.addr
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

// buildAddrAnnounce returns an "OVLYCTL1A<ip>" control payload advertising
// this node's overlay IP. Sent right after every handshake and as the 20s
// keepalive, so peers always have a fresh overlay-IP -> endpoint mapping
// (which is also what the relay path routes with).
func buildAddrAnnounce() []byte {
	return append(append(append([]byte{}, ctlMagic...), 'A'), []byte(myOverlayIP)...)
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
		// Zero-trust record (ztcore.go).
		handleZTGossip(body[1:])
		return
	case 'P':
		// Peer seeds the network admin public key (trust-on-first-use). Adopted
		// only if we don't already trust one.
		adoptSeededAdminPub(string(body[1:]), adminSourceLabel(raddr))
		return
	case 'N':
		// Peer announces its friendly name; record it against its static key.
		if s := GlobalSessions.GetByAddr(raddr); s != nil {
			ztNotePeerName(s.peerStatic, string(body[1:]))
		}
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
		// Admin-signed network policy (post-quantum on/off), applied live.
		handlePolicyGossip(body[1:])
		return
	case 'F':
		// Admin-signed node config; a phone applies its discovery part
		// (nodeconfig.go) and re-floods the whole record.
		handleNodeConfigGossip(body[1:])
		return
	case 'p':
		if s := GlobalSessions.GetByAddr(raddr); s != nil && len(body) >= 2 {
			setPeerPQ(s.peerStatic, body[1] == 1)
			if body[1] == 1 && !pqReady(s.peerStatic) {
				pqOfferStartOver(s.peerStatic)
			}
		}
		return
	case 'M':
		if s := GlobalSessions.GetByAddr(raddr); s != nil {
			if reply := handlePQOffer(s.peerStatic, body[1:]); reply != nil {
				_ = sendPacket(GlobalConn, raddr, s, reply)
			}
		}
		return
	case 'm':
		if s := GlobalSessions.GetByAddr(raddr); s != nil {
			handlePQReply(s.peerStatic, body[1:])
		}
		return
	case quietFrame:
		// A sleeping phone asks us to wake it less (quietpeer.go).
		handleQuietFrame(body[1:], raddr)
		return
	case pqResetFrame:
		// Peer lost our shared ML-KEM key (pqheal.go).
		handlePQResetRequest(raddr)
		return
	case pathFrame:
		handlePathReport(raddr, body[1:]) // forwarder.go
		return
	case 'X':
		handlePeerExchange(body[1:], gKP, gPSK)
		return
	case 'T':
		// Roster gossip: the sender and its direct peers (network directory).
		handleRoster(body[1:])
		return
	case 'E':
		handleExitAnnounce(raddr)
		return
	case 'e':
		handleExitPing(raddr, body[1:])
		return
	case 'r':
		handleExitPong(raddr, body[1:])
		return
	case 'A':
		// Peer announces its overlay IP. Only believed if the announcing KEY
		// owns the address (ipbinding.go). Mirrors client/main.go.
		ip := string(body[1:])
		if net.ParseIP(ip) == nil {
			return
		}
		s := GlobalSessions.GetByAddr(raddr)
		if ip == myOverlayIP {
			// Record the claim against the peer's KEY and let the resolver
			// decide which side moves — but only for a claim the peer can
			// prove (a genuine derived collision or a provision). An
			// unprovable claim to our address must never make us move.
			if s != nil && s.Established() {
				if !ipBindings.OwnedBy(s.peerStatic, ip, false) {
					statRxDropIPBinding.Add(1)
					ipBindings.noteRejected(s.peerStatic, ip)
					return
				}
				setPeerOverlayIP(s.peerStatic, ip)
				resolveOverlayIPCollision("announce")
				return
			}
			log.Printf("[WARN] OVERLAY IP CONFLICT: peer %s claims OUR address %s! "+
				"Two nodes derived or were assigned the same IP — pin one of them "+
				"with a fixed address.", raddr, ip)
			return
		}
		// Only LEARN a route to an ADMITTED peer — an ipLearning entry is what
		// makes this node willing to send to it. Identity binding still runs,
		// so a pending device displays correctly; it just isn't routable.
		// Mirrors client/main.go.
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
		// Hand the peer our PEX list, the node roster, and the full
		// admin/network state so it converges immediately (the slow keepalive
		// gossip is just a safety refresh).
		sendPeerExchangeTo(raddr)
		sendRosterTo(raddr)
		syncAdminStateTo(raddr)
	case 'R':
		// Legacy PLAINTEXT relay frame — refused; relayed traffic must use the
		// end-to-end sealed 'Z' frame (e2erelay.go). Mirrors client/main.go.
		refuseLegacyRelay(raddr)
		return
	case e2eFrameType:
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

		if dstIP != myOverlayIP {
			// We're the relay: forward the intact frame one hop toward
			// dstIP, unicast-only (never re-broadcast — loop prevention).
			full := append(append([]byte{}, ctlMagic...), body...)
			forwardControlToward(dstIP, full)
			return
		}

		// This signaling is for us. Reaching us at all proves srcIP is alive
		// AND that a relay path to it exists right now — the only evidence we
		// get for a node holding no direct sessions, since nothing gossips
		// such a node into our roster and ip_learning forgets it between
		// bursts of traffic. Mirrors client/main.go. See heard.go.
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
				ack := buildConnectFrame('K', srcIP, myOverlayIP, myCands)
				sendControlToward(srcIP, ack)
			}
		}
	}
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
	// If an admin managed the tracker list, the managed file is authoritative.
	if mf := managedTrackerFile(); mf != "" {
		if b, err := readStateFile(mf); err == nil {
			out := []string{}
			seen := map[string]bool{}
			for _, line := range strings.Split(string(b), "\n") {
				s := strings.TrimSpace(line)
				if s == "" || seen[s] {
					continue
				}
				seen[s] = true
				out = append(out, s)
			}
			return out
		}
	}
	list := make([]string, 0, len(cfg.Trackers)+8)
	list = append(list, cfg.Trackers...)
	// Always union in the curated defaults so one flaky/dead tracker in the
	// config can never starve discovery. (A mobile app used to ship ONLY
	// tracker.opentrackr.org, which frequently times out — so on iOS the phone
	// found LAN peers but nothing from the tracker swarm. Dedup happens below.)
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

// defaultTrackers is the curated set of public UDP trackers that were actually
// reachable as of this build. Kept in sync with config/trackers.txt (top of
// list). Do NOT re-add the historical openbittorrent / leechers-paradise /
// pomeranian entries — they are dead (NXDOMAIN) and only slow discovery.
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

func controllerHeartbeatLoop(baseURL, peerID string, stop <-chan struct{}) {
	if baseURL == "" {
		return
	}
	log.Printf("Heartbeat enabled, URL: %s", baseURL)
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
		}
		mu.Lock()
		pub := lastPublicIP
		mu.Unlock()

		client := &http.Client{Timeout: 5 * time.Second}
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
	knownPeersMu.Lock()
	knownPeers[p] = time.Now()
	knownPeersMu.Unlock()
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
func holePunchRetryLoop(kp keypair, psk []byte, stop <-chan struct{}) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for n := 0; ; n++ {
		pauseWhileDormant(stop)
		select {
		case <-stop:
			return
		case <-ticker.C:
		}
		// Resting: with a session up, the rest can wait until the overlay is used
		// again. With none, try every 2 minutes. Dormant: not at all.
		if dormant.Load() || (deviceQuiet() && (n%12 != 0 || awakeSessions() > 0)) {
			continue
		}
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
	p, err := strconv.Atoi(portStr)
	if err != nil || p <= 0 || p >= 65535 {
		return false
	}
	return true
}

func isSelf(addr string, stunEndpoint string, listenPort int) bool {
	if addr == stunEndpoint {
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
	sameSiteHairpinGrace = 60 * time.Second
	// Retry ladder bounds. A router without clean NAT loopback would re-form
	// and desync the session on a tight loop — the exact churn hairpin dialing
	// was disabled to avoid — so attempts back off exponentially from the
	// minimum to the maximum. The old flat 10-minute window meant a peer whose
	// FIRST attempt was lost stayed invisible for 10+ minutes even though it
	// was reachable the whole time.
	sameSiteHairpinRetryMin = time.Minute
	sameSiteHairpinRetryMax = 10 * time.Minute
)

// allowSameSiteHairpin reports whether to attempt a LAST-RESORT hairpin dial of
// a same-site peer's public endpoint (its IP equals our own public IP). Same-
// site peers are normally reached over the LAN (+ relay), so we skip the
// hairpin during a grace window to let that happen. But when the LAN path never
// forms — client isolation, or the peer sits on a different subnet/VLAN this
// device can't sweep — the hairpin is the ONLY route to a DIRECT session;
// without it the peer stays relay-only and never appears in the peer list (the
// "phone on Wi-Fi is missing a peer the Mac/server both see" symptom). We then
// allow one attempt per retry window so a misbehaving router can't churn.
func allowSameSiteHairpin(key string) (firstTry, ok bool) {
	now := time.Now()
	sameSiteMu.Lock()
	defer sameSiteMu.Unlock()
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
		if s != nil && s.Established() && myOverlayIP != "" {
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

	announcePort := port
	// Prefer the reflexive port from STUN — that's the port other peers
	// can actually reach us at through our NAT.
	if pubEndpoint != "" {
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
	// Trackers can be switched off (Settings or an admin record) while the
	// list is kept (discovery.go). Checked here, at the announce, so turning
	// them back on needs no retyping.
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

			// BATTERY: a public tracker returns mostly dead addresses and
			// strangers. Each attempt is up to 27 packets over 8 seconds, and
			// they added up to more than a hundred an hour, all day. Once we
			// have peers, a tracker address gets a single try (NoteStranger),
			// and none while the phone is quiet. A real new peer also reaches us
			// through the ones we have (PEX, roster).
			connected := awakeSessions() > 0
			for _, p := range fresh {
				// Remember the peer for the hole-punch retry loop AND
				// try immediately.
				addKnownPeer(p)
				if connected {
					GlobalSessions.NoteStranger(p)
					if deviceQuiet() {
						continue
					}
				}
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

// startLocalDiscovery broadcasts this node's presence on the LAN and
// connects to any overlay peer it hears from. This solves the NAT hairpin
// problem when two nodes share the same public IP — they find each other via
// their private LAN addresses instead of going through the router.
//
// Beacon format (plain text, no auth needed — the Noise handshake provides
// authentication):
//
//	OVLY1:<hex_infohash>:<udp_port>\n
func startLocalDiscovery(infoHash []byte, udpPort int, kp keypair, psk []byte, stop <-chan struct{}) {
	discPort := localDiscoveryPort(infoHash)
	infoHashHex := hex.EncodeToString(infoHash)
	beacon := fmt.Sprintf("OVLY1:%s:%d\n", infoHashHex, udpPort)

	// Listen for beacons from peers on the same LAN.
	//
	// The port is released with the tunnel. The process can outlive it (Android,
	// a network switch on iOS), and a listener left behind made LAN discovery
	// fail on the next connect, with the old one still sweeping.
	//
	// BATTERY: it is also released while the phone is dormant. Other nodes on the
	// Wi-Fi keep looking for new devices, and every beacon that finds a listener
	// wakes the phone up.
	listenAddr := &net.UDPAddr{IP: net.IPv4zero, Port: discPort}
	var sock atomic.Pointer[net.UDPConn] // nil while dormant
	send := func(ip net.IP) {
		if ln := sock.Load(); ln != nil {
			noteRadio(true, len(beacon))
			_, _ = ln.WriteToUDP([]byte(beacon), &net.UDPAddr{IP: ip, Port: discPort})
		}
	}
	receive := func(ln *net.UDPConn) {
		buf := make([]byte, 256)
		// Per-sender reply damping (receiver is single-threaded — plain map).
		lastReply := map[string]time.Time{}
		for {
			n, raddr, err := ln.ReadFromUDP(buf)
			if err != nil {
				return
			}
			noteRadio(false, n)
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
			if err != nil || peerPort <= 0 || peerPort >= 65535 {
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
			if ignoreWhileDormant(&net.UDPAddr{IP: raddr.IP, Port: peerPort}) {
				continue // power.go
			}
			addKnownPeer(peerAddr)
			GlobalSessions.HeardOf(peerAddr)
			// The beacon repeats. Skip (and don't log) if we already
			// have a live session to this peer — otherwise it spams the log and
			// re-kicks a connect that just no-ops.
			if ua, err := net.ResolveUDPAddr("udp", peerAddr); err == nil {
				if GlobalSessions.GetByAddr(ua).Established() {
					continue
				}
			}
			// Reply with our own beacon (unicast, damped to one per sender
			// per 5s) so discovery converges even when only ONE side's
			// probes get through — e.g. an iPhone that heard our sweep but
			// whose own probes were lost by the AP.
			if t, ok := lastReply[raddr.IP.String()]; !ok || time.Since(t) > 5*time.Second {
				lastReply[raddr.IP.String()] = time.Now()
				send(raddr.IP)
			}
			log.Printf("[local-discovery] found LAN peer %s", peerAddr)
			go connectToPeer(peerAddr, kp, psk)
		}
	}
	ready := make(chan struct{}) // the first attempt to listen is over
	go func() {
		first := sync.OnceFunc(func() { close(ready) })
		defer first()
		said := false
		for {
			pauseWhileDormant(stop)
			select {
			case <-stop:
				return
			default:
			}
			ln, err := net.ListenUDP("udp4", listenAddr)
			if err != nil {
				if !said {
					log.Printf("[local-discovery] listen on :%d failed: %v (trying again every minute)", discPort, err)
				}
				said = true
				first()
				select {
				case <-stop:
					return
				case <-time.After(time.Minute):
				}
				continue
			}
			if !said {
				log.Printf("[local-discovery] listening on :%d (infohash %s)", discPort, infoHashHex[:8])
			}
			said = true
			sock.Store(ln)
			first()
			done := make(chan struct{})
			go func() { receive(ln); close(done) }()
			select {
			case <-stop:
			case <-dormantC():
			case <-done: // the system took the socket away
			}
			sock.Store(nil)
			ln.Close()
			<-done
			select {
			case <-stop:
				return
			case <-time.After(100 * time.Millisecond): // never spin on a broken socket
			}
		}
	}()

	// Broadcaster goroutine — send to 255.255.255.255.
	go func() {
		// iOS refuses UDP broadcast without Apple's restricted multicast
		// entitlement, which this app does not have (see the unicast sweep
		// below). There every beacon failed, after opening a socket per
		// interface every 5s: a CPU wake-up for nothing. Android broadcasts.
		if runtime.GOOS == "ios" {
			return
		}
		broadcastAddr := &net.UDPAddr{
			IP:   net.IPv4bcast,
			Port: discPort,
		}
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		started, last := time.Now(), time.Time{}
		for {
			pauseWhileDormant(stop)
			select {
			case <-stop:
				return
			case <-ticker.C:
			}
			// BATTERY: every 5s only while someone may be waiting for a device to
			// show up: at the start and with the app open. Otherwise once a
			// minute, and not at all while the phone is quiet.
			if time.Since(started) > startGrace && !appOpen(time.Now()) &&
				(deviceQuiet() || time.Since(last) < time.Minute) {
				continue
			}
			last = time.Now()
			// Use a fresh socket per broadcast to avoid send/recv
			// collision on the same fd.
			bc, err := net.DialUDP("udp4", nil, broadcastAddr)
			if err != nil {
				continue
			}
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
				enableBroadcast(sc)
				sc.SetDeadline(time.Now().Add(time.Second))
				sc.Write([]byte(beacon))
				sc.Close()
			}
		}
	}()

	// Unicast sweep goroutine — the broadcast beacons above never leave an
	// iPhone: iOS 14+ blocks SENDING and RECEIVING UDP broadcast unless the
	// app holds Apple's restricted multicast entitlement
	// (com.apple.developer.networking.multicast). Plain unicast is always
	// allowed, so while we have no established LAN peer we probe every host
	// on our directly-attached /24-or-smaller subnets with the same beacon.
	// A peer that hears it connects back exactly as it would for a broadcast
	// beacon (the listener doesn't care how the datagram arrived), and its
	// handshake reaches our main UDP port as ordinary unicast. This also
	// fixes LANs whose APs filter broadcast frames. ~254 tiny packets per
	// sweep, paced, and only while no LAN peer is up — negligible.
	go func() {
		// Two paced passes per sweep: Wi-Fi (especially phone radios in
		// power-save) drops bursts of small UDP, so a single probe per host
		// per sweep made discovery hit-or-miss.
		sweep := func() {
			targets := sweepTargets()
			if len(targets) == 0 {
				return
			}
			for pass := 0; pass < 2; pass++ {
				for i, dst := range targets {
					send(dst)
					if i%8 == 7 {
						// Don't burst the AP. A pause per packet would wake the
						// CPU for each of them.
						time.Sleep(16 * time.Millisecond)
					}
				}
				time.Sleep(time.Second)
			}
		}
		// Cadence: twice at the start, and on until a peer answers, for at most a
		// minute and a half (the tunnel usually starts while Wi-Fi is still
		// settling, and the first probes race that). Then every 2 minutes while
		// the app is open, even when we already have LAN peers: someone may be
		// waiting for a NEW device on the same Wi-Fi to show up, and this phone
		// can't send or receive broadcast, so the unicast sweep is the ONLY way
		// they find each other.
		//
		// BATTERY: a sweep is some 500 packets and keeps the Wi-Fi radio busy for
		// 3 seconds, so nobody watching means every 5 minutes, and only while the
		// overlay is in use. Opening the app and joining another network sweep at
		// once (power.go).
		<-ready
		time.Sleep(2 * time.Second)
		sweepNo := 0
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
			// A quick start until the first peer answers, then on demand.
			fast := sweepNo < 2 || (sweepNo < 12 && awakeSessions() == 0)
			for done := time.Now(); ; {
				wait := 30 * time.Second
				if fast {
					wait = 5 * time.Second
				}
				if pauseWhileDormant(stop) {
					fast = false // sweepKick says if somebody is looking
				}
				select {
				case <-stop:
					return
				case <-time.After(wait):
				case <-sweepKick: // the app was opened, or another network
					fast = true
				}
				if ran := time.Since(done); fast || (appOpen(time.Now()) && ran >= lanSweepWatched) ||
					(!deviceQuiet() && ran >= lanSweepUnwatched) {
					break
				}
			}
		}
	}()
}

// How often a phone looks for new LAN peers while the app is open, and while the
// overlay is in use but the app is not open.
const (
	lanSweepWatched   = 2 * time.Minute
	lanSweepUnwatched = 5 * time.Minute
)

// localIPv4Nets returns the IPv4 subnet of every up, non-virtual interface.
//
// CACHED, because this is no longer a cold-path helper. isAttachedLANAddr —
// and through it isPrivateUDPAddr — calls it to decide whether an endpoint is
// on a directly-attached network, and those run inside the ip_learning write
// lock on the packet path and inside the peer-list sort comparator. The
// uncached form issues a routing-table syscall and allocates on every call;
// doing that per packet and per comparison stalls the data path. Interface
// addresses change on the order of seconds at worst (a Wi-Fi roam, a cellular
// handover), so a short TTL costs nothing in accuracy.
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

// localInterfaceIPs returns all non-loopback IPv4 addresses on this machine.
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
			// IPv6 too. Callers use this list to recognise OUR OWN addresses
			// gossiped back at us; with v6 omitted, a peer that shared our v6
			// endpoint got dialled by us as if it were somebody else.
			// Link-local is excluded deliberately: interface-scoped, never
			// announced, pure noise here.
			if ip.IsGlobalUnicast() && !ip.IsLinkLocalUnicast() {
				out = append(out, ip.String())
			}
		}
	}
	return out
}

// subnetBroadcastAddrs returns the directed broadcast address of every
// non-loopback IPv4 interface (e.g. 192.168.20.255 for 192.168.20.203/24). Used as
// a fallback for LAN peer discovery on networks that drop 255.255.255.255.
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
