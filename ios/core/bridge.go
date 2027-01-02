// Package overlaymobile is the gomobile-bindable entry point for the iOS app.
// The NEPacketTunnelProvider extension creates the tunnel, configures the
// overlay IP/route, and owns its file descriptor; it passes that fd (and the
// JSON config) to Start, which runs the full APGO overlay core (vendored in
// this package) over it.
//
// Build the framework from ios/:
//
//	gomobile bind -target=ios -o ios/Overlaymobile.xcframework ./core
//
// The generated Swift API is: OverlaymobileStart(fd, json, &err), OverlaymobileStop().
package overlaymobile

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime/debug"
	"runtime/metrics"
	"strconv"
	"strings"
	"sync"
	"time"
)

// mobileConfig is the JSON the app passes in providerConfiguration.
type mobileConfig struct {
	NetworkName       string   `json:"network_name"`
	PSK               string   `json:"psk"`
	FriendlyName      string   `json:"friendly_name"` // human label shown to peers
	OverlayIP         string   `json:"overlay_ip"`    // bare host, e.g. 10.22.55.30
	OverlayCIDR       string   `json:"overlay_cidr"`  // e.g. 10.22.55.0/24
	Trackers          []string `json:"trackers"`
	RendezvousServers []string `json:"rendezvous_servers"`
	// RendezvousAuth is the credential the rendezvous servers require, either
	// "user:password" (HTTP Basic) or a bearer token. Empty = none.
	RendezvousAuth string `json:"rendezvous_auth"`
	// DHT turns on discovery through the public BitTorrent DHT, in addition to
	// trackers and rendezvous. Pointer so an absent field keeps it OFF, the
	// same default as the desktop client.
	DHT *bool `json:"dht"`
	// TrackersEnabled / RendezvousEnabled switch public trackers and the
	// rendezvous servers off without forgetting them. Pointers so an absent
	// field (an older app build) keeps both ON, as before. The core keeps at
	// least one discovery method on whatever they say (discovery.go).
	TrackersEnabled   *bool    `json:"trackers_enabled"`
	RendezvousEnabled *bool    `json:"rendezvous_enabled"`
	STUNServers       []string `json:"stun_servers"`
	AdminPubKey       string   `json:"admin_public_key"`
	// AdminKeyFP pins the network admin key ("sha256:..."), carried in the
	// join QR. With it, a peer can't seed a different admin key (adminpin.go).
	AdminKeyFP string `json:"admin_key_fp"`
	// ZeroTrust ends the move period of an older network at once (ztmove.go).
	// Everything else is zero trust as it is; false changes nothing.
	ZeroTrust bool   `json:"zero_trust"`
	KeyPath   string `json:"key_path"`  // writable path for the node key
	UseExit   bool   `json:"use_exit"`  // route ALL traffic via an exit (full VPN)
	ExitPeer  string `json:"exit_peer"` // pin ONE exit (overlay IP / name / key); "" = fastest; "public" = public exits only
	// UsePublicExits: fall back to public exit nodes (other APGO users
	// sharing their connection) when no exit on this network is reachable.
	UsePublicExits bool `json:"use_public_exits"`
	// UseRelays: reach peers through a public relay when no direct path can be
	// punched (symmetric NAT / CGNAT). Pointer so an ABSENT field keeps the
	// default ON — an older app build must not silently turn relaying off.
	UseRelays *bool `json:"use_public_relays"`
	// StayReachable: keep the unused phone reachable from other networks. Off
	// by default, because it costs battery (power.go).
	StayReachable bool   `json:"stay_reachable"`
	// StateKey encrypts the files this core keeps (statekey.go). The app holds
	// it in the Keychain / Keystore and passes it on every start.
	StateKey string `json:"state_key"`
	UDPPort   int    `json:"udp_listen_port"`
	Cipher    string `json:"cipher"`
	// KeepaliveSeconds tunes the NAT keepalive (0 = default 10s).
	KeepaliveSeconds int `json:"keepalive_seconds"`
	// Quantum-safe settings are pointers so an ABSENT field defaults to ON —
	// older app builds that don't send them still get post-quantum protection.
	PostQuantum *bool `json:"post_quantum"` // hybrid ML-KEM-768 layer (default on)
	PQAuth      *bool `json:"pq_auth"`      // XXpsk0 handshake auth (default on)
	// IPv6 dual-stack transport. Pointer so an absent field defaults to ON
	// (older app builds that don't send it still get IPv6).
	IPv6 *bool `json:"ipv6"`
	// PortPrediction forces symmetric-NAT port prediction on. Pointer so an
	// absent field defaults to ON, matching the desktop and container configs.
	// The core also enables it by itself once it classifies the NAT as
	// symmetric; this field was missing entirely before, so the phone could
	// never turn it on and stayed RELAYED to every NATed peer behind such a
	// router.
	PortPrediction *bool `json:"port_prediction"`
	// UtunHeader tells the bridge the tun fd carries the 4-byte AF protocol
	// header (raw iOS utun). iOS sets this true; Android (VpnService, raw L3)
	// leaves it false/absent. Without it the iOS data path is broken (see
	// utunwrap.go).
	UtunHeader bool `json:"utun_header"`
	// ManageTrackers marks Trackers as the user-edited, AUTHORITATIVE list
	// (the app's tracker editor). It is persisted to the managed trackers.txt
	// — same semantics as the desktop app — so REMOVALS stick instead of the
	// defaults being unioned back in. An empty list with ManageTrackers=true
	// deletes the managed file, i.e. resets to the curated defaults.
	ManageTrackers bool `json:"manage_trackers"`
	// LogPath / LogLevel drive the in-app diagnostic log (mobilelog.go).
	//
	// The path MUST be inside the shared App Group container: the overlay runs
	// in the tunnel extension, whose own container the app process cannot read,
	// so a log written beside the node key could never be exported from
	// Settings. Level is 0=off, 1=normal, 2=verbose; absent means off, which is
	// the behavior every build before this one had.
	LogPath  string `json:"log_path"`
	LogLevel int    `json:"log_level"`

	// WipeStateNonce, when non-empty and DIFFERENT from the last nonce this
	// device applied, wipes all persisted overlay state (node key, provisions,
	// approvals, admin key material, netconfig, policy) before starting.
	//
	// Why: "Delete this network" in the app only removes the UI profile — the
	// state dir lives in the tunnel extension's container, which the app cannot
	// touch. On rejoin, adoptSelfProvisionAtStartup re-applied the STALE
	// admin-assigned IP from the old provisions.json, so the core announced an
	// overlay IP the OS tunnel wasn't configured with and the device got no
	// traffic until an admin re-provisioned it. The app sets a fresh nonce when
	// the user deletes a network; the nonce guard makes the wipe one-shot, so
	// OS-initiated tunnel restarts reusing the same saved config don't wipe
	// freshly re-joined state.
	WipeStateNonce string `json:"wipe_state_nonce"`
}

var (
	bridgeMu sync.Mutex
	running  bool
	stopCh   chan struct{}
	tunFile  *os.File
)

// Start runs the overlay over the tunnel file descriptor the platform provides.
// It returns immediately (the overlay runs on its own goroutines). Safe to call
// once; call Stop before starting again.
func Start(tunFD int, configJSON string) error {
	bridgeMu.Lock()
	defer bridgeMu.Unlock()
	if running {
		return errors.New("overlay already running")
	}

	var mc mobileConfig
	if err := json.Unmarshal([]byte(configJSON), &mc); err != nil {
		return err
	}
	if mc.NetworkName == "" || mc.PSK == "" {
		return errors.New("network_name and psk are required")
	}

	// Before anything else can log: a capture session has to include startup,
	// which is where the NAT classification and the first relay-policy verdicts
	// are decided. Off (or no path) leaves logging on stderr, as before.
	startMobileLog(mc.LogPath, mc.LogLevel)

	cfg := toClientConfig(mc)

	// One-shot state wipe requested by the app (user deleted / forgot this
	// network). Must run BEFORE the env paths below are read by run().
	if mc.WipeStateNonce != "" {
		maybeWipeState(filepath.Dir(cfg.NodePrivateKey), mc.WipeStateNonce)
	}

	// Before anything reads or writes a state file.
	if err := useStateKey(mc.StateKey, filepath.Dir(cfg.NodePrivateKey)); err != nil {
		return err
	}

	// loadAdminPublicKey reads ADMIN_PUBLIC_KEY from the environment; set it so
	// the app-provided admin key is trusted from the first packet.
	// CLEAR it otherwise: the process can outlive a network switch, and a
	// previous profile's key left in the environment would be trusted here.
	if mc.AdminPubKey != "" {
		_ = os.Setenv("ADMIN_PUBLIC_KEY", mc.AdminPubKey)
	} else {
		_ = os.Unsetenv("ADMIN_PUBLIC_KEY")
	}
	// Set or CLEAR the pin: the extension process can outlive a network
	// switch, and a stale pin would refuse the new network's admin key.
	if mc.AdminKeyFP != "" {
		_ = os.Setenv("ADMIN_KEY_FP", mc.AdminKeyFP)
	} else {
		_ = os.Unsetenv("ADMIN_KEY_FP")
	}
	if mc.ZeroTrust {
		_ = os.Setenv("ZERO_TRUST", "1")
	} else {
		_ = os.Unsetenv("ZERO_TRUST")
	}
	// Persist admin-assigned provisions (IP/name) next to the node key so an
	// assigned overlay IP is adopted on the next reconnect, and seeded admin keys
	// survive restarts.
	//
	// Admin-signed state goes in THIS network's own subdirectory (netstate.go):
	// the directory is shared by every profile, and a previous network's admin
	// key and signed records must not carry over into this one.
	if dir := filepath.Dir(cfg.NodePrivateKey); dir != "" {
		known := networkStateKnown(dir, mc.NetworkName, mc.PSK)
		ndir, err := networkStateDir(dir, mc.NetworkName, mc.PSK)
		if err != nil {
			return err
		}
		if !known {
			// Written now: if this start is cut short, the next one finds the
			// directory, and must not take the network for an older one.
			_ = ztMoveWrite(filepath.Join(ndir, ztMoveFile), map[string]int64{})
		}
		_ = os.Setenv("PROVISIONS_FILE", filepath.Join(ndir, "provisions.json"))
		_ = os.Setenv("ADMIN_PUBKEY_FILE", filepath.Join(ndir, "admin-pubkey"))
		// Admission approvals, network-config rotation, and managed trackers.
		_ = os.Setenv("APPROVALS_FILE", filepath.Join(ndir, "approvals.json"))
		_ = os.Setenv("NETCONFIG_FILE", filepath.Join(ndir, "netconfig.json"))
		_ = os.Setenv("TRACKERS_FILE", filepath.Join(dir, "trackers.txt"))
		_ = os.Setenv("POLICY_FILE", filepath.Join(ndir, "policy.json"))
		// Admin-signed node config (discovery settings applied network-wide).
		_ = os.Setenv("NODE_CONFIG_FILE", filepath.Join(ndir, "nodeconfig.json"))
		// Zero-trust records and this device's admin delegate key (ztmobile.go).
		_ = os.Setenv("ZT_STATE_FILE", filepath.Join(ndir, "zt-state.json"))
		_ = os.Setenv("ZT_DELEGATE_KEY_FILE", filepath.Join(ndir, "delegate.key"))
		// The DHT keeps its routing table here so a reconnect rejoins the
		// swarm at once instead of re-bootstrapping from the public routers.
		_ = os.Setenv("DHT_STATE_FILE", filepath.Join(dir, "dht.dat"))
	}

	// User-managed tracker list (the app's Settings editor): persist it to the
	// managed trackers.txt, which loadTrackerList treats as authoritative — the
	// exact behavior of the desktop app's tracker manager. An empty managed
	// list resets to the curated defaults.
	if mc.ManageTrackers {
		gTrackerFile = trackerFilePath()
		if len(mc.Trackers) > 0 {
			_ = saveTrackers(mc.Trackers)
		} else {
			_ = os.Remove(gTrackerFile)
		}
	}

	// Wrap the OS tunnel fd. Android's VpnService fd is raw L3 (IPv4), but a raw
	// iOS utun fd prefixes every packet with a 4-byte AF header — the app sets
	// utun_header=true in that case so we strip/prepend it (see utunwrap.go).
	// Getting this wrong makes the tunnel form sessions but move no data.
	f := os.NewFile(uintptr(tunFD), "tun")
	if f == nil {
		return errors.New("invalid tun fd")
	}
	var tun io.ReadWriteCloser = f
	if mc.UtunHeader {
		tun = newUtunRW(f)
	}

	stop := make(chan struct{})
	stopCh = stop
	tunFile = f
	running = true
	statStart(filepath.Dir(cfg.NodePrivateKey))

	// MEMORY GUARD. iOS network extensions are hard-capped at ~50 MB — the OS
	// kills the process with EXC_RESOURCE (high watermark memory limit
	// exceeded) the instant RSS crosses it. Go's default GC (GOGC=100) lets
	// the heap DOUBLE between collections, so even a ~20 MB live heap spikes
	// past the cap under handshake/PQ bursts. Cap the runtime's footprint
	// well under the limit and collect at half as much again (at 20% it ran for
	// every megabyte while something was downloaded). Also return freed pages to the OS
	// periodically — iOS judges the extension by RSS, and Go's background
	// scavenger is too lazy for a 50 MB budget. (Android has no such cap,
	// but the same tuning is a safe footprint reduction there.)
	debug.SetMemoryLimit(30 << 20) // 30 MB ceiling for the whole Go runtime
	debug.SetGCPercent(50)
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			pauseWhileDormant(stop)
			select {
			case <-stop:
				return
			case <-t.C:
				freeIdleMemory()
			}
		}
	}()

	go func() {
		if err := run(tun, cfg, stop); err != nil {
			bridgeMu.Lock()
			running = false
			bridgeMu.Unlock()
		}
	}()
	return nil
}

// idleHeapLimit is how much unused heap may stay mapped before it is returned
// to the OS. Small next to the ~50 MB cap.
const idleHeapLimit = 4 << 20

// freeIdleMemory returns unused heap to the OS when there is enough of it to
// matter. debug.FreeOSMemory forces a full garbage collection, so calling it
// every 30s regardless was a steady CPU cost on a phone doing nothing.
func freeIdleMemory() {
	m := []metrics.Sample{{Name: "/memory/classes/heap/free:bytes"}}
	metrics.Read(m)
	if m[0].Value.Kind() != metrics.KindUint64 || m[0].Value.Uint64() > idleHeapLimit {
		debug.FreeOSMemory()
	}
}

// Stop tears the overlay down and closes the tunnel.
func Stop() {
	bridgeMu.Lock()
	defer bridgeMu.Unlock()
	if !running {
		return
	}
	if stopCh != nil {
		close(stopCh)
		stopCh = nil
	}
	if tunFile != nil {
		_ = tunFile.Close()
		tunFile = nil
	}
	running = false
	statStop()
	// Flush and release the file so the app never shares a half-written tail.
	stopMobileLog()
}

// Running reports whether the overlay is active (for the app's status UI).
func Running() bool {
	bridgeMu.Lock()
	defer bridgeMu.Unlock()
	return running
}

// PeersJSON returns the current peer/session list as a JSON array (SessionInfo
// shape: overlay_ip, name, key_fp, established, post_quantum, last_seen_unix, …).
// The app renders its live "Peers" list from this — on iOS via the tunnel
// extension's sendProviderMessage, on Android by calling this directly (the
// VpnService shares the process, hence the same Go runtime + GlobalSessions).
func PeersJSON() string {
	bridgeMu.Lock()
	up := running
	bridgeMu.Unlock()
	if !up || GlobalSessions == nil {
		return "[]"
	}
	noteAppOpen() // only the app on screen asks (power.go)
	b, err := json.Marshal(GlobalSessions.Snapshot())
	if err != nil {
		return "[]"
	}
	return string(b)
}

// --- admission control from the phone ---------------------------------------
//
// gomobile only exports a narrow set of types across the language boundary
// (strings, ints, bools, errors), so these are deliberately string-in /
// error-out rather than passing structs around.

// AdminKeyAvailable reports whether this device holds the network admin key
// and can therefore sign approvals given the password.
//
// The app should call this before showing an Approve button: this device's own
// key counts once an admin has certified it, so on a freshly installed phone it
// is false first. A button that appears and then fails is worse than one that
// appears a few seconds late.
func AdminKeyAvailable() bool { return adminKeyAvailable() }

// AdmissionRequired reports whether this network gates new devices at all
// (i.e. it has an admin key). When false there is nothing to approve and the
// app should not show any of this.
func AdmissionRequired() bool { return admissionRequired() }

// SelfApproved reports whether THIS device is approved on the network.
func SelfApproved() bool { return selfApproved() }

// SelfPubKey returns this device's own static key (base64), or "" when the
// overlay is not running.
func SelfPubKey() string {
	bridgeMu.Lock()
	up := running
	bridgeMu.Unlock()
	if !up {
		return ""
	}
	return base64.StdEncoding.EncodeToString(gKP.pub[:])
}

// ApproveDevice approves (or denies) a peer by its base64 static key, using the
// network admin password. The signed record is applied locally and flooded to
// the mesh, exactly as the desktop and container panels do it.
//
// action is "approve" or "deny"; anything else is treated as "approve" so a
// caller passing "" gets the safe, obvious meaning rather than a silent no-op.
func ApproveDevice(password, pubKeyB64, action string) error {
	if pubKeyB64 == "" {
		return errors.New("no device key given")
	}
	if password == "" && !delegateActive() {
		return errors.New("network admin password required")
	}
	if action != "approve" && action != "deny" {
		action = "approve"
	}
	if !admissionRequired() {
		return errors.New("this network has no admin key, so devices do not need approval")
	}
	rec, err := signApproval(password, pubKeyB64, action)
	if err != nil {
		return err
	}
	if err := applyAndGossipApproval(rec); err != nil {
		return err
	}
	// An approval admits nobody by itself: issue the device certificate too (its
	// assigned or key-derived address, no tags).
	if action == "approve" {
		return issueDeviceCert(password, pubKeyB64, "", "", "", false)
	}
	return nil
}

// AdminKeyOffersJSON lists the admin keys other devices name while this one
// trusts none: [{"fingerprint","from",...}], "[]" if there is nothing to
// confirm. Only a device set up by hand gets here; a join QR names the key.
func AdminKeyOffersJSON() string {
	offers := pendingAdminOffers()
	if len(offers) == 0 {
		return "[]"
	}
	b, err := json.Marshal(offers)
	if err != nil {
		return "[]"
	}
	return string(b)
}

// TrustAdminKey trusts the offered admin key with this fingerprint, once the
// user has compared it with the one an admin panel shows.
func TrustAdminKey(fingerprint string) error { return trustOfferedAdminKey(fingerprint) }

// --- zero trust (ztcore.go, ztmobile.go) -------------------------------------

// ZeroTrustStatus returns the zero-trust state as JSON: whether it is on, this
// device's certificate and its expiry, the access rules, delegations and the
// certificates this device holds.
func ZeroTrustStatus() string {
	b, err := json.Marshal(ztStatus())
	if err != nil {
		return "{}"
	}
	return string(b)
}

// DelegatePublicKey returns this device's admin delegate public key (base64),
// creating the key on first use. An admin holding the root key certifies it
// ("Add admin device" in the desktop or container panel) to make this phone
// an admin device that signs without the admin password.
func DelegatePublicKey() (string, error) {
	_, raw, err := loadDelegateKey(true)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}

// DelegateActive reports whether this device is a certified admin device.
func DelegateActive() bool { return delegateActive() }

// IssueDeviceCert issues (or renews) a zero-trust device certificate. ip ""
// uses the device's assigned or key-derived address; tags is comma-separated.
// password is only needed when this device is not a certified admin device.
func IssueDeviceCert(password, pubKeyB64, ip, tags string, exit bool) error {
	return issueDeviceCert(password, pubKeyB64, ip, "", tags, exit)
}

// PendingAddress returns a new overlay address an admin has assigned this device
// that will take effect on the next (re)connect, or "" if none. The app polls
// this to warn the user and re-establish the tunnel.
func PendingAddress() string {
	return getPendingAddress()
}

// IPConflictJSON returns the last overlay-address collision as JSON, or "null"
// when there is none. See ipclaim.go for the shape and what each state means.
//
// A pending address set by the collision resolver reaches the app through
// PendingAddress like any admin assignment — the app reconnects and the move is
// done. This exists so the app can also SAY why the address changed: without
// it, a device silently comes back on a different overlay IP than the one the
// person was told to use.
//
// gomobile exposes this to Kotlin/Swift as ipConflictJSON().
func IPConflictJSON() string {
	rec := getIPConflict()
	if rec == nil {
		return "null"
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return "null"
	}
	return string(b)
}

func toClientConfig(mc mobileConfig) *ClientConfig {
	cfg := &ClientConfig{
		NetworkName:       mc.NetworkName,
		PSK:               mc.PSK,
		FriendlyName:      mc.FriendlyName,
		OverlayCIDR:       mc.OverlayCIDR,
		UDPListenPort:     mc.UDPPort,
		STUNServers:       mc.STUNServers,
		Trackers:          mc.Trackers,
		RendezvousServers: mc.RendezvousServers,
		RendezvousAuth:    strings.TrimSpace(mc.RendezvousAuth),
		DHT:               mc.DHT != nil && *mc.DHT,
		TrackersEnabled:   mc.TrackersEnabled,
		RendezvousEnabled: mc.RendezvousEnabled,
		Cipher:            mc.Cipher,
		KeepaliveSeconds:  mc.KeepaliveSeconds,
		// Quantum-safe by default: absent flags mean ON.
		PostQuantum: mc.PostQuantum == nil || *mc.PostQuantum,
		PQAuth:      mc.PQAuth == nil || *mc.PQAuth,
		IPv6:        mc.IPv6 == nil || *mc.IPv6, // default ON
		// Symmetric-NAT port prediction, default ON. The core also enables it
		// on its own once it classifies the NAT as symmetric.
		PortPrediction: mc.PortPrediction == nil || *mc.PortPrediction,
		Compression:    true,
		UseExit:        mc.UseExit,
		ExitPeer:       mc.ExitPeer,
		UsePublicExits: mc.UsePublicExits,
		UseRelays:      mc.UseRelays,
		StayReachable:  mc.StayReachable,
		NodePrivateKey: keyPathOrDefault(mc.KeyPath),
	}
	if cfg.OverlayCIDR == "" {
		cfg.OverlayCIDR = "10.22.55.0/24"
	}
	// Turn the bare overlay IP into a CIDR (mask inherited from overlay_cidr).
	if mc.OverlayIP != "" {
		ones := 24
		if _, ipnet, err := net.ParseCIDR(cfg.OverlayCIDR); err == nil {
			ones, _ = ipnet.Mask.Size()
		}
		cfg.Tun.AddressCIDR = mc.OverlayIP + "/" + strconv.Itoa(ones)
	}
	if len(cfg.STUNServers) == 0 {
		cfg.STUNServers = []string{"stun.l.google.com:19302", "stun1.l.google.com:19302"}
	}
	return cfg
}

// maybeWipeState deletes every piece of persisted overlay state in dir if
// nonce differs from the last nonce already applied (recorded in .wipe-nonce).
// Wiping the node key gives the device a FRESH identity on rejoin — required
// when the old key was revoked network-side after a "forget", and it makes the
// derived overlay IP consistent with what peers will learn.
func maybeWipeState(dir, nonce string) {
	if dir == "" || dir == "." {
		return
	}
	marker := filepath.Join(dir, ".wipe-nonce")
	if b, err := os.ReadFile(marker); err == nil && strings.TrimSpace(string(b)) == nonce {
		return // already applied — don't wipe freshly re-joined state
	}
	for _, f := range []string{
		"node.key",
		"provisions.json",
		"approvals.json",
		"admin-pubkey",
		"admin-key-sealed.json",
		"netconfig.json",
		"policy.json",
		"nodeconfig.json",
		"revocations.json",
		"trackers.txt",
		"node-settings.json",
	} {
		_ = os.Remove(filepath.Join(dir, f))
	}
	removeNetworkStateDirs(dir)
	_ = os.MkdirAll(dir, 0o700)
	_ = os.WriteFile(marker, []byte(nonce), 0o600)
}

// ResetState wipes all persisted overlay state (node key, provisions, admin
// key material, …) in the directory containing keyPath — or the default state
// dir when keyPath is "". Exposed to the apps for an explicit "forget
// everything about this network" action while the overlay is stopped.
func ResetState(keyPath string) {
	bridgeMu.Lock()
	defer bridgeMu.Unlock()
	if running {
		return // never yank the key out from under a live overlay
	}
	dir := filepath.Dir(keyPathOrDefault(keyPath))
	// Force the wipe regardless of any previously recorded nonce.
	_ = os.Remove(filepath.Join(dir, ".wipe-nonce"))
	maybeWipeState(dir, "reset-"+strconv.FormatInt(time.Now().UnixNano(), 10))
}

func keyPathOrDefault(p string) string {
	p = strings.TrimSpace(p)
	if p != "" {
		return p
	}
	// Fall back to a persistent per-user path if the app didn't supply one.
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		dir := home + "/Library/APGO"
		_ = os.MkdirAll(dir, 0o700)
		return dir + "/node.key"
	}
	return os.TempDir() + "/apgo-node.key"
}
