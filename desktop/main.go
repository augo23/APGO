// overlay-desktop is the APGO tray app for macOS, Windows and Linux. It
// shows connection status and peer count, lets you enter the network config via
// a local web form, exposes the admin panel, and connects/disconnects the
// native client. Everything here is OS-independent; the small platform layer
// (elevation, native dialogs, browser open, exe name) lives in
// platform_darwin.go, platform_windows.go and platform_linux.go.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gopkg.in/yaml.v3"
)

var (
	mStatus     *trayItem
	mPeers      *trayItem
	mConnect    *trayItem
	mDisconnect *trayItem
	mSettings   *trayItem
	mAdmin      *trayItem
	mLogin      *trayItem
	mBoot       *trayItem
	mQuit       *trayItem
)

func main() {
	args, done := startedOtherwise(os.Args)
	if done {
		return
	}
	setupLogging()
	if isCLI(args) { // `apgo ...`: the command line, cli.go
		os.Exit(runCLI(desktopCLI(), args[1:]))
	}
	runTray(onReady)
}

// opMu serializes the privileged connect/disconnect operations. Without it a
// second Connect (e.g. the login auto-connect racing a user click, or the admin
// panel and the tray both firing) could stack two osascript prompts and two
// clients writing the same pid file / config at once.
var opMu sync.Mutex

// setupLogging sends this app's own log (including recovered-panic traces) to
// ~/.apgo/desktop.log. Inside a .app bundle stderr goes nowhere, so without
// this a crash left no trace to diagnose.
func setupLogging() {
	f, err := os.OpenFile(filepath.Join(appDir(), "desktop.log"),
		os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return
	}
	log.SetOutput(f)
	log.SetFlags(log.LstdFlags | log.Lmsgprefix)
	log.SetPrefix("apgo-desktop ")
}

// safeRun runs fn and turns any panic into a logged line + a notification
// instead of a process crash. A menu-bar app is expected to sit running for
// days; a transient panic in one action (a bad osascript result, a nil field
// from a half-written config, a systray hiccup) must not take the whole app
// down — which was the "crashes from time to time" symptom, since NOTHING in
// this app recovered and every action runs in its own goroutine.
func safeRun(name string, fn func()) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[recover] %s panicked: %v\n%s", name, r, debug.Stack())
			notify("APGO hit a problem (" + name + ") but kept running.")
		}
	}()
	fn()
}

// safeGo is safeRun in its own goroutine — the crash-safe replacement for the
// bare `go doThing()` calls scattered across the app.
func safeGo(name string, fn func()) { go safeRun(name, fn) }

func onReady() {
	mStatus = addTrayItem("○ Disconnected", "")
	mStatus.Disable()
	mPeers = addTrayItem("Peers: —", "")
	mPeers.Disable()
	addTraySeparator()
	mConnect = addTrayItem("Connect", "Join the overlay")
	mDisconnect = addTrayItem("Disconnect", "Leave the overlay")
	mSettings = addTrayItem("Settings…", "Network name, PSK, subnet, admin key")
	mAdmin = addTrayItem("Admin panel…", "Sessions, revoke, logs")
	setupNetworksMenu() // "Networks" submenu: add / switch / save / delete profiles
	mLogin = addTrayCheckbox("Start at login", "Launch APGO and connect when you log in", loginStartEnabled())
	if bootStartSupported() {
		mBoot = addTrayCheckbox("Connect at system startup (no login)",
			"Bring the overlay up at boot, before anyone logs in (installs a system service)", bootStartEnabled())
	}
	addTraySeparator()
	mQuit = addTrayItem("Quit", "")

	startAdminServer()

	// If start-at-login is on and we have a usable config, connect automatically
	// once the tray is up (this run was almost certainly triggered by login).
	if loginStartEnabled() && canConnect() {
		safeGo("auto-connect", func() {
			time.Sleep(1500 * time.Millisecond)
			if _, ok := fetchInfo(); !ok { // not already running
				doConnect()
			}
		})
	}

	safeGo("menu loop", loop)
}

func loop() {
	poll := time.NewTicker(2 * time.Second)
	defer poll.Stop()
	safeRun("refreshStatus", refreshStatus)
	// A nil menu item (boot-start unsupported) yields a nil channel, which simply
	// never fires in the select below.
	var bootCh <-chan struct{}
	if mBoot != nil {
		bootCh = mBoot.ClickedCh
	}
	for {
		select {
		case <-mConnect.ClickedCh:
			safeGo("connect", doConnect)
		case <-mDisconnect.ClickedCh:
			safeGo("disconnect", doDisconnect)
		case <-mSettings.ClickedCh:
			safeGo("settings", doSettings)
		case <-mAdmin.ClickedCh:
			safeRun("admin panel", openAdminPanel)
		case <-mLogin.ClickedCh:
			safeRun("start-at-login", toggleLoginStart)
		case <-bootCh:
			safeRun("boot-start", toggleBootStart)
		case <-mQuit.ClickedCh:
			quitTray()
			return
		case <-poll.C:
			safeRun("refreshStatus", refreshStatus)
		}
	}
}

// toggleLoginStart flips the OS login item and syncs the menu checkbox.
func toggleLoginStart() {
	enable := !loginStartEnabled()
	if err := setLoginStart(enable); err != nil {
		notify("Couldn't change start-at-login: " + err.Error())
		return
	}
	if enable {
		mLogin.Check()
		notify("APGO will start and connect when you log in.")
	} else {
		mLogin.Uncheck()
		notify("APGO will no longer start at login.")
	}
}

// toggleBootStart installs or removes the boot-time system service that brings
// the overlay up BEFORE any user logs in (macOS LaunchDaemon / Windows
// scheduled task running as SYSTEM / systemd service). Unlike "Start at login", this connects the
// network at boot without a GUI session; the tray UI still only appears once
// someone logs in, and reflects the already-live connection. Installing needs a
// one-time admin/UAC approval.
func toggleBootStart() {
	if mBoot == nil || !bootStartSupported() {
		return
	}
	enable := !bootStartEnabled()
	if enable && !canConnect() {
		notify("Set a network name and PSK in Settings before enabling startup connection.")
		return
	}
	if err := setBootStart(enable); err != nil {
		notify("Couldn't change startup connection: " + err.Error())
		return
	}
	if enable {
		mBoot.Check()
		notify("APGO will connect at system startup, before login.")
	} else {
		mBoot.Uncheck()
		notify("APGO will no longer connect at startup.")
	}
}

// doAddNetwork starts a BRAND-NEW network: it first snapshots the current
// network as its own switchable profile (so it isn't lost), then opens Settings
// with a blank form. Saving writes the new network as the active config and
// registers it as its own profile — i.e. "save and switch to it", with the old
// network still available under the Networks submenu.
func doAddNetwork() {
	_, _ = registerCurrentProfile() // preserve the current network, if named
	if adminAddr == "" {
		openNewNetworkWindow()
		return
	}
	openPanel("/settings?new=1")
}

// --- status --------------------------------------------------------------

// trayState is what the top of the menu shows.
type trayState struct {
	status, tip, peers string
	connect, stop      bool // the items that can be used
}

var (
	trayMu    sync.Mutex
	trayShown trayState
)

// show updates the menu if anything changed: on Linux every update is a message
// to the desktop, and this runs every two seconds.
func (s trayState) show() {
	trayMu.Lock()
	defer trayMu.Unlock()
	if s == trayShown {
		return
	}
	trayShown = s
	mStatus.SetTitle(s.status)
	mStatus.SetTooltip(s.tip)
	mPeers.SetTitle(s.peers)
	for item, on := range map[*trayItem]bool{mConnect: s.connect, mDisconnect: s.stop} {
		if on {
			item.Enable()
		} else {
			item.Disable()
		}
	}
}

func refreshStatus() {
	info, ok := fetchInfo()
	if cliMode { // no menu to update
		if ok && !appKeySynced.Load() {
			syncStateKey()
		}
		return
	}
	if ok {
		if !appKeySynced.Load() {
			safeGo("encrypt files", syncStateKey)
		}
		// A client parked in setup mode (started before the network was
		// configured) answers /api/info too — it is NOT connected. Showing
		// "● Connected" for it hid the real state and disabled the Connect
		// item, the one action that can un-park it.
		if ns, _ := info["needs_setup"].(bool); ns {
			trayState{status: "○ Waiting for setup", peers: "Peers: —", connect: true, stop: true}.show()
			return
		}
		ip, _ := info["overlay_ip"].(string)
		sess := 0
		if f, ok := info["sessions"].(float64); ok {
			sess = int(f)
		}
		label := "● Connected"
		if ip != "" {
			label += "  " + ip
		}
		trayState{status: label, peers: fmt.Sprintf("Peers: %d", sess), stop: true}.show()
		return
	}
	// "Disconnected" is a guess: it only means WE could not reach the
	// client. Say which, so the case where the client is fine and the app
	// is locked out (root-owned ~/.apgo) is not mistaken for an outage.
	s := trayState{status: "○ Disconnected", tip: controlSocketDiagnosis(), peers: "Peers: —",
		connect: true, stop: true} // allow a forced stop even when we cannot query
	switch {
	case clientLocked.Load():
		s.tip, s.status = lockedHelp(), "⚠ Locked: open Settings"
	case strings.Contains(s.tip, "permission denied"), strings.Contains(s.tip, "owned by root"):
		s.status = "⚠ Cannot reach client (permissions)"
	case strings.Contains(s.tip, "did not answer"):
		s.status = "⚠ Client not responding"
	}
	s.show()
}

// controlSocketDiagnosis explains, in one sentence, why the app cannot talk to
// the client — instead of the app saying "connection error" while the client
// is demonstrably alive (phones still list this machine).
//
// Every cause here has been seen in the wild and they are indistinguishable
// from the UI: the socket file missing (client not running), the socket
// present but stale (client died without cleaning up), no permission to
// traverse ~/.apgo (root created it before the installer did, leaving it
// root-owned 0700 — the client then works fine as root while the user's app
// is locked out), or the socket answering too slowly.
func controlSocketDiagnosis() string {
	sock := controlSocket()
	dir := appDir()

	if fi, err := os.Stat(dir); err != nil {
		return "cannot read " + dir + ": " + err.Error()
	} else if !fi.IsDir() {
		return dir + " exists but is not a directory"
	}
	// Can THIS process (the user) traverse the directory at all?
	if f, err := os.Open(dir); err != nil {
		return "no permission to open " + dir + " — it is probably owned by root. " +
			"Fix: sudo chown -R $(id -un) " + dir
	} else {
		f.Close()
	}
	st, err := os.Stat(sock)
	if err != nil {
		if os.IsNotExist(err) {
			return "no control socket at " + sock + " — the client is not running. Click Connect."
		}
		return "cannot stat " + sock + ": " + err.Error()
	}
	if st.Mode()&os.ModeSocket == 0 {
		return sock + " is not a socket (stale file). Remove it and Connect again."
	}
	// It exists and is a socket: try a bare connect to separate "nobody is
	// listening" (stale) from "not allowed" (ownership/permissions).
	c, err := net.DialTimeout("unix", sock, 3*time.Second)
	if err == nil {
		c.Close()
		return "the client is listening but did not answer in time — it may be busy or wedged; " +
			"Disconnect and Connect again."
	}
	if os.IsPermission(err) {
		return "permission denied on " + sock + " — the client is running as root and this app cannot " +
			"reach it. Fix: sudo chown -R $(id -un) " + dir + " then Disconnect and Connect."
	}
	return "stale control socket at " + sock + " (nothing is listening) — the client exited. Click Connect."
}

// clientLocked: the client is up but waits for the key to its files, and this
// app does not have it (statekey.go).
var clientLocked atomic.Bool

func fetchInfo() (map[string]any, bool) {
	m, ok := fetchInfoOnce()
	id, locked := m["needs_state_key"].(string)
	if !ok || !locked {
		clientLocked.Store(false)
		return m, ok
	}
	if !unlockClient(id) {
		clientLocked.Store(true)
		return nil, false
	}
	// It goes on starting: report what it says once it is up.
	for i := 0; i < 20; i++ {
		time.Sleep(500 * time.Millisecond)
		if m, ok := fetchInfoOnce(); ok && m["needs_state_key"] == nil {
			clientLocked.Store(false)
			return m, true
		}
	}
	return nil, false
}

func fetchInfoOnce() (map[string]any, bool) {
	cl := &http.Client{
		// 6s, not 2s. This result decides whether a client is ALREADY
		// RUNNING, and a false "no" is expensive: Connect then launches a
		// second client, which dies on the already-bound UDP port, so the
		// user sees a connect error while the original client keeps running
		// perfectly (their phone still lists this machine). /api/info walks
		// the interface list, so a busy or sleepy machine can exceed a 2s
		// budget — err on the side of waiting rather than double-launching.
		Timeout: 6 * time.Second,
		Transport: &http.Transport{
			// The client is made per call, so a kept-alive connection could never
			// be reused and stayed open on both ends for good.
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", controlSocket())
			},
		},
	}
	resp, err := cl.Get("http://unix/api/info")
	if err != nil {
		return nil, false
	}
	defer resp.Body.Close()
	var m map[string]any
	if json.NewDecoder(resp.Body).Decode(&m) != nil {
		return nil, false
	}
	return m, true
}

// doConnect / doDisconnect, notify, openBrowser and the
// clientExeName constant are platform-specific — see platform_darwin.go,
// platform_windows.go and platform_linux.go.

// --- settings ------------------------------------------------------------

// doSettings opens network Settings inside the gated admin panel, so first run
// forces creating an admin username/password before the settings form, and
// saving returns to the dashboard. (The standalone settings window in
// settings.go remains as a fallback but is no longer the primary entry.)
func doSettings() {
	if cliMode {
		return // the command says what is missing
	}
	if adminAddr == "" {
		openSettingsWindow()
		return
	}
	openPanel("/settings")
}

// networkHasAdminKey reports whether this device already knows a network admin
// key — either because it holds the signing key, has it pinned in config, or has
// received it via peer seeding (TOFU). Used to decide whether Settings offers to
// CREATE one.
func networkHasAdminKey() bool {
	if adminKeyAvailable() {
		return true
	}
	if strings.TrimSpace(loadConfig().AdminPublicKey) != "" {
		return true
	}
	if b, err := os.ReadFile(adminPubKeyPath()); err == nil && strings.TrimSpace(string(b)) != "" {
		return true
	}
	return false
}

// currentNetworkAdminPub returns the network admin public key this device knows,
// or "".
func currentNetworkAdminPub() string {
	if p := adminPublicKeyB64(); p != "" {
		return p
	}
	if p := strings.TrimSpace(loadConfig().AdminPublicKey); p != "" {
		return p
	}
	if b, err := os.ReadFile(adminPubKeyPath()); err == nil {
		return strings.TrimSpace(string(b))
	}
	return ""
}

func ensureFile(p string) {
	if _, err := os.Stat(p); err != nil {
		_ = os.WriteFile(p, []byte{}, 0o644)
	}
}

// --- config + paths ------------------------------------------------------

type mConfig struct {
	NetworkName    string `yaml:"network_name"`
	PSK            string `yaml:"psk"`
	FriendlyName   string `yaml:"friendly_name"`
	OverlayCIDR    string `yaml:"overlay_cidr"`
	NodePrivateKey string `yaml:"node_private_key"`
	UDPListenPort  int    `yaml:"udp_listen_port"`
	Cipher         string `yaml:"cipher"`
	PostQuantum    bool   `yaml:"post_quantum"`
	// PQAuth is only written when a join code says so; nil leaves the file's
	// value, or the client's default (on). It must match on every node.
	PQAuth *bool `yaml:"pq_auth,omitempty"`
	// IPv6 enables the dual-stack transport (on by default). Overlay stays IPv4.
	IPv6 bool `yaml:"ipv6"`
	// PortPrediction forces symmetric-NAT port prediction on. The client also
	// turns it on by itself once it classifies the NAT as symmetric, so this is
	// an override rather than a switch. It was previously absent from this
	// struct entirely, which meant the key never appeared in the generated
	// client.yaml and the desktop build could not enable it at all — on a
	// router with symmetric NAT that left every NATed peer permanently RELAYED
	// with no way to change it short of hand-editing the file.
	PortPrediction bool `yaml:"port_prediction"`
	// ExitNode offers THIS device as an INTERNAL exit node: it NATs traffic
	// from devices on its own network out its physical interface so full-VPN
	// peers can egress here (Linux iptables, macOS pf, Windows WinNAT).
	ExitNode bool `yaml:"exit_node"`
	// PublicExit offers this device as a PUBLIC exit node: its internet
	// connection (internet only) is shared with any APGO user, within the
	// limits below. Requires DHT and PublicRelay. Field names match the client.
	PublicExit               bool   `yaml:"public_exit"`
	PublicExitUpLimit        string `yaml:"public_exit_up_limit,omitempty"`
	PublicExitDownLimit      string `yaml:"public_exit_down_limit,omitempty"`
	PublicExitQuota          string `yaml:"public_exit_quota,omitempty"`
	PublicExitMaxClients     int    `yaml:"public_exit_max_clients,omitempty"`
	PublicExitPerClientLimit string `yaml:"public_exit_per_client_limit,omitempty"`
	// UsePublicExits lets Full VPN fall back to public exit nodes when no
	// internal exit is reachable ("public" as ExitPeer: public exits only).
	UsePublicExits bool `yaml:"use_public_exits"`
	// UseExit routes ALL of this device's internet traffic through an exit
	// node on the mesh (full VPN). ExitPeer picks WHICH exit: blank = the
	// fastest reachable exit (auto-switching); or pin one node by its overlay
	// IP, friendly name, base64 public key, or key-fingerprint prefix.
	UseExit  bool   `yaml:"use_exit"`
	ExitPeer string `yaml:"exit_peer"`
	// DHT, UseRelays and PublicRelay are the three discovery/relay switches.
	// They were missing from this struct entirely, which had two consequences,
	// the second much worse than the first: the desktop Settings page could not
	// turn them on, AND — because saveConfig marshals THIS struct over the
	// config file — saving settings DELETED the keys from client.yaml. Every
	// one of them defaults to OFF in the client when absent, so a node that had
	// the DHT and public relays enabled lost both the next time anyone opened
	// Settings and pressed Save. (saveConfig now merges rather than
	// overwrites, so an unmodelled key can never be dropped again.)
	//
	// Pointers, matching the client's own config type: nil means "not set here"
	// and lets an admin-signed node-config record decide, while false means
	// "explicitly off". Collapsing that to a plain bool would make every save
	// from this page an explicit network-wide "off".
	DHT       *bool `yaml:"dht,omitempty"`
	UseRelays *bool `yaml:"use_public_relays,omitempty"`
	// PublicRelay makes this device SERVE as a relay for other members: it
	// advertises in the DHT relay directory and carries opaque, end-to-end
	// encrypted traffic for peers that cannot reach each other directly.
	PublicRelay bool `yaml:"public_relay"`
	Tun         struct {
		MTU         int    `yaml:"mtu"`
		AddressCIDR string `yaml:"address_cidr"`
	} `yaml:"tun"`
	STUNServers []string `yaml:"stun_servers"`
	// RendezvousServers are optional HTTP(S) discovery servers, used on networks
	// that block BitTorrent (see rendezvous/).
	RendezvousServers []string `yaml:"rendezvous_servers"`
	// RendezvousAuth is the credential for servers that require one. ONE
	// field, two schemes, auto-detected by the client: "user:password" sends
	// HTTP Basic; anything without a colon is sent as a Bearer token.
	RendezvousAuth string `yaml:"rendezvous_auth"`
	// RendezvousEnabled and TrackersEnabled switch those two discovery
	// methods off without forgetting their servers. Pointers like DHT: nil
	// leaves the client default (on). The client keeps at least one of
	// trackers, the DHT and an enabled rendezvous server on whatever the file
	// says, and an admin-signed network-wide setting outranks all three.
	RendezvousEnabled *bool `yaml:"rendezvous_enabled,omitempty"`
	TrackersEnabled   *bool `yaml:"trackers_enabled,omitempty"`
	// AdminPublicKey is ignored by the client (which reads ADMIN_PUBLIC_KEY
	// from the environment); the menu-bar app stores it here and passes it in
	// at Connect so network revocations apply to this Mac.
	AdminPublicKey string `yaml:"admin_public_key"`
	// AdminKeyFP pins the network admin key (from the join QR). Kept here so
	// saving Settings does not drop it from the client's config.
	AdminKeyFP string `yaml:"admin_key_fp,omitempty"`
	// ZeroTrust: this computer has not been on the network before zero trust, so
	// the client does not move it there over two weeks (the client's ztmove.go)
	// but blocks devices without a certificate from its first packet.
	ZeroTrust bool `yaml:"zero_trust,omitempty"`
}

// applyDefaults fills in everything the client needs beyond the user-entered
// network name / PSK — including STUN servers, without which internet
// (non-LAN) peers can't hole-punch.
func applyDefaults(c *mConfig) {
	c.NodePrivateKey = nodeKeyPath()
	if c.Cipher == "" {
		c.Cipher = "aesgcm"
	}
	if c.Tun.MTU == 0 {
		c.Tun.MTU = 1280
	}
	if c.OverlayCIDR == "" {
		c.OverlayCIDR = "10.22.55.0/24"
	}
	// NO DEFAULT PORT ON PURPOSE. 0 means "choose automatically", and the
	// client then derives a stable port from this node's key (see
	// bindListenPort). A shared constant here was the bug: every device in one
	// house asked its router for the same external port, only the first could
	// have it, and the rest fell back to ephemeral mappings that expire and
	// change — reachable from outside for a few minutes at a time.
	if len(c.STUNServers) == 0 {
		c.STUNServers = []string{
			"stun:stun.l.google.com:19302",
			"stun:stun1.l.google.com:19302",
			"stun:global.stun.twilio.com:3478",
		}
	}
}

// overlayAddrFromInput turns a user's overlay-IP entry into a pinned address
// for tun.address_cidr. Blank = auto-derive from the node key. A bare number
// (e.g. "29") becomes the last octet of the overlay subnet. A dotted value is
// used as-is (bare IP or CIDR).
func overlayAddrFromInput(input, cidr string) string {
	input = strings.TrimSpace(input)
	if input == "" {
		return ""
	}
	if strings.Contains(input, ".") {
		return input
	}
	base := cidr
	if base == "" {
		base = "10.22.55.0/24"
	}
	if i := strings.IndexByte(base, '/'); i >= 0 {
		base = base[:i]
	}
	octs := strings.Split(base, ".")
	if len(octs) != 4 {
		return ""
	}
	return octs[0] + "." + octs[1] + "." + octs[2] + "." + input
}

var sealedNotice sync.Once

func loadConfig() mConfig {
	// Post-quantum is ON by default; an absent post_quantum key stays true (yaml
	// only overwrites keys present in the file). Set it false to disable.
	c := mConfig{PostQuantum: true, IPv6: true, PortPrediction: true}
	if data, err := readAppFile(configPath()); err == nil {
		_ = yaml.Unmarshal(data, &c)
	} else if errors.Is(err, errSealed) {
		log.Printf("[seal] %v", err)
		sealedNotice.Do(func() { notify(lockedHelp()) })
	}
	return c
}

// blankConfig is a fresh, unconfigured network with the same safe defaults as a
// first run. Used to seed the Settings form when adding a new network.
func blankConfig() mConfig { return mConfig{PostQuantum: true, IPv6: true, PortPrediction: true} }

// saveConfig writes the config, PRESERVING every key this struct does not
// model.
//
// It used to marshal mConfig straight over client.yaml. mConfig is a subset of
// the client's own ClientConfig — it always has been — so each save silently
// deleted every key the desktop does not know about: dht, use_public_relays,
// public_relay, advertise_port, static_peers, the SOCKS5 block, relay and exit
// rate limits. The client treats those as OFF/absent when missing, so opening
// Settings and pressing Save turned features off that the user never touched
// and was never told about. Adding the three relay switches to the struct fixes
// today's instance; merging fixes the CLASS, including every field added to the
// client from now on.
//
// The merge is one level deep, which is what the shape needs: the struct's own
// keys win outright, everything else in the file is carried through untouched.
func saveConfig(c mConfig) error {
	data, err := yaml.Marshal(c)
	if err != nil {
		return err
	}
	existing, err := readAppFile(configPath())
	if errors.Is(err, errSealed) {
		startOverWithoutKey()
	}
	if err != nil {
		// No file yet (first run) — nothing to preserve.
		return writeAppFile(configPath(), data, 0o600)
	}
	var prev, next map[string]any
	if yaml.Unmarshal(existing, &prev) != nil || prev == nil {
		// Unparseable or empty: do not try to be clever with it.
		return writeAppFile(configPath(), data, 0o600)
	}
	if err := yaml.Unmarshal(data, &next); err != nil || next == nil {
		return writeAppFile(configPath(), data, 0o600)
	}
	for k, v := range next {
		prev[k] = v
	}
	merged, err := yaml.Marshal(prev)
	if err != nil {
		return writeAppFile(configPath(), data, 0o600)
	}
	return writeAppFile(configPath(), merged, 0o600)
}

func appDir() string {
	h, _ := os.UserHomeDir()
	d := filepath.Join(h, ".apgo")
	_ = os.MkdirAll(d, 0o700)
	return d
}

func configPath() string      { return filepath.Join(appDir(), "client.yaml") }
func provisionsPath() string  { return filepath.Join(appDir(), "provisions.json") }
func revocationsPath() string { return filepath.Join(appDir(), "revocations.json") }
func sealedKeyPath() string   { return filepath.Join(appDir(), "admin-key-sealed.json") }
func approvalsPath() string   { return filepath.Join(appDir(), "approvals.json") }
func netConfigPath() string   { return filepath.Join(appDir(), "netconfig.json") }
func trackersPath() string    { return filepath.Join(appDir(), "trackers.txt") }
func policyPath() string      { return filepath.Join(appDir(), "policy.json") }
func netSharesPath() string   { return filepath.Join(appDir(), "netshares.json") }

// nodeConfigPath is where the client keeps the admin's per-device settings.
// Without it the client forgot them on every start, and a computer the admin
// had taken out of exit duty offered itself again until a peer objected.
func nodeConfigPath() string { return filepath.Join(appDir(), "nodeconfig.json") }

// networksStateDir holds secondary-network profiles + per-network child state
// (see client/multinet.go). NOT the tray's profile-switcher dir ("networks").
func networksStateDir() string { return filepath.Join(appDir(), "netstate") }

// lastClientError digs the actual reason out of the tail of the client log so
// a failed Connect can SAY what went wrong instead of pointing at a file.
// Recognises the handful of causes that account for nearly every failure;
// falls back to the last non-empty log line, which is almost always the fatal
// one, and finally to a plain instruction.
func lastClientError() string {
	data, err := os.ReadFile(logPath())
	if err != nil {
		return "no log yet at " + logPath() + " (the client may not have started at all — check privileges)."
	}
	// Only look at the tail; the log accumulates across runs.
	if len(data) > 64<<10 {
		data = data[len(data)-(64<<10):]
	}
	lines := strings.Split(string(data), "\n")
	var lastNonEmpty string
	for i := len(lines) - 1; i >= 0; i-- {
		l := strings.TrimSpace(lines[i])
		if l == "" {
			continue
		}
		if lastNonEmpty == "" {
			lastNonEmpty = l
		}
		switch {
		case strings.Contains(l, "address already in use"):
			return "UDP port already in use — another APGO client is still running. " +
				"Use Disconnect first, or reboot if it persists."
		case runtime.GOOS == "linux" && strings.Contains(l, "create TUN"):
			return "could not create the network interface. If the system was just updated, restart the computer. " +
				"The reason: " + l
		case strings.Contains(l, "create TUN"), strings.Contains(l, "operation not permitted"):
			return "could not create the network interface (needs administrator rights). " +
				"Approve the password prompt, or reinstall to restore the helper."
		case strings.Contains(l, "node not configured"):
			return "the client is waiting for a network name and PSK — open Settings and save them."
		case strings.Contains(l, "psk"), strings.Contains(l, "PSK"):
			if strings.Contains(strings.ToLower(l), "invalid") || strings.Contains(strings.ToLower(l), "parse") {
				return "the pre-shared key is not valid — re-enter it in Settings (it must start with base64:)."
			}
		}
	}
	if lastNonEmpty != "" {
		return "last log line: " + lastNonEmpty
	}
	return "the log is empty; open it from the menu for details."
}
func nodeKeyPath() string     { return filepath.Join(appDir(), "node.key") }
func adminPubKeyPath() string { return filepath.Join(appDir(), "admin-pubkey") }

// clientBinary is the overlay-client shipped NEXT TO this executable (inside
// the .app bundle / install folder), and nothing else.
//
// It used to honour $OVERLAY_CLIENT_BIN and fall back to $PATH. That binary is
// copied and run AS ROOT/SYSTEM, while both overrides are controlled by
// whatever launched this app: a program running as the user could start the
// app with the variable pointing at its own binary, and the user's approval of
// the admin prompt would install it as the boot daemon.
func clientBinary() string {
	exe, err := appExe()
	if err != nil {
		return clientExeName
	}
	return filepath.Join(filepath.Dir(exe), clientExeName)
}

// appExe is the app's own program, also when this process is the apgo command:
// a link to the app on macOS, and a second build of it in the folder cli on
// Windows, where a program is either for a console or for a window.
func appExe() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		exe = real
	}
	if dir := filepath.Dir(exe); runtime.GOOS == "windows" && strings.EqualFold(filepath.Base(dir), "cli") {
		exe = filepath.Join(filepath.Dir(dir), "APGO.exe")
	}
	return exe, nil
}
