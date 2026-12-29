package main

// exit.go implements "outproxy" / full-tunnel support:
//
//   * A node with exit_node=true advertises itself as an EXIT and forwards
//     internet-bound overlay traffic out to the real internet (NAT), so a client
//     can use it as a full VPN. (NAT setup is per-OS; see setupExitNAT.)
//   * A client with use_exit=true routes every non-overlay packet to an exit.
//     By default it picks the FASTEST reachable exit (latency-probed, re-measured
//     every ~5 minutes, auto-switching if the current one goes down or a faster
//     one appears). Alternatively, exit_peer pins ONE specific node as the
//     outproxy — identified by its overlay IP, friendly name, base64 public key,
//     or key fingerprint — and traffic only ever egresses there (dropped, never
//     re-routed, while the pinned exit is unreachable).
//
// Control frames (inside the encrypted tunnel):
//   OVLYCTL1 E                 — "I am an exit" (advertised on keepalive)
//   OVLYCTL1 e <8B unixnano>   — exit latency ping
//   OVLYCTL1 r <8B unixnano>   — ping reply (echoes the timestamp)

import (
	"encoding/base64"
	"encoding/binary"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// usingExit reports whether full-VPN mode is on.
func usingExit() bool { return useExitFlag.Load() }

var (
	amExit bool // this node forwards internet traffic for clients
	// useExitFlag: this node routes its own internet traffic via an exit.
	// Atomic because full VPN is switched at runtime (fulltunnel.go) while
	// the packet path reads it. Read with usingExit().
	useExitFlag atomic.Bool

	overlayNet *net.IPNet // parsed overlay subnet, for dst classification

	exitMu         sync.Mutex
	exitCandidates = map[[32]byte]*exitInfo{}
	selectedExit   *exitInfo

	// exitPin selects the outproxy mode: "" = automatic (fastest reachable
	// exit); anything else pins one node — matched against the exit's overlay
	// IP, friendly name, base64 static key, or key-fingerprint prefix.
	exitPin string

	// exitRepick nudges the selection loop to re-probe + re-pick immediately
	// (e.g. after the pin is changed at runtime via the control API).
	exitRepick = make(chan struct{}, 1)

	// exitNATErr records WHY exit-node mode was requested but disabled
	// (setupExitNAT failure), for display in the dashboards. "" = no failure.
	exitNATErr string
)

type exitInfo struct {
	pub       [32]byte
	addr      *net.UDPAddr
	rttMs     int64
	lastSeen  time.Time
	lastReply time.Time
}

func initExit(cfg *ClientConfig) {
	// An admin-signed setting for this node outranks the local one, from the
	// first moment. Without this the node came up as an exit, told every peer,
	// and withdrew seconds later when a peer handed it the admin's "off".
	want := cfg.ExitNode
	if rec := effectiveNodeConfig(selfPubB64()); rec.ExitNode != nil && *rec.ExitNode != want {
		want = *rec.ExitNode
		log.Printf("[exit] this node's own setting says exit_node=%v, but the network admin set it to %v — "+
			"the admin's setting applies (change it in an admin panel, or in the desktop app's Settings with the admin password)",
			cfg.ExitNode, want)
	}
	exitLocalWant.Store(cfg.ExitNode)
	amExit = want
	exitWanted.Store(want)
	exitAllowLAN = cfg.ExitAllowLAN
	if v := strings.ToLower(strings.TrimSpace(os.Getenv("EXIT_ALLOW_LAN"))); v != "" {
		exitAllowLAN = v == "1" || v == "true" || v == "yes" || v == "on"
	}
	useExitFlag.Store(cfg.UseExit)
	vpnRoutes.Store(cfg.VPNRoutes)
	exitPin = strings.TrimSpace(cfg.ExitPeer)
	if _, n, err := net.ParseCIDR(cfg.OverlayCIDR); err == nil {
		overlayNet = n
	}
	if amExit {
		if err := exitNATSetup(); err != nil {
			// Do NOT keep advertising: a node that announces 'E' but cannot
			// actually forward makes every full-VPN client that selects it
			// lose ALL internet ("connected to no internet"). Better to be
			// no exit than a black hole. The reason is kept for /api/info so
			// the dashboards can SHOW it — this failure used to be a single
			// log line nobody saw, which made "no green E anywhere" look
			// like a mesh bug instead of a local NAT problem.
			amExit = false
			exitNATErr = err.Error()
			log.Printf("[exit] exit-node mode DISABLED — could not enable internet forwarding (NAT): %v", err)
			startExitNATRetry()
		} else {
			log.Printf("[exit] exit-node mode ON — forwarding internet traffic for overlay clients")
			if exitAllowLAN {
				log.Printf("[exit] exit_allow_lan ON — overlay clients can also reach this exit's private networks (LAN, link-local, cloud metadata)")
			}
		}
	}
	startExitNATWatch()
	if usingExit() {
		if exitPin != "" {
			log.Printf("[exit] full-VPN mode ON — routing internet traffic via pinned exit %q", exitPin)
		} else {
			log.Printf("[exit] full-VPN mode ON — routing internet traffic via the fastest exit node")
		}
	}
}

// setExitPin changes the outproxy selection at runtime ("" = automatic/fastest)
// and nudges the selection loop so the change applies within seconds.
func setExitPin(pin string) {
	exitMu.Lock()
	exitPin = strings.TrimSpace(pin)
	exitMu.Unlock()
	select {
	case exitRepick <- struct{}{}:
	default:
	}
}

// exitPinMatches reports whether the pinned-exit identifier refers to the peer
// with static key pub. Accepts the peer's overlay IP, friendly name
// (case-insensitive), full base64 static key, or a key-fingerprint prefix
// (≥6 hex chars).
func exitPinMatches(pin string, pub [32]byte) bool {
	pin = strings.TrimSpace(pin)
	if pin == "" {
		return false
	}
	low := strings.ToLower(pin)
	if ip := resolvePeerIP(pub); ip != "" && ip == pin {
		return true
	}
	if n := resolvePeerName(pub); n != "" && strings.EqualFold(n, pin) {
		return true
	}
	if base64.StdEncoding.EncodeToString(pub[:]) == pin {
		return true
	}
	if len(low) >= 6 && strings.HasPrefix(peerKeyFingerprint(pub[:]), low) {
		return true
	}
	return false
}

// isInternetDst reports whether dst is OUTSIDE the overlay subnet (so it should
// go to an exit rather than a peer). Unknown/blank is treated as overlay (safe).
func isInternetDst(dst string) bool {
	if dst == "" || overlayNet == nil {
		return false
	}
	ip := net.ParseIP(dst)
	if ip == nil {
		return false
	}
	return !overlayNet.Contains(ip)
}

// buildExitAnnounce returns "OVLYCTL1E" if this node is an exit, else nil.
func buildExitAnnounce() []byte {
	if !amExit {
		return nil
	}
	// One payload byte (version). handleControl on every build discards
	// control frames shorter than two bytes, so the bare "E" this used to
	// send was dropped on arrival and no device ever learned of an exit.
	return append(append([]byte(nil), ctlMagic...), 'E', 1)
}

// buildExitWithdraw announces that this node is NO LONGER an exit, so peers
// drop it immediately instead of waiting for the candidate to age out. Frame
// 'U' -- a separate letter rather than an 'E' with a payload, because older
// builds ignore an unknown control letter but would read a modified 'E' as an
// ordinary announce, i.e. as the exact opposite of what it means.
func buildExitWithdraw() []byte {
	return append(append([]byte(nil), ctlMagic...), 'U', 1) // see buildExitAnnounce
}

// handleExitWithdraw drops a peer from the exit candidates on request.
func handleExitWithdraw(raddr *net.UDPAddr) {
	s := GlobalSessions.GetByAddr(raddr)
	if s == nil {
		return
	}
	exitMu.Lock()
	if e := exitCandidates[s.peerStatic]; e != nil {
		if selectedExit == e {
			selectedExit = nil
		}
		delete(exitCandidates, s.peerStatic)
	}
	exitMu.Unlock()
	log.Printf("[exit] peer %s withdrew its exit-node offer", raddr)
	select {
	case exitRepick <- struct{}{}:
	default:
	}
}

// withdrawExitAnnounce tells every established peer, once, that this node has
// stopped being an exit.
func withdrawExitAnnounce() {
	if GlobalSessions == nil || GlobalConn == nil {
		return
	}
	f := buildExitWithdraw()
	for _, addr := range GlobalSessions.EstablishedAddrs() {
		if s := GlobalSessions.GetByAddr(addr); s != nil && s.Established() {
			_ = sendPacket(GlobalConn, addr, s, f)
		}
	}
}

// handleExitAnnounce records a peer that advertised itself as an exit.
func handleExitAnnounce(raddr *net.UDPAddr) {
	s := GlobalSessions.GetByAddr(raddr)
	if s == nil {
		return
	}
	exitMu.Lock()
	e := exitCandidates[s.peerStatic]
	isNew := e == nil
	if e == nil {
		e = &exitInfo{pub: s.peerStatic, rttMs: 1 << 30}
		exitCandidates[s.peerStatic] = e
	}
	e.addr = raddr
	e.lastSeen = time.Now()
	noneSelected := selectedExit == nil
	exitMu.Unlock()
	// A brand-new exit while we have none selected: nudge the selection loop
	// so full-VPN converges in seconds instead of waiting for the next tick.
	if isNew && noneSelected {
		select {
		case exitRepick <- struct{}{}:
		default:
		}
	}
}

// handleExitPing replies to a latency ping, echoing the timestamp.
func handleExitPing(raddr *net.UDPAddr, ts []byte) {
	if len(ts) < 8 {
		return
	}
	s := GlobalSessions.GetByAddr(raddr)
	if s == nil || !s.Established() {
		return
	}
	reply := append(append([]byte(nil), ctlMagic...), 'r')
	reply = append(reply, ts[:8]...)
	_ = sendPacket(GlobalConn, raddr, s, reply)
}

// handleExitPong computes RTT from the echoed timestamp.
func handleExitPong(raddr *net.UDPAddr, ts []byte) {
	if len(ts) < 8 {
		return
	}
	raw := binary.BigEndian.Uint64(ts[:8])
	s := GlobalSessions.GetByAddr(raddr)
	if s == nil {
		return
	}
	if raw&routeProbeFlag != 0 {
		// A route probe (routeprobe.go): it measures one ADDRESS of the peer,
		// not the peer, so it must not feed exit or replica selection.
		noteRouteRTT(s, raddr, int64(raw&^routeProbeFlag))
		return
	}
	sent := int64(raw)
	rtt := (time.Now().UnixNano() - sent) / int64(time.Millisecond)
	noteRouteRTT(s, raddr, sent)
	exitMu.Lock()
	if e := exitCandidates[s.peerStatic]; e != nil {
		e.rttMs = rtt
		e.lastReply = time.Now()
	}
	exitMu.Unlock()
	// The same pings measure service owners and their copies (replicas.go).
	noteReplicaRTT(s.peerStatic, rtt)
}

// exitStatusFor reports whether the peer with static key pub advertises as an
// exit node, and whether it is the exit THIS device currently egresses
// through (full-VPN mode). Used by the session snapshot so every UI can badge
// the active exit next to the peer.
func exitStatusFor(pub [32]byte) (isExit, isActive bool) {
	exitMu.Lock()
	defer exitMu.Unlock()
	e, ok := exitCandidates[pub]
	if !ok {
		return false, false
	}
	return true, usingExit() && selectedExit != nil && selectedExit == e
}

// currentExit returns the selected exit's endpoint + session, or (nil,nil).
func currentExit() (*net.UDPAddr, *session) {
	exitMu.Lock()
	e := selectedExit
	exitMu.Unlock()
	if e == nil || e.addr == nil {
		return nil, nil
	}
	s := GlobalSessions.GetByAddr(e.addr)
	if s == nil || !s.Established() {
		return nil, nil
	}
	return e.addr, s
}

// exitSelectionLoop periodically pings every known exit, then selects one:
// the lowest-latency reachable exit in automatic mode, or the pinned node
// (and ONLY the pinned node) when exit_peer is set. Runs only when use_exit
// is on.
func exitSelectionLoop() {
	// Never return while off: full VPN can be switched on at runtime
	// (applyUseExit), and this loop is the only thing that selects an exit.
	// Returning here left a desktop that enabled Full VPN after connecting
	// with no exit, forever.
	waitUntilOn := func() {
		for !usingExit() {
			select {
			case <-exitRepick:
			case <-time.After(2 * time.Second):
			}
		}
	}
	waitUntilOn()
	probe := func() {
		exitMu.Lock()
		cands := make([]*exitInfo, 0, len(exitCandidates))
		for _, e := range exitCandidates {
			cands = append(cands, e)
		}
		exitMu.Unlock()
		var ts [8]byte
		binary.BigEndian.PutUint64(ts[:], uint64(time.Now().UnixNano()))
		for _, e := range cands {
			if s := GlobalSessions.GetByAddr(e.addr); s != nil && s.Established() {
				ping := append(append([]byte(nil), ctlMagic...), 'e')
				ping = append(ping, ts[:]...)
				_ = sendPacket(GlobalConn, e.addr, s, ping)
			}
		}
	}
	pick := func() {
		exitMu.Lock()
		defer exitMu.Unlock()
		// Forget exits that stopped advertising.
		//
		// This was 30 MINUTES, which is far too long for the case that actually
		// happens: an admin turns exit mode off and every other node keeps
		// showing that peer as an exit -- green E in the table, still offered
		// to full-VPN clients -- for up to half an hour, with the node's own
		// settings correctly reading "off". It looks exactly like the setting
		// did not apply.
		//
		// Exit announces ride the keepalive tick (about once a minute), so
		// three minutes is several missed announces: long enough to absorb
		// packet loss or a sleeping laptop, short enough that turning exit off
		// is visible almost immediately. withdrawExitAnnounce below makes the
		// common case instant; this is the backstop for a node that vanished
		// without announcing anything.
		for k, e := range exitCandidates {
			if time.Since(e.lastSeen) > 3*time.Minute {
				if selectedExit == e {
					selectedExit = nil
				}
				delete(exitCandidates, k)
			}
		}
		pin := exitPin
		var best, pinned *exitInfo
		for _, e := range exitCandidates {
			if s := GlobalSessions.GetByAddr(e.addr); s == nil || !s.Established() {
				continue
			}
			if time.Since(e.lastReply) > 90*time.Second {
				continue // no recent latency reply — treat as down
			}
			if best == nil || e.rttMs < best.rttMs {
				best = e
			}
			if pin != "" && pinned == nil && exitPinMatches(pin, e.pub) {
				pinned = e
			}
		}
		chosen := best
		if pin != "" {
			// Pinned mode is strict: use the chosen node or nothing. Traffic is
			// dropped (never silently re-routed elsewhere) while it's unreachable.
			chosen = pinned
			if pinned == nil && selectedExit != nil {
				log.Printf("[exit] pinned exit %q unreachable — internet traffic paused until it returns", pin)
			}
		}
		if chosen != nil && chosen != selectedExit {
			mode := "fastest"
			if pin != "" {
				mode = "pinned"
			}
			log.Printf("[exit] selected exit %v (rtt %dms, %s)", chosen.addr, chosen.rttMs, mode)
		}
		selectedExit = chosen
		if chosen != nil {
			// First usable exit: now it is safe to steer internet traffic
			// into the tunnel (fulltunnel.go). Outside exitMu — it runs
			// route commands and reads the selection itself.
			go ensureFullTunnelSteering()
		}
	}

	// Convergence: while NO exit is selected, retry every few seconds — at
	// startup the first probe fires before any session (let alone an exit
	// announce) exists, so a fixed 5-minute tick left full-VPN mode with no
	// internet for up to 5 minutes after connecting. Once an exit is selected,
	// relax to a 5-minute re-evaluation (or on demand via exitRepick).
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		waitUntilOn()
		probe()
		time.Sleep(3 * time.Second)
		if !usingExit() {
			continue
		}
		pick()
		exitMu.Lock()
		haveExit := selectedExit != nil
		exitMu.Unlock()
		if haveExit {
			select {
			case <-ticker.C:
			case <-exitRepick:
			}
		} else {
			select {
			case <-ticker.C:
			case <-exitRepick:
			case <-time.After(4 * time.Second):
			}
		}
	}
}

// exitAllowLAN lets an exit forward to private, loopback, link-local and other
// non-public destinations (its LAN, 169.254.169.254 cloud metadata, ...).
// OFF by default: an exit exists to reach the INTERNET, and forwarding into
// the exit host's own networks would let every overlay member use it as a
// pivot — including stealing cloud instance credentials from the metadata
// service. exit_allow_lan: true / EXIT_ALLOW_LAN=1 turns it on.
var exitAllowLAN bool

// exitForwardAllowed is the exit node's outbound policy for a client packet's
// destination: outside the overlay, and public unless exitAllowLAN.
func exitForwardAllowed(dst string) bool {
	if !isInternetDst(dst) {
		return false
	}
	if exitAllowLAN {
		return true
	}
	v4 := net.ParseIP(dst).To4()
	if v4 == nil {
		return false
	}
	var a [4]byte
	copy(a[:], v4)
	return pxIsPublicIPv4(a)
}

// exitWanted is whether this node SHOULD be an exit (local config, or the
// admin's node config). amExit is whether it actually IS one, which needs the
// NAT in place.
var (
	exitWanted     atomic.Bool
	exitRetryMu    sync.Mutex
	exitRetrying   bool
	exitRetryEvery = 15 * time.Second

	// exitLocalWant is what this node's own config asks for, kept so the
	// dashboards can say when the admin's setting overrides it.
	exitLocalWant atomic.Bool

	// Replaced in tests: the real ones change the machine's firewall.
	exitNATSetup   = setupExitNAT
	exitNATProblem = checkExitNAT

	exitWatchOnce  sync.Once
	exitWatchEvery = 30 * time.Second
)

// startExitNATWatch keeps checking that an active exit can still forward. The
// NAT is set up once, for the network interface in use at that moment. A laptop
// that then moves from Ethernet to Wi-Fi, or another program that resets the
// firewall, left a node every device could still pick and none could use.
func startExitNATWatch() {
	exitWatchOnce.Do(func() {
		go func() {
			for {
				time.Sleep(exitWatchEvery)
				repairExitNAT()
			}
		}()
	})
}

// repairExitNAT does one check. If the NAT cannot be put back, the node stops
// offering itself, so devices pick another exit, and keeps retrying.
func repairExitNAT() {
	if !amExit {
		return
	}
	why := exitNATProblem()
	if why == "" {
		return
	}
	if err := exitNATSetup(); err != nil {
		amExit = false
		exitNATErr = err.Error()
		withdrawExitAnnounce()
		log.Printf("[exit] internet forwarding stopped working (%s) and could not be restored: %v — not offering this exit until it works again", why, err)
		startExitNATRetry()
		return
	}
	log.Printf("[exit] internet forwarding restored (%s)", why)
}

// exitOverrideNote explains, for the dashboards, an exit that stays off because
// the admin's setting says so. Empty when there is nothing to explain.
func exitOverrideNote() string {
	if amExit || exitWanted.Load() || !exitLocalWant.Load() {
		return ""
	}
	// Per-node wins over network-wide, as in effectiveNodeConfig; read here
	// directly because the merged record does not say when it was signed.
	rec, ok := storedNodeConfig(selfPubB64())
	if !ok || rec.ExitNode == nil {
		rec, _ = storedNodeConfig("")
	}
	if rec.ExitNode == nil || *rec.ExitNode {
		return ""
	}
	when := ""
	if rec.Ts > 0 {
		when = " (set " + time.Unix(rec.Ts, 0).Format("January 2, 2006") + ")"
	}
	return "This device is set to be an internal exit node, but the network admin's setting for it says off" + when +
		", and that one counts. To turn it on, change it with the network admin password."
}

// startExitNATRetry keeps retrying the NAT setup while exit mode is wanted but
// not active. The usual cause is starting before the network is up (at boot or
// after wake, "network is unreachable"); without a retry the node stayed a
// non-exit until the next restart.
func startExitNATRetry() {
	exitRetryMu.Lock()
	if exitRetrying {
		exitRetryMu.Unlock()
		return
	}
	exitRetrying = true
	exitRetryMu.Unlock()
	go func() {
		defer func() {
			exitRetryMu.Lock()
			exitRetrying = false
			exitRetryMu.Unlock()
		}()
		for exitWanted.Load() && !amExit {
			time.Sleep(exitRetryEvery)
			if !exitWanted.Load() || amExit {
				return
			}
			if err := exitNATSetup(); err != nil {
				exitNATErr = err.Error()
				continue
			}
			amExit = true
			exitNATErr = ""
			log.Printf("[exit] exit-node mode ON — internet forwarding enabled after retry")
			return
		}
	}()
}
