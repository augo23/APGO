package overlaymobile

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
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

// usingExit reports whether full-VPN mode is on (shared code calls this;
// the mobile core sets useExit once per tunnel start).
func usingExit() bool { return useExit }

var (
	amExit  bool // this node forwards internet traffic for clients
	useExit bool // this node routes its own internet traffic via an exit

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
)

type exitInfo struct {
	pub       [32]byte
	addr      *net.UDPAddr
	rttMs     int64
	lastSeen  time.Time
	lastReply time.Time
}

func initExit(cfg *ClientConfig) {
	amExit = cfg.ExitNode
	useExit = cfg.UseExit
	exitPin = strings.TrimSpace(cfg.ExitPeer)
	if _, n, err := net.ParseCIDR(cfg.OverlayCIDR); err == nil {
		overlayNet = n
	}
	if amExit {
		if err := setupExitNAT(); err != nil {
			// Do NOT keep advertising: a node that announces 'E' but cannot
			// actually forward makes every full-VPN client that selects it
			// lose ALL internet ("connected to no internet"). Better to be
			// no exit than a black hole.
			amExit = false
			log.Printf("[exit] exit-node mode DISABLED — could not enable internet forwarding (NAT): %v", err)
		} else {
			log.Printf("[exit] exit-node mode ON — forwarding internet traffic for overlay clients")
		}
	}
	if useExit {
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
		// not the peer, so it must not feed exit selection.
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
}

// exitDiagnosis explains, in one sentence, why full-VPN traffic is not moving.
//
// This exists because the failure was previously SILENT: the egress path drops
// every internet-bound packet when no exit is selected, with no log line and no
// status field, so "the VPN doesn't work" was the complete extent of what
// anyone — user or developer — could observe. Each branch below is a different
// problem with a different fix, and telling them apart on a phone is otherwise
// impossible.
//
// Returns "" when an exit IS selected and usable.
func exitDiagnosis() string {
	if !useExit {
		return ""
	}
	exitMu.Lock()
	defer exitMu.Unlock()
	if len(exitCandidates) == 0 {
		return "no node on this network has announced itself as an exit — set exit_node on the node that should provide internet, and check this device holds a direct session to it (exit announcements only travel over direct sessions, never relays)"
	}
	var established, replied int
	for _, e := range exitCandidates {
		s := GlobalSessions.GetByAddr(e.addr)
		if s == nil || !s.Established() {
			continue
		}
		established++
		if time.Since(e.lastReply) <= 90*time.Second {
			replied++
		}
	}
	switch {
	case established == 0:
		return fmt.Sprintf("%d exit node(s) known but none has a live session right now — this device can see them announced but cannot reach them directly", len(exitCandidates))
	case replied == 0:
		return fmt.Sprintf("%d exit node(s) have live sessions but none answered a latency probe in the last 90s — the session is up in one direction only", established)
	case exitPin != "" && selectedExit == nil:
		return fmt.Sprintf("pinned exit %q is not among the %d reachable exit(s) — pinned mode never falls back, so traffic stays paused until it returns", exitPin, replied)
	case selectedExit == nil:
		return "an exit is reachable but none is selected yet — selection runs within a few seconds of a probe reply"
	}
	return ""
}

// noteExitDrop reports internet-bound traffic being discarded because no exit
// is usable, at most once every 30s so a busy device does not fill the log.
var (
	exitDropMu   sync.Mutex
	exitDropLast time.Time
	exitDropN    int
)

func noteExitDrop(dst string) {
	exitDropMu.Lock()
	exitDropN++
	n := exitDropN
	if time.Since(exitDropLast) < 30*time.Second {
		exitDropMu.Unlock()
		return
	}
	exitDropLast = time.Now()
	exitDropN = 0
	exitDropMu.Unlock()
	why := exitDiagnosis()
	if why == "" {
		why = "no exit selected"
	}
	// (Checked outside exitDiagnosis: that runs under exitMu.)
	if pxUsePublic.Load() {
		why += "; public exit nodes are allowed but none is connected yet"
	}
	log.Printf("[exit] FULL-VPN IS DROPPING TRAFFIC: %d packet(s) for the internet (most recently %s) discarded because %s",
		n, dst, why)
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
	return true, useExit && selectedExit != nil && selectedExit == e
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
func exitSelectionLoop(stop <-chan struct{}) {
	// Do NOT return while full VPN is off: this goroutine is the only thing that
	// can ever select an exit. Park until something turns it on and says so on
	// exitRepick. (It used to poll every 2s, waking the CPU all day for a
	// setting that on mobile only changes with a reconnect.)
	for !useExit {
		select {
		case <-stop:
			return
		case <-exitRepick:
		}
	}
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
	}

	// Convergence: while NO exit is selected, retry every few seconds — at
	// startup the first probe fires before any session (let alone an exit
	// announce) exists, so a fixed 5-minute tick left full-VPN mode with no
	// internet for up to 5 minutes after connecting. Once an exit is selected,
	// relax to a 5-minute re-evaluation (or on demand via exitRepick).
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		probe()
		time.Sleep(3 * time.Second)
		pick()
		exitMu.Lock()
		haveExit := selectedExit != nil
		exitMu.Unlock()
		if haveExit {
			select {
			case <-stop:
				return
			case <-ticker.C:
			case <-exitRepick:
			}
		} else {
			wait := 4 * time.Second
			if deviceAsleep() {
				wait = time.Minute
			}
			select {
			case <-stop:
				return
			case <-ticker.C:
			case <-exitRepick:
			case <-time.After(wait):
			}
		}
	}
}

// exitAllowLAN lets an exit forward to private, loopback, link-local and other
// non-public destinations (its LAN, 169.254.169.254 cloud metadata, ...).
// OFF by default (EXIT_ALLOW_LAN=1 turns it on): an exit is for reaching the
// INTERNET, not a pivot into the exit host's own networks. Mirrors client/exit.go.
func exitAllowLAN() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("EXIT_ALLOW_LAN"))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// exitForwardAllowed is the exit node's outbound policy for a client packet's
// destination: outside the overlay, and public unless EXIT_ALLOW_LAN.
func exitForwardAllowed(dst string) bool {
	if !isInternetDst(dst) {
		return false
	}
	if exitAllowLAN() {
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
