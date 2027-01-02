package overlaymobile

import (
	"errors"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/flynn/noise"
)

// quietAnnounceEvery is how often a resting phone with peers announces itself.
const quietAnnounceEvery = time.Hour

// announcedAt is the wall-clock time of the last announce (UnixNano).
var announcedAt atomic.Int64

// applyRuntimeConfig mirrors the tail of the client's loadConfig: it sets the
// transport cipher, compression, and fills in defaults. Mobile builds its
// ClientConfig in-memory (no YAML file), so this runs those same normalizations.
func applyRuntimeConfig(cfg *ClientConfig) {
	compressionCfg.Enabled = cfg.Compression
	if cfg.MinAnnounceIntervalSeconds == 0 {
		cfg.MinAnnounceIntervalSeconds = 900
	}
	if cfg.TrackerMode == "" {
		cfg.TrackerMode = "bootstrap"
	}
	switch cfg.Cipher {
	case "", "chacha", "chacha20poly1305":
		noiseCipher = noise.CipherChaChaPoly
	case "aesgcm", "aes-gcm", "aes":
		noiseCipher = noise.CipherAESGCM
	}
	if cfg.TrackerMode == "passive" && cfg.MinAnnounceIntervalSeconds >= 900 {
		cfg.MinAnnounceIntervalSeconds = 30
	}
}

// Run starts the APGO overlay against an already-created tunnel (the OS-owned
// NEPacketTunnelFlow / VpnService fd, wrapped as an io.ReadWriteCloser of raw
// IPv4 packets) and blocks until stop is closed. It is the mobile analogue of
// client/main.go's main(): everything after TUN creation, with the tunnel
// injected instead of created, and shutdown driven by the stop channel instead
// of OS signals.
func run(tun io.ReadWriteCloser, cfg *ClientConfig, stop <-chan struct{}) error {
	// The process may have run a different network before this one; drop that
	// network's admin trust before anything here verifies a record (adminreset.go).
	resetAdminTrustState()
	resetPower()
	keepReachable.Store(cfg.StayReachable)
	applyRuntimeConfig(cfg)

	// An admin-signed network name/PSK rotation (compromise recovery) overrides
	// the config before we derive the info-hash or parse the PSK.
	applyNetConfigFile(cfg)
	setCurrentNetwork(cfg.NetworkName)
	// Zero trust (ztmove.go). Approvals live in this network's own directory; if it
	// was there before, and nothing in it says otherwise, so was the network.
	if af := os.Getenv("APPROVALS_FILE"); af != "" {
		ztMoveStart(filepath.Dir(af), true)
	}
	if envTruthy(os.Getenv("ZERO_TRUST")) {
		ztMoveSkip()
	}

	overlayCIDR = cfg.OverlayCIDR
	pqEnabled = cfg.PostQuantum
	pqAuth = cfg.PQAuth
	applyIPBindingConfig(cfg.IPBinding)
	ipv6Enabled = cfg.IPv6
	applyPolicyFile() // admin-signed network policy overrides the PQ default
	gConfigTrackers = cfg.Trackers
	gTrackerFile = cfg.TrackerListFile
	if gTrackerFile == "" {
		gTrackerFile = trackerFilePath()
	}

	// Trust the admin public key (from ADMIN_PUBLIC_KEY env, set by the bridge)
	// and load any persisted revocations before traffic starts.
	// Pin the admin key first (ADMIN_KEY_FP, set by the bridge from the join
	// QR), so a peer can't seed a different one (adminpin.go).
	applyAdminKeyPin("")
	loadAdminPublicKey()
	// Zero-trust records, before the other signed stores: any of those may
	// be signed by a delegate (ztcore.go).
	loadZTState()

	if pf := os.Getenv("PROVISIONS_FILE"); pf != "" {
		provisions.load(pf)
	}
	if af := os.Getenv("APPROVALS_FILE"); af != "" {
		approvals.load(af)
	}
	loadSealedAdminKey()
	myFriendlyName = sanitizeName(cfg.FriendlyName)

	kp, err := loadOrCreateKey(cfg.NodePrivateKey)
	if err != nil {
		return err
	}
	psk, err := parsePSK(cfg.PSK)
	if err != nil {
		return err
	}
	gKP = kp
	gPSK = psk

	// Apply any persisted per-node PQ policy now that our static key is known.
	recomputeSelfPolicy()

	// Adopt any persisted admin-assigned overlay address / name for this node.
	adoptSelfProvisionAtStartup(cfg, kp.pub)
	if cfg.FriendlyName != "" {
		myFriendlyName = sanitizeName(cfg.FriendlyName)
	}

	// The overlay IP is chosen by the app (the OS tunnel is already configured
	// with it); derive from the key only if the app left it blank.
	if cfg.Tun.AddressCIDR == "" && cfg.OverlayCIDR != "" {
		if derived, derr := deriveOverlayIP(cfg.OverlayCIDR, kp.pub); derr == nil {
			cfg.Tun.AddressCIDR = derived
			// Derived, not chosen: eligible to be moved automatically if it
			// turns out another node already holds it (ipclaim.go). An address
			// the person typed into the app, or an admin assigned, is not.
			addrAutoDerived = true
		}
	}
	if ip, _, perr := net.ParseCIDR(cfg.Tun.AddressCIDR); perr == nil && ip.To4() != nil {
		myOverlayIP = ip.To4().String()
	}

	tunIF = tun

	udpConn, port, err := udpListener(cfg.UDPListenPort)
	if err != nil {
		return err
	}
	myUDPPort = port

	GlobalSessions = NewSessionTable(udpConn)
	sessions = GlobalSessions
	GlobalConn = udpConn

	// Full-VPN outproxy: pick + track the fastest exit (a phone can't BE an exit).
	initExit(cfg)
	go exitSelectionLoop(stop)
	go routeProbeLoop()

	passive := cfg.TrackerMode == "passive"

	// Discovery: the app's Settings, then any admin-signed record for this
	// phone or the whole network (discovery.go, nodeconfig.go). Records are
	// loaded after the admin key and our own key, which verifying and
	// targeting them need.
	gDHT = nil
	resetNodeConfigs()
	setDiscoveryBase(cfg)
	loadNodeConfigs()
	recomputeDiscovery()

	// DHT discovery, off unless Settings or an admin record turns it on. Keyed
	// by the PSK-blinded network key, like the desktop default, so outsiders
	// who guess the network name cannot enumerate members. Always created --
	// idle, sending nothing, while off -- so a record that turns it on later
	// takes effect without a reconnect. Set up BEFORE the read loop below
	// starts, because that loop reads gDHT from its own goroutine.
	dhtOn := discoveryNow().DHTOn
	startDHT(udpConn, dhtKey(cfg.NetworkName, psk), port, kp, psk, dhtOn, stop)
	if !dhtOn {
		log.Printf("[dht] off (idle until switched on)")
	}

	// Decrypt path (UDP -> TUN)
	go func() {
		buf := make([]byte, 65535)
		var readErrs int
		for {
			n, raddr, err := udpConn.ReadFromUDP(buf)
			if err != nil {
				// Intentional shutdown closed the socket — exit cleanly.
				if errors.Is(err, net.ErrClosed) {
					return
				}
				// Transient error (ICMP unreachable on recv, or a sleep/wake or
				// network transition). Don't kill the loop — that would leave the
				// client permanently deaf until restart. Keep reading with a short
				// backoff; the announce/keepalive loops re-punch once packets flow.
				readErrs++
				if readErrs <= 3 || readErrs%2000 == 0 {
					log.Printf("[transport] UDP read error (recovering, not fatal): %v", err)
				}
				time.Sleep(50 * time.Millisecond)
				continue
			}
			readErrs = 0
			if n < 1 {
				continue
			}
			noteRadio(false, n)
			if dispatchSTUN(buf[:n]) {
				continue
			}
			// Public-relay framing shares this socket with the overlay
			// transport. They demux on the first byte with no ambiguity:
			// overlay frames are 0x01-0x05, relay frames are 0x10. Sharing one
			// socket is not a space optimisation — it is what makes the NAT
			// mapping the relay keeps warm the SAME mapping peers punch to.
			// DHT (dht.go): a KRPC message is always a bencode dict ('d'),
			// which no overlay or relay frame starts with.
			if buf[0] == 'd' {
				if gDHT != nil {
					dhtHandlePacket(append([]byte(nil), buf[:n]...), raddr)
				}
				continue
			}
			if pkt0 := buf[0]; pkt0 == PktRelay {
				handleRelayPacket(append([]byte(nil), buf[:n]...), raddr)
				continue
			}
			// Public exit nodes (pubexit_client.go): never reaches the overlay.
			if buf[0] == PktPubExit {
				handlePubExitPacket(append([]byte(nil), buf[:n]...), raddr)
				continue
			}
			// NAT-spray probes/replies (natspray.go): plaintext frames from a
			// peer we have no session with yet, so they are demuxed here and
			// not through the control-frame path, which only sees decrypted
			// session payloads. PSK-keyed MAC checked before we answer.
			if isNATSprayDatagram(buf[:n]) {
				handleNATSprayDatagram(append([]byte(nil), buf[:n]...), raddr)
				continue
			}
			if !isOverlayPacket(buf[0]) {
				continue
			}
			handleTransportPacket(buf[:n], raddr, kp, psk)
		}
	}()

	// Encrypt path (TUN -> UDP)
	go func() {
		pkt := make([]byte, 65535)
		for {
			n, err := tunIF.Read(pkt)
			if err != nil {
				return
			}
			ip := pkt[:n]

			// The overlay carries IPv4 only. In full-VPN mode the OS tunnel
			// also captures the IPv6 default route (to prevent v6 leaking past
			// the exit), so v6 packets arrive here constantly — drop them
			// immediately. Without this they fell through to the relay-flood
			// path below and got sprayed to every peer (pure waste).
			if n > 0 && ip[0]>>4 == 6 {
				continue
			}
			dst := extractIPv4Dst(ip)

			// Revoked peer: drop everything to its overlay IP (direct or relay).
			if dst != "" && isOverlayIPRevoked(dst) {
				continue
			}
			// Before the packet goes out: gets its session ready if the phone is
			// dormant (power.go).
			if isUserPacket(dst) {
				noteSend(dst)
			}
			// Zero trust: remember the flow so its replies come back (ztacl.go).
			ztNoteEgress(ip)

			// Full-VPN mode: internet-bound packets go to the fastest exit node.
			if useExit && isInternetDst(dst) {
				if ea, es := currentExit(); ea != nil {
					_ = sendPacket(udpConn, ea, es, ip)
				} else if pxClientSend(ip) {
					// carried by a public exit node
				} else {
					// Dropping here is correct — never leak traffic the user
					// asked to be tunnelled straight out the physical
					// interface — but doing it silently is not. See
					// noteExitDrop / exitDiagnosis.
					noteExitDrop(dst)
				}
				continue
			}

			if dst != "" {
				if a := ipLearning.Lookup(dst); a != nil {
					// Belt-and-braces admission check: the table can also be
					// seeded from provisions, so gate the send rather than
					// trust every writer. Mirrors client/main.go.
					if s := GlobalSessions.GetByAddr(a); s != nil && s.Established() && admissionOK(s.peerStatic, "egress") {
						// PQ wrapping (if enabled + ready) happens inside sendPacket.
						// A relay next hop gets the packet sealed end-to-end
						// for the destination (e2erelay.go).
						if sent, _ := sendOverlayViaSession(udpConn, a, s, ip, dst); sent {
							continue
						}
					} else {
						ipLearning.ForgetAddr(a)
					}
				}
			}

			// End-to-end sealed copy for every direct peer; only the
			// destination can open it. No verifiable destination key: nothing
			// is flooded (the raw copy and the plaintext 'R' frame this
			// replaced exposed the payload to every peer).
			relayFrame, sealed := buildE2EFrame(ip)

			var connectReq []byte
			if dst != "" && dst != myOverlayIP {
				if myCands := myConnectCandidates(); myCands != "" && shouldTryConnect(dst) {
					connectReq = buildConnectFrame('C', dst, myOverlayIP, myCands)
				}
			}

			for _, addr := range floodTargets(dst) {
				// Broadcast of real payload to every direct peer — the easiest
				// place to leak data to a pending device. Admitted peers only.
				if s := GlobalSessions.GetByAddr(addr); s != nil && s.Established() && admissionOK(s.peerStatic, "egress-flood") {
					if sealed {
						_ = sendPacket(udpConn, addr, s, relayFrame)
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

	// PUBLIC-RELAY CLIENT (relayclient.go).
	//
	// This is the path that makes a phone reachable at all on a cellular
	// carrier. Carrier NAT is symmetric and a home router is port-restricted;
	// that pairing cannot be hole-punched from either end, so without a relay
	// the only outcome is an unbounded retry loop against a port that has
	// already moved. The mobile core carried no relay client until now, which
	// is why desktops held relay reservations that phones could never answer.
	//
	// Client half only: a phone must never BE a relay, so nothing here
	// advertises us into the directory.
	//
	// gTransportDeliver is wired to the SAME handler the UDP read loop uses,
	// so a frame arriving over a circuit is decrypted, admission-checked and
	// delivered identically to a direct one.
	gTransportDeliver = func(p []byte, ra *net.UDPAddr) {
		handleTransportPacket(p, ra, kp, psk)
	}
	// Public exit nodes: used for full VPN when allowed and no exit on this
	// network is reachable.
	pxUsePublic.Store(cfg.UsePublicExits)
	if !cfg.UseExit {
		// Nothing to do without full VPN, and on mobile that only changes
		// with a reconnect: don't wake the CPU every 2s to find that out.
		pxIdleTick = time.Minute
	} else {
		pxIdleTick = pxClientTick
	}
	pxc := startPubExitClient()
	for _, ep := range cfg.StaticPublicExits {
		pxc.AddCandidate(ep)
	}

	rc := startRelayClient(udpConn, relayGroupKey(cfg.NetworkName, psk), port, kp, psk)
	rc.SetEnabled(cfg.UseRelays == nil || *cfg.UseRelays)
	for _, ep := range cfg.StaticRelays {
		rc.AddRelay(ep)
	}

	pub, err := fetchPublicEndpoint(udpConn, cfg.STUNServers, 10*time.Second)
	if err == nil {
		lastPublicIP = pub
		log.Printf("Public endpoint: %s", pub)
	} else {
		log.Printf("STUN failed: %v (fallback to local port %d)", err, port)
	}

	// NAT classification ALWAYS runs — see startNATProbing. The config flag now
	// only FORCES prediction on; probing turns it on by itself when it sees a
	// symmetric NAT, which is the case the phone could never diagnose before.
	portPredictionForced.Store(cfg.PortPrediction)
	portPredictionOn.Store(cfg.PortPrediction)
	startNATProbing(udpConn, cfg.STUNServers, stop)

	mu.Lock()
	lastAnnounceTime = time.Now().Add(-time.Duration(cfg.MinAnnounceIntervalSeconds) * time.Second)
	mu.Unlock()

	go controllerHeartbeatLoop(cfg.ControllerURL, peerID, stop)
	startLocalDiscovery(infoHash, port, kp, psk, stop)

	for _, p := range cfg.StaticPeers {
		peer := p
		addKnownPeer(peer)
		go func() {
			wantPath(peer) // a name may take a while to look up
			connectToPeer(peer, kp, psk)
		}()
	}
	go holePunchRetryLoop(kp, psk, stop)

	GlobalSessions.SetSessionLostCallback(func(addr *net.UDPAddr) {
		ipLearning.ForgetAddr(addr)
		if !passive {
			return
		}
		go func() {
			pubNow, _ := fetchPublicEndpoint(udpConn, cfg.STUNServers, 8*time.Second)
			if pubNow == "" {
				mu.Lock()
				pubNow = lastPublicIP
				mu.Unlock()
			}
			announceAndConnect(loadTrackerList(cfg), infoHash, peerID, port, pubNow, kp, psk, true)
		}()
	})

	go func() {
		ticker := time.NewTicker(gKeepaliveInterval)
		defer ticker.Stop()
		// Heavy admin-state frames re-flood every ~60 s; new peers get the full set
		// instantly via syncAdminStateTo on connect, and admin actions broadcast on
		// change. Short enough that name/IP changes propagate promptly.
		slowGossipEvery := int(time.Minute / gKeepaliveInterval)
		if slowGossipEvery < 1 {
			slowGossipEvery = 1
		}
		tickN := 0
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
			case <-beatKick:
			}
			if next := powerStep(); next > 0 {
				ticker.Reset(next) // resting or dormant (power.go)
				continue
			}
			ticker.Reset(gKeepaliveInterval)
			if noteLocalNetwork() {
				kick(wakeKick)
			}
			release := releases.Load() > 0
			if release {
				releases.Add(-1)
			}
			tickN++
			// First tick + every ~minute. With slowGossipEvery == 1 (keepalive
			// >= 60s) tickN%1 is always 0, so the old "== 1" test never ran the
			// heavy gossip at all (fixed the same way on the desktop client).
			heavy := slowGossipEvery == 1 || tickN%slowGossipEvery == 1
			// Another node may hold this device's overlay address — from a
			// stale admin provision, or because two keys derived the same
			// address. Check on the tick as well as on gossip arrival, so the
			// state is re-evaluated even on a quiet network (see ipclaim.go).
			resolveOverlayIPCollision("tick")
			checkSelfAddressVerifiable()
			// Rebuild the keepalive payload each tick (matches the desktop
			// client) so a live overlay-address change is reflected
			// immediately instead of advertising the stale IP forever.
			keepalive := buildKeepalive()
			exitAd := buildExitAnnounce()
			// BATTERY: only the keepalive (which holds the NAT mapping open),
			// PEX (endpoints to punch) and PQ negotiation need this cadence.
			// Roster and PQ status are DIRECTORY state: new peers get them on
			// connect, so a once-a-minute refresh is plenty, as on the desktop
			// client. This was 5-6 packets per route per 10s, each one waking
			// the radio on this phone and on every phone peer it sends to.
			// The roster is also built once per tick, not once per peer.
			var seed, rosterFrame, pqStatus []byte
			if heavy {
				seed = buildAdminSeed()
				rosterFrame = buildRosterFrame()
				pqStatus = buildPQStatus()
			}
			for _, addr := range GlobalSessions.EstablishedAddrs() {
				s := GlobalSessions.GetByAddr(addr)
				if s == nil || !s.Established() {
					continue
				}
				if release {
					quietRelease(addr, s)
				}
				if s.quietEvery() > 0 {
					continue // another phone, asleep: it keeps the beat (quietpeer.go)
				}
				_ = sendPacket(GlobalConn, addr, s, keepalive)
				if seed != nil && adminSeedDue(s.peerStatic, seed) {
					_ = sendPacket(GlobalConn, addr, s, seed)
				}
				if heavy {
					sendRecord(addr, s, buildPathReport(addr))
				}
				if exitAd != nil {
					_ = sendPacket(GlobalConn, addr, s, exitAd)
				}
				// PEX is per-recipient: same-site peers also get LAN endpoints.
				if pex := buildPeerExchangeFor(addr); pex != nil {
					_ = sendPacket(GlobalConn, addr, s, pex)
				}
				// Roster gossip: us + our direct peers, so every node keeps a
				// steady directory of the network (relay-only peers included).
				if rosterFrame != nil {
					_ = sendPacket(GlobalConn, addr, s, rosterFrame)
				}
				// A peer that never answered is only asked once a minute
				// (pqoffer.go).
				if pqEnabled && pqInitiator(s.peerStatic) && !pqReady(s.peerStatic) && (heavy || pqMayOfferFast(s.peerStatic)) {
					if offer := buildPQOffer(s.peerStatic); offer != nil {
						_ = sendPacket(GlobalConn, addr, s, offer)
					}
					kick(pqKick)
				}
				if pqStatus != nil {
					_ = sendPacket(GlobalConn, addr, s, pqStatus)
				}
			}
			// Upgrade roster-known nodes without a direct session to direct
			// (relayed punch signaling; throttled per node inside).
			connectRosterNodes()
			// BATTERY: the signed records (3+ KB each, times every record, times
			// every peer) are pushed on connect and on change. The periodic
			// re-flood only repairs a lost push, and always-on nodes do it every
			// minute, so the phone doing it every ten is plenty.
			if tickN%(slowGossipEvery*10) == 1 {
				gossipSignedRecords(refreshTargets())
			}
			if heavy {
				requestMissingCert()
			}
		}
	}()

	// Fast post-quantum negotiation. The keepalive loop above only re-offers
	// every ~10s, so a single dropped (large) ML-KEM handshake packet — common
	// on constrained Wi-Fi paths — meant the "quantum-safe" lock took tens of
	// seconds to appear. This loop re-offers every ~1.5s until PQ is up (offers
	// are idempotent, so retransmits don't race with an in-flight reply), then
	// goes quiet. Negligible bandwidth: it only runs while a peer isn't PQ-ready.
	go func() {
		if !pqEnabled {
			return
		}
		// BATTERY: ticks only while some peer is negotiating. Otherwise it sleeps
		// until a new session or the keepalive loop has work for it (pqKick).
		const fast = 1500 * time.Millisecond
		t := time.NewTicker(fast)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
			case <-pqKick:
				t.Reset(fast)
				continue // give the offer just sent its 1.5s
			}
			pending := false
			for _, addr := range GlobalSessions.EstablishedAddrs() {
				s := GlobalSessions.GetByAddr(addr)
				if s == nil || !s.Established() || !pqInitiator(s.peerStatic) || pqReady(s.peerStatic) || !pqMayOfferFast(s.peerStatic) {
					continue
				}
				pending = true
				if offer := buildPQOffer(s.peerStatic); offer != nil {
					_ = sendPacket(GlobalConn, addr, s, offer)
				}
			}
			if !pending {
				t.Stop()
			}
		}
	}()

	announcedAt.Store(time.Now().UnixNano())
	announceAndConnect(loadTrackerList(cfg), infoHash, peerID, port, pub, kp, psk, passive)
	announceRendezvous(activeRendezvousServers(), infoHash, peerID, pub, kp, psk)
	mu.Lock()
	lastAnnounceTime = time.Now()
	mu.Unlock()

	const trackersPerTick = 3
	baseTick := time.Duration(cfg.MinAnnounceIntervalSeconds) * time.Second
	// Self-heal cadence: with ZERO established peers this node is an island —
	// poll fast until the first session forms, then relax to the base tick.
	isolationTick := 30 * time.Second
	if baseTick < isolationTick {
		isolationTick = baseTick
	}

	// Wake/resume detector. iOS suspends the tunnel extension when the device
	// sleeps (and Wi-Fi power-save silences it well before that); the
	// monotonic clock pauses with it, so the only reliable "we just resumed"
	// signal is a WALL-clock jump much larger than the probe interval. On
	// resume every NAT mapping and session is stale: drop them and
	// re-announce IMMEDIATELY, so the mesh — especially a LAN peer like a
	// Mac on the same Wi-Fi — reconnects in seconds instead of waiting out
	// keepalive staleness plus the next announce tick. The desktop client
	// has had this for laptop sleep; the phone, which suspends far more
	// often, was missing it — the "it just stops working for a while after
	// sitting idle" symptom.
	//
	// While the phone is resting or dormant (power.go), clock jumps are the
	// normal case and mean nothing.
	go func() {
		const probe = 15 * time.Second
		for {
			pauseWhileDormant(stop)
			wait := probe
			if deviceQuiet() {
				wait = time.Minute
			}
			before := time.Now().Round(0) // .Round(0) strips monotonic → wall clock
			select {
			case <-stop:
				return
			case <-time.After(wait):
			}
			if gap := time.Now().Round(0).Sub(before); wait == probe && !deviceQuiet() && gap > sessionDoubtAfter {
				log.Printf("[wake] resumed after ~%v suspended — checking sessions", gap.Round(time.Second))
				kick(wakeKick)
			}
		}
	}()

	lonely := 0 // consecutive announces with no peer at all
	for {
		wait := baseTick
		if awakeSessions() == 0 {
			// BATTERY: 30s for the first five minutes, then every 2 minutes, and
			// every 10 once that went on for an hour. Using the overlay, opening
			// the app or changing network starts over at once (wakeKick).
			switch {
			case dormant.Load():
				wait = max(baseTick, dormantTick)
			case lonely >= 40 && deviceQuiet():
				wait = 10 * time.Minute
			case lonely >= 10:
				wait = 2 * time.Minute
			default:
				wait = isolationTick
			}
			if wait > baseTick && !dormant.Load() {
				wait = baseTick
			}
		} else {
			lonely = 0
		}
		select {
		case <-stop:
			log.Println("shutdown requested")
			GlobalSessions.Close()
			udpConn.Close()
			return nil
		case <-wakeKick:
			if dormant.Load() {
				continue // asleep again since: they are tested on resume (power.go)
			}
			// Resume from suspend. The sessions MAY be stale (the NAT mapping
			// expired, the peer gave up on us), so test them instead of
			// dropping them all: with a peer that kept its side open
			// (quietpeer.go) nothing needs to be rebuilt.
			lonely = 0
			alive, dead := verifySessions(3 * time.Second)
			log.Printf("[wake] %d session(s) alive, %d stale dropped", alive, len(dead))
			if alive > 0 {
				for _, addr := range dead {
					addKnownPeer(addr.String())
					go connectToPeer(addr.String(), kp, psk)
				}
				continue
			}
			announcedAt.Store(time.Now().UnixNano())
			// None answered: announce + reconnect NOW (known LAN peers are
			// re-dialed by the retry loop within seconds; trackers re-learn our
			// fresh NAT mapping).
			pubNow, perr := fetchPublicEndpoint(udpConn, cfg.STUNServers, 8*time.Second)
			if perr != nil {
				mu.Lock()
				pubNow = lastPublicIP
				mu.Unlock()
			}
			announceAndConnect(loadTrackerList(cfg), infoHash, peerID, port, pubNow, kp, psk, passive)
			announceRendezvous(activeRendezvousServers(), infoHash, peerID, pubNow, kp, psk)
			mu.Lock()
			lastAnnounceTime = time.Now()
			if pubNow != "" {
				lastPublicIP = pubNow
			}
			mu.Unlock()
			continue
		case <-time.After(wait):
			// BATTERY: an announce is a lookup and an exchange with several
			// servers. With peers connected and nobody using the overlay, once
			// an hour keeps us listed. Dormant, not at all.
			if dormant.Load() || (deviceQuiet() && awakeSessions() > 0 && since(time.Now(), announcedAt.Load()) < quietAnnounceEvery) {
				continue
			}
			announcedAt.Store(time.Now().UnixNano())
			pubNow, err := fetchPublicEndpoint(udpConn, cfg.STUNServers, 8*time.Second)
			if err != nil {
				mu.Lock()
				pubNow = lastPublicIP
				mu.Unlock()
			}
			isolated := awakeSessions() == 0
			if isolated {
				lonely++
			}
			mu.Lock()
			changed := pubNow != "" && pubNow != lastPublicIP
			staleRegistration := time.Since(lastAnnounceTime) > 25*time.Minute
			needHeal := isolated && time.Since(lastAnnounceTime) > 2*time.Minute
			mu.Unlock()

			if changed {
				ka := buildKeepalive()
				for _, addr := range GlobalSessions.EstablishedAddrs() {
					if s := GlobalSessions.GetByAddr(addr); s != nil && s.Established() {
						_ = sendPacket(GlobalConn, addr, s, ka)
					}
				}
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
			mu.Unlock()
		}
	}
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
	gossipZT(targets)
}

// buildKeepalive returns the keepalive payload: [0x00][our 4-byte overlay IPv4].
func buildKeepalive() []byte {
	keepalive := []byte{0x00}
	if ip := net.ParseIP(myOverlayIP); ip != nil && ip.To4() != nil {
		keepalive = append(keepalive, ip.To4()...)
	}
	return keepalive
}
