package main

// settings.go presents all settings in ONE window. macOS's native dialog can't
// hold multiple text fields, so we serve a tiny form from a localhost-only,
// single-use HTTP endpoint and open it in the browser. The PSK is a password
// field (with a show toggle). The server shuts down after Save or a timeout.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

func randToken() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// openSettingsWindow edits the CURRENT network.
func openSettingsWindow() { serveSettingsForm(loadConfig()) }

// openNewNetworkWindow starts a blank form for adding a new network. The POST
// path is identical — saving writes the entered values as the active config and
// registers them as a new switchable profile.
func openNewNetworkWindow() { serveSettingsForm(blankConfig()) }

func serveSettingsForm(initial mConfig) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		notify("Could not open Settings: " + err.Error())
		return
	}
	token := randToken()
	var once sync.Once
	done := make(chan struct{})
	finish := func() { once.Do(func() { close(done) }) }

	mux := http.NewServeMux()
	mux.HandleFunc("/api/rendezvous-test", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("t") != token {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		handleRendezvousTest(w, r)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("t") != token {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if r.Method == http.MethodPost {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			note, err := saveSettingsForm(r)
			if err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				fmt.Fprintf(w, "<p>Save failed: %s</p>", html.EscapeString(err.Error()))
				return
			}
			fmt.Fprint(w, savedPage)
			if note != "" {
				notify(note)
			} else {
				notify("Settings saved. Click Connect to join.")
			}
			go func() { time.Sleep(400 * time.Millisecond); finish() }()
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, settingsPage(initial))
	})

	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: time.Minute, IdleTimeout: 2 * time.Minute}
	go func() { _ = srv.Serve(ln) }()

	url := fmt.Sprintf("http://%s/?t=%s", ln.Addr().String(), token)
	openBrowser(url)

	go func() {
		select {
		case <-done:
		case <-time.After(5 * time.Minute):
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()
}

// applyJoinCodeToForm replaces the form's network fields with what a pasted
// join code says, so the rest of the save has one source for them. It returns
// nil when no code was pasted.
func applyJoinCodeToForm(r *http.Request) (*joinPayload, error) {
	code := strings.TrimSpace(r.FormValue("join_code"))
	if code == "" {
		return nil, nil
	}
	jp, err := parseJoinCode(code)
	if err != nil {
		return nil, err
	}
	set := r.Form.Set
	set("network_name", jp.NetworkName)
	set("psk", jp.PSK)
	set("overlay_cidr", jp.OverlayCIDR)
	if prev := loadConfig().NetworkName; prev != "" && prev != jp.NetworkName {
		set("last_octet", "") // the form was showing this computer's address on another network
	}
	set("admin_key_fp", jp.AdminKeyFP)
	set("rendezvous", strings.Join(jp.RendezvousServers, ","))
	set("rendezvous_user", "")
	set("rendezvous_pass", "")
	set("rendezvous_token", "")
	if u, p, ok := strings.Cut(jp.RendezvousAuth, ":"); ok {
		set("rendezvous_kind", "basic")
		set("rendezvous_user", u)
		set("rendezvous_pass", p)
	} else {
		set("rendezvous_kind", "token")
		set("rendezvous_token", jp.RendezvousAuth)
	}
	if len(jp.RendezvousServers) > 0 {
		set("rendezvous_enabled", "on")
	}
	if len(jp.Trackers) > 0 {
		set("trackers", strings.Join(jp.Trackers, "\n"))
	}
	return &jp, nil
}

// saveSettingsForm reads the settings form and persists the config. Shared by
// the standalone Settings window and the "/settings" route in the admin panel.
//
// It returns a note for the user about the exit-node and public-exit
// settings, which (unlike the others) are applied to the running client
// immediately. Full VPN itself is set from the dashboard's main page.
func saveSettingsForm(r *http.Request) (string, error) {
	_ = r.ParseForm()
	// A blank form asks first how this computer gets its network
	// (newNetworkHTML). A form for a configured network has no such choice.
	action, adminPw := r.FormValue("net_action"), r.FormValue("new_admin_password")
	switch action {
	case "create":
		if err := checkNewNetwork(r.FormValue("new_network_name"), adminPw, r.FormValue("new_admin_password_confirm")); err != nil {
			return "", err
		}
		name := strings.TrimSpace(r.FormValue("new_network_name"))
		for _, have := range append(listProfiles(), loadConfig().NetworkName) {
			if have != "" && strings.EqualFold(profileFile(have), profileFile(name)) { // one file on macOS and Windows
				return "", fmt.Errorf("this computer already has a network called %q: choose another name", have)
			}
		}
		r.Form.Set("network_name", name)
		for _, k := range []string{"join_code", "psk", "admin_key_fp"} {
			r.Form.Del(k) // boxes of the other two choices
		}
	case "join":
		if strings.TrimSpace(r.FormValue("join_code")) == "" {
			return "", fmt.Errorf("paste the join code, or choose another way to get a network")
		}
	case "manual":
		r.Form.Del("join_code")
	}
	join, err := applyJoinCodeToForm(r)
	if err != nil {
		return "", err
	}
	c := loadConfig()
	prevNet := c.NetworkName
	discoveryWas := discoveryKey(c)
	prevExitNode := c.ExitNode
	prevPublicExit := c.PublicExit
	prevPXLimits := [5]string{c.PublicExitUpLimit, c.PublicExitDownLimit, c.PublicExitQuota,
		strconv.Itoa(c.PublicExitMaxClients), c.PublicExitPerClientLimit}
	c.NetworkName = strings.TrimSpace(r.FormValue("network_name"))
	if c.NetworkName != prevNet {
		// A different network (including "+ Add Network", which starts from
		// a blank form): the previous network's Full VPN choice and pinned
		// exit mean nothing there. This form used to send use_exit unticked
		// and so reset it implicitly; the Full VPN panel now owns it.
		c.UseExit, c.ExitPeer = false, ""
		// Nor may its admin key be trusted on the new one: the client takes
		// this as explicit configuration, above any pin.
		c.AdminPublicKey = ""
		// This computer has never been on it, so it has nothing to move: only
		// devices with a certificate get in from the start.
		c.ZeroTrust = true
	}
	if join != nil {
		if join.Cipher != "" {
			c.Cipher = join.Cipher
		}
		on := true
		c.PostQuantum = join.PostQuantum == nil || *join.PostQuantum
		if c.PQAuth = join.PQAuth; c.PQAuth == nil {
			c.PQAuth = &on
		}
		if adminFPFromB64(c.AdminPublicKey) != join.AdminKeyFP {
			c.AdminPublicKey = ""
		}
	}
	c.PSK = strings.TrimSpace(r.FormValue("psk"))
	c.FriendlyName = strings.TrimSpace(r.FormValue("friendly_name"))
	// Post-quantum is controlled network-wide from the Security policy page
	// (one place), not here — leave c.PostQuantum as loaded (default on).
	c.IPv6 = r.FormValue("ipv6") == "on"
	if fp := strings.TrimSpace(r.FormValue("admin_key_fp")); fp == "" || pinRE.MatchString(fp) {
		c.AdminKeyFP = fp
	} else {
		return "", fmt.Errorf("the admin key fingerprint must look like sha256: followed by 43 characters")
	}
	c.ExitNode = r.FormValue("exit_node") == "on"
	// Internal exit node is an admin setting (exitsign.go). The form carries
	// the state it was shown with, so the password is asked for only when the
	// switch itself was changed, not on every save.
	exitWas := prevExitNode
	if v := r.FormValue("exit_node_was"); v != "" {
		exitWas = v == "on"
	}
	if c.NetworkName == prevNet && c.ExitNode != exitWas {
		if _, running := runningExitNode(); running {
			if err := publishExitNodeSetting(c.ExitNode, r.FormValue("exit_admin_password")); err != nil {
				return "", err
			}
		}
	}
	// Full VPN (use_exit, exit_peer, use_public_exits) is set from the Full
	// VPN panel on the dashboard's main page (fullvpn.go), not this form, so
	// the saved values are kept as loaded.
	c.PublicExit = r.FormValue("public_exit") == "on"
	c.PublicExitUpLimit = strings.TrimSpace(r.FormValue("public_exit_up"))
	c.PublicExitDownLimit = strings.TrimSpace(r.FormValue("public_exit_down"))
	c.PublicExitQuota = strings.TrimSpace(r.FormValue("public_exit_quota"))
	c.PublicExitPerClientLimit = strings.TrimSpace(r.FormValue("public_exit_per_client"))
	c.PublicExitMaxClients = 0
	if v := strings.TrimSpace(r.FormValue("public_exit_max_clients")); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 1024 {
			return "", fmt.Errorf("public exit node: max clients must be a number from 1 to 1024")
		}
		c.PublicExitMaxClients = n
	}
	// Discovery + relay switches. Written as explicit true/false (not left nil)
	// because they are presented here as checkboxes: an unticked box is a
	// decision, and treating it as "unset" would let a stale node-config record
	// silently turn the feature back on.
	dht := r.FormValue("dht") == "on"
	useRelays := r.FormValue("use_public_relays") == "on"
	c.DHT = &dht
	c.UseRelays = &useRelays
	c.PublicRelay = r.FormValue("public_relay") == "on"
	if c.PublicExit && (!dht || !c.PublicRelay) {
		return "", fmt.Errorf("a public exit node must also find peers through the DHT and be a public relay — tick both, or untick Public exit node")
	}
	// Serving strangers is the admin's decision as well. A computer without an
	// admin key only asks for it: the client waits for the permission.
	pxWas, pxPW := prevPublicExit, r.FormValue("public_exit_admin_password")
	if v := r.FormValue("public_exit_was"); v != "" {
		pxWas = v == "on"
	}
	if c.NetworkName == prevNet && (c.PublicExit != pxWas || pxPW != "") && canSignAdmin() {
		if _, running := runningPublicExit(); running {
			pushPublicExitLimits(c) // before it may start, never after
			if err := publishPublicExitSetting(c.PublicExit, pxPW); err != nil {
				return "", err
			}
		}
	}
	c.OverlayCIDR = strings.TrimSpace(r.FormValue("overlay_cidr"))
	if c.OverlayCIDR == "" {
		c.OverlayCIDR = "10.22.55.0/24"
	}
	// Blank (or invalid) means AUTOMATIC: 0 tells the client to derive a
	// stable, per-device port instead of contending for a shared default with
	// every other node behind this router.
	if p, err := strconv.Atoi(strings.TrimSpace(r.FormValue("port"))); err == nil && p > 0 {
		c.UDPListenPort = p
	} else {
		c.UDPListenPort = 0
	}
	c.Tun.AddressCIDR = overlayAddrFromInput(r.FormValue("last_octet"), c.OverlayCIDR)
	// Recombine the two credential boxes into the single string the client
	// takes: "user:pass" = Basic, bare = Bearer, "" = no credential.
	auth, err := rendezvousAuthFromForm(r.FormValue("rendezvous_kind"),
		r.FormValue("rendezvous_user"), r.FormValue("rendezvous_pass"), r.FormValue("rendezvous_token"))
	if err != nil {
		return "", err
	}
	c.RendezvousAuth = auth
	c.RendezvousServers = nil
	for _, s := range strings.Split(r.FormValue("rendezvous"), ",") {
		if s = strings.TrimSpace(s); s != "" {
			c.RendezvousServers = append(c.RendezvousServers, s)
		}
	}
	// Tracker and rendezvous switches. Only read from a form that has them
	// (the marker field): a page rendered before they existed must not read
	// as "both off".
	if r.FormValue("discovery_switches") != "" {
		tr := r.FormValue("trackers_enabled") == "on"
		rv := r.FormValue("rendezvous_enabled") == "on"
		c.TrackersEnabled = &tr
		c.RendezvousEnabled = &rv
		if err := checkDiscoverySwitches(tr, dht, rv, c.RendezvousServers); err != nil {
			return "", err
		}
		if now := discoveryKey(c); now != discoveryWas && !tr && !dht {
			if why := rendezvousSilence(c.RendezvousServers, c.RendezvousAuth); why != "" {
				return "", fmt.Errorf("not saved: the rendezvous server would be the only way left to find your devices, and it can't be used: %s Fix that first, or leave trackers or the DHT on", why)
			}
		}
	}

	// Tracker list (Discovery tab). Only from a form that carries the box, and
	// only when it changed: an untouched list must not pin the defaults into
	// trackers.txt.
	if _, ok := r.Form["trackers"]; ok {
		if list := parseTrackerLines(r.FormValue("trackers")); len(list) > 0 &&
			strings.Join(list, "\n") != strings.Join(currentTrackers(), "\n") {
			if err := writeTrackersFile(list); err != nil {
				return "", fmt.Errorf("saving the tracker list: %v", err)
			}
			body, _ := json.Marshal(map[string]any{"trackers": list})
			_, _, _ = ctlDo("POST", "/api/trackers", body) // live client, if running
		}
	}

	// Admin key: create one if no usable signing key is present and a password
	// was given; otherwise, if a new admin password was supplied, change it.
	// Both paths require typing the password twice (verified).
	if c.NetworkName != prevNet {
		// Not for this form: the client is still on the previous network, so
		// that is the one whose admin key would be made or changed.
		if r.FormValue("admin_key_password") != "" || r.FormValue("admin_new_password") != "" {
			return "", fmt.Errorf("save and connect to the new network first, then set its admin password")
		}
	} else if !adminKeyAvailable() {
		if pw := strings.TrimSpace(r.FormValue("admin_key_password")); pw != "" {
			if pw != strings.TrimSpace(r.FormValue("admin_key_password_confirm")) {
				return "", fmt.Errorf("the network admin passwords don't match — type the same one in both boxes")
			}
			pub, err := genAdminKey(pw)
			if err != nil {
				return "", err
			}
			c.AdminPublicKey = pub
			notify("Admin key created. " + newAdminMessage(pw))
		}
	} else if np := r.FormValue("admin_new_password"); np != "" {
		if np != r.FormValue("admin_new_password_confirm") {
			return "", fmt.Errorf("the new network admin passwords don't match — type the same one in both boxes")
		}
		if err := desktopPasswordGate(); err != nil {
			return "", err
		}
		if err := changeAdminPassword(r.FormValue("admin_current_password"), np); err != nil {
			return "", err
		}
		desktopLoginOK()
		notify("Network admin password changed.")
	}

	// Dashboard login change (inline on this page; was the separate /account
	// window). Only when a new password was entered; typed twice + current
	// password verified, so a typo can't lock the user out.
	if np := r.FormValue("dash_new_password"); np != "" {
		if np != r.FormValue("dash_new_password_confirm") {
			return "", fmt.Errorf("the new dashboard passwords don't match — type the same one in both boxes")
		}
		u := strings.TrimSpace(r.FormValue("dash_username"))
		if u == "" || len(np) < 6 {
			return "", fmt.Errorf("dashboard username is required and the new password must be at least 6 characters")
		}
		if err := desktopPasswordGate(); err != nil {
			return "", err
		}
		if !verifyCurrentPassword(r.FormValue("dash_current_password")) {
			return "", fmt.Errorf("current dashboard password is incorrect")
		}
		desktopLoginOK()
		nc, err := newCreds(u, np)
		if err == nil {
			err = saveCreds(nc)
		}
		if err != nil {
			return "", err
		}
		notify("Dashboard login updated.")
	}

	applyDefaults(&c)
	var created newNetwork
	if action == "create" { // last: everything else in the form was accepted
		if created, err = createNetwork(c.NetworkName, adminPw, r.FormValue("new_admin_password_confirm")); err != nil {
			return "", err
		}
		c.PSK, c.AdminPublicKey, c.AdminKeyFP = created.PSK, created.AdminPub, created.adminFP()
	}
	if err := saveConfig(c); err != nil {
		if action == "create" {
			created.discard()
		}
		return "", err
	}
	// Every settings save with a network name registers/updates that network's
	// switchable profile — this is how new networks are added: just enter the
	// new name + PSK and Save, then switch between them in the tray's
	// "Networks" submenu.
	registerCurrentProfileUI()
	// Exit-node and public-exit modes apply live — but only to the network the
	// client is running, and only when the running client isn't already
	// doing what was saved.
	if action == "create" {
		created.finishWhenConnected(adminPw)
		return "Network " + c.NetworkName + " created. Connect within half an hour, and it is ready by itself.", nil
	}
	if c.NetworkName != prevNet {
		return "", nil
	}
	var notes []string
	if exitNodeDiffers(c.ExitNode, prevExitNode) {
		if n := applyExitNodeLive(c.ExitNode); n != "" {
			notes = append(notes, n)
		}
	}
	pxLimits := [5]string{c.PublicExitUpLimit, c.PublicExitDownLimit, c.PublicExitQuota,
		strconv.Itoa(c.PublicExitMaxClients), c.PublicExitPerClientLimit}
	if c.PublicExit != prevPublicExit || pxLimits != prevPXLimits || publicExitDiffers(c.PublicExit) {
		if n := applyPublicExitLive(c); n != "" {
			notes = append(notes, n)
		}
	}
	if c.UseExit && (c.ExitNode || c.PublicExit) {
		notes = append(notes, "Note: while Full VPN is on, this computer's own traffic goes through another exit, "+
			"so it can't reliably be an exit for other devices — turn Full VPN off on this computer to share its connection.")
	}
	return strings.Join(notes, " "), nil
}

// publicExitSignHTML asks for the admin password when the switch is changed, or
// while the client waits for an admin to allow it. Without an admin key here,
// it says who can.
func publicExitSignHTML(canSign, waiting bool) string {
	if !canSign {
		return `<div class="hint" style="margin-left:24px">A network admin has to allow it for this computer, on their panel. It then starts by itself.</div>`
	}
	hidden := " hidden"
	if waiting {
		hidden = ""
	}
	return `<div id="public_exit_admin_pw" style="margin-left:24px"` + hidden + `>
        <label for="public_exit_admin_password">Network admin password</label>
        <input id="public_exit_admin_password" name="public_exit_admin_password" type="password" autocomplete="current-password">
        <div class="hint">Needed to allow this, or to end it. An admin device's passphrase works too.</div>
      </div>
      <script>(function(){var b=document.getElementById("public_exit"),p=document.getElementById("public_exit_admin_pw"),w=b.checked,open=!p.hidden;b.addEventListener("change",function(){p.hidden=!open&&(b.checked===w);});})();</script>`
}

func settingsPage(c mConfig) string {
	port := "" // blank = automatic
	if c.UDPListenPort > 0 {
		port = strconv.Itoa(c.UDPListenPort)
	}
	cidr := c.OverlayCIDR
	if cidr == "" {
		cidr = "10.22.55.0/24"
	}
	lastOctet := ""
	if a := c.Tun.AddressCIDR; a != "" {
		ipp := a
		if i := strings.IndexByte(ipp, '/'); i >= 0 {
			ipp = ipp[:i]
		}
		if octs := strings.Split(ipp, "."); len(octs) == 4 {
			lastOctet = octs[3]
		}
	}
	ipv6Checked := ""
	if c.IPv6 {
		ipv6Checked = "checked"
	}
	// Show what the running client actually does: an admin setting for this
	// computer outranks the saved local value.
	exitOn := c.ExitNode
	if on, ok := runningExitNode(); ok {
		exitOn = on
	}
	exitNodeChecked, exitNodeWas := "", "off"
	if exitOn {
		exitNodeChecked, exitNodeWas = "checked", "on"
	}
	pxOn, pxWaiting := c.PublicExit, false
	if st, ok := runningPublicExit(); ok {
		pxOn, pxWaiting = c.PublicExit || st.Enabled, st.Waiting != ""
	}
	maxClients := ""
	if c.PublicExitMaxClients > 0 {
		maxClients = strconv.Itoa(c.PublicExitMaxClients)
	}
	// All three default to OFF in the client when the key is absent, so an
	// unset pointer must render unticked — showing them ticked would claim a
	// node is on the DHT when it is not.
	selectedIf := func(b bool) string {
		if b {
			return "selected"
		}
		return ""
	}
	checkedIf := func(b bool) string {
		if b {
			return "checked"
		}
		return ""
	}
	setBool := func(p *bool) bool { return p != nil && *p }
	dhtChecked := checkedIf(setBool(c.DHT))
	// Trackers and rendezvous default ON in the client, so unset renders ticked.
	onUnlessFalse := func(p *bool) bool { return p == nil || *p }
	trackersChecked := checkedIf(onUnlessFalse(c.TrackersEnabled))
	rvOnChecked := checkedIf(onUnlessFalse(c.RendezvousEnabled))
	useRelaysChecked := checkedIf(setBool(c.UseRelays))
	publicRelayChecked := checkedIf(c.PublicRelay)
	// Split the stored rendezvous credential back into its two boxes.
	rvUser, rvPass, rvToken, rvKind := "", "", "", "basic"
	if u, p, ok := strings.Cut(c.RendezvousAuth, ":"); ok {
		rvUser, rvPass = u, p
	} else if c.RendezvousAuth != "" {
		rvToken, rvKind = c.RendezvousAuth, "token"
	}
	adminSection, newNet := adminSectionHTML(), ""
	if c.NetworkName == "" {
		// The client may still be on another network, whose admin key this is not.
		adminSection, newNet = `<div class="hint">For a new network, set its admin password on the <b>Network</b> tab.</div>`, newNetworkHTML
	}
	rvLive, trackersLive := rendezvousLiveHTML()
	return strings.NewReplacer(
		"{{NETWORK}}", html.EscapeString(c.NetworkName),
		"{{PSK}}", html.EscapeString(c.PSK),
		"{{FRIENDLY}}", html.EscapeString(c.FriendlyName),
		"{{IPV6CHECK}}", ipv6Checked,
		"{{ADMINFP}}", html.EscapeString(c.AdminKeyFP),
		"{{EXITNODECHECK}}", exitNodeChecked,
		"{{EXITNODEWAS}}", exitNodeWas,
		"{{PUBLICEXITCHECK}}", checkedIf(pxOn),
		"{{PUBLICEXITWAS}}", cliOnOff(pxOn),
		"{{PXSIGN}}", publicExitSignHTML(canSignAdmin(), pxWaiting),
		"{{PXUP}}", html.EscapeString(c.PublicExitUpLimit),
		"{{PXDOWN}}", html.EscapeString(c.PublicExitDownLimit),
		"{{PXQUOTA}}", html.EscapeString(c.PublicExitQuota),
		"{{PXMAX}}", html.EscapeString(maxClients),
		"{{PXPER}}", html.EscapeString(c.PublicExitPerClientLimit),
		"{{DHTCHECK}}", dhtChecked,
		"{{TRACKERSCHECK}}", trackersChecked,
		"{{RVONCHECK}}", rvOnChecked,
		"{{RVLIVE}}", rvLive,
		"{{TRACKERSLIVE}}", trackersLive,
		"{{USERELAYSCHECK}}", useRelaysChecked,
		"{{PUBLICRELAYCHECK}}", publicRelayChecked,
		"{{CIDR}}", html.EscapeString(cidr),
		"{{PORT}}", html.EscapeString(port),
		"{{LASTOCTET}}", html.EscapeString(lastOctet),
		"{{RENDEZVOUS}}", html.EscapeString(strings.Join(c.RendezvousServers, ", ")),
		"{{TRACKERS}}", html.EscapeString(strings.Join(currentTrackers(), "\n")),
		"{{RVUSER}}", html.EscapeString(rvUser),
		"{{RVPASS}}", html.EscapeString(rvPass),
		"{{RVTOKEN}}", html.EscapeString(rvToken),
		"{{RVKINDBASIC}}", selectedIf(rvKind == "basic"),
		"{{RVKINDTOKEN}}", selectedIf(rvKind == "token"),
		"{{ADMINSECTION}}", adminSection,
		"{{NEWNETWORK}}", newNet,
		"{{DASHSECTION}}", dashboardSectionHTML(),
	).Replace(settingsTmpl)
}

// adminSectionHTML renders the admin-key part of the settings form: a create
// field when the network has no admin key yet, or the read-only current key
// (to copy onto other nodes) when one exists.
func adminSectionHTML() string {
	if adminKeyAvailable() {
		pub := currentNetworkAdminPub()
		body := `<div class="hint">This network has an admin key. It is kept on this computer, encrypted with the network admin password: back it up. Another device can become an admin device with a key of its own on the <a href="/zero-trust">Zero trust page</a>.</div>`
		if pub != "" {
			body += `
    <textarea readonly onclick="this.select()" style="width:100%;height:64px;margin-top:8px;background:var(--field);color:var(--fg);border:1px solid var(--line);border-radius:10px;padding:10px;font-family:ui-monospace,Menlo,monospace;font-size:12px">ADMIN_PUBLIC_KEY=` + html.EscapeString(pub) + `</textarea>`
		}
		body += `
    <label for="admin_current_password">Change network admin password — current</label>
    <input id="admin_current_password" name="admin_current_password" type="password" autocomplete="off">
    <label for="admin_new_password">Change network admin password — new (min 12)</label>
    <input id="admin_new_password" name="admin_new_password" type="password" autocomplete="off">
    <label for="admin_new_password_confirm">Confirm new network admin password</label>
    <input id="admin_new_password_confirm" name="admin_new_password_confirm" type="password" autocomplete="off">
    <div class="hint">Re-encrypts the admin key under the new password. Leave blank to keep the current password.</div>`
		return body
	}
	return `<label for="admin_key_password">Create network admin key — set the network admin password</label>
    <input id="admin_key_password" name="admin_key_password" type="password" spellcheck="false" autocapitalize="off">
    <label for="admin_key_password_confirm">Confirm the network admin password</label>
    <input id="admin_key_password_confirm" name="admin_key_password_confirm" type="password" spellcheck="false" autocapitalize="off">
    <div class="hint">No network admin key exists yet, and without one nobody can let a device in. Enter a <b>network admin password</b> (min 12 characters) to create it now: then you approve and revoke devices and change their names and addresses. This is separate from your dashboard login password.</div>
    <div class="hint">A device gets in only after you approve it, not just because it knows the network key. Signing stays on this computer: other devices get no copy of the admin key, so back it up, and certify other admin devices on the Zero trust page.</div>`
}

// dashboardSectionHTML renders the dashboard-login (account) change fields
// inline on the Settings page — previously a separate /account page/window.
// Only shown once a dashboard login exists (first run creates it via the
// admin-panel gate before Settings is reachable).
func dashboardSectionHTML() string {
	u := currentUsername()
	if u == "" {
		return ""
	}
	return `<h2>Dashboard login</h2>
    <div class="hint">Change the username/password used to open THIS device's dashboard (separate from the network admin password). Leave blank to keep the current login.</div>
    <label for="dash_current_password">Current dashboard password</label>
    <input id="dash_current_password" name="dash_current_password" type="password" autocomplete="off">
    <label for="dash_username">Dashboard username</label>
    <input id="dash_username" name="dash_username" type="text" value="` + html.EscapeString(u) + `" spellcheck="false" autocapitalize="off">
    <label for="dash_new_password">New dashboard password (min 6)</label>
    <input id="dash_new_password" name="dash_new_password" type="password" autocomplete="off">
    <label for="dash_new_password_confirm">Confirm new dashboard password</label>
    <input id="dash_new_password_confirm" name="dash_new_password_confirm" type="password" autocomplete="off">`
}

// newNetworkHTML heads the Network tab of a blank form. The script at the end of
// the page shows only the boxes that belong to the choice.
const newNetworkHTML = `<label class="check"><input type="radio" name="net_action" value="create" checked> Create a new network</label>
      <div class="hint">This is the first device. It lets nobody in until you approve them.</div>
      <label class="check"><input type="radio" name="net_action" value="join"> Join a network with a code</label>
      <div class="hint">From <b>Join QR</b> on a device that is already in it.</div>
      <label class="check"><input type="radio" name="net_action" value="manual"> Join a network by hand</label>
      <div class="hint">With its name and key.</div>

      <div data-net="create">
        <label for="new_network_name">Network name</label>
        <input id="new_network_name" name="new_network_name" type="text" spellcheck="false" autocapitalize="off" placeholder="e.g. blue-heron-42" title="Pick a name nobody else is likely to use: your devices find each other by it.">
        <label for="new_admin_password">Network admin password (min 12 characters)</label>
        <input id="new_admin_password" name="new_admin_password" type="password" autocomplete="new-password">
        <label for="new_admin_password_confirm">Confirm the network admin password</label>
        <input id="new_admin_password_confirm" name="new_admin_password_confirm" type="password" autocomplete="new-password">
        <div class="hint">You need it to approve, change and remove devices. It cannot be recovered. The network key is generated for you, and other devices get everything they need from the join QR.</div>
      </div>`

const settingsTmpl = `<!DOCTYPE html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>APGO Settings</title>
<style>
  :root{ --bg:#000; --panel:#0c0c0c; --fg:#fff; --muted:#9aa0a6; --line:#242424; --accent:#fff; --field:#111; }
  @media (prefers-color-scheme: light){
    :root{ --bg:#fff; --panel:#f6f6f6; --fg:#0a0a0a; --muted:#5f6368; --line:#e2e2e2; --accent:#000; --field:#fff; }
  }
  *{box-sizing:border-box}
  body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;display:flex;justify-content:center;padding:28px 16px}
  form{width:100%;max-width:640px;background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:0 26px 26px}
  .top{position:sticky;top:0;background:var(--panel);padding:22px 0 0;z-index:2;border-bottom:1px solid var(--line);margin-bottom:6px}
  .titlerow{display:flex;align-items:center;gap:12px;margin-bottom:14px}
  h1{font-size:18px;margin:0;flex:1}
  .tabs{display:flex;gap:2px;overflow-x:auto;scrollbar-width:none}
  .tabs::-webkit-scrollbar{display:none}
  .tab{flex:none;background:none;border:0;border-bottom:2px solid transparent;color:var(--muted);font:inherit;font-size:14px;font-weight:600;padding:9px 12px;cursor:pointer;white-space:nowrap}
  .tab:hover{color:var(--fg)}
  .tab[aria-selected=true]{color:var(--fg);border-bottom-color:var(--accent)}
  .tab:focus-visible{outline:2px solid var(--accent);outline-offset:-2px;border-radius:6px}
  section[role=tabpanel]{padding-top:6px}
  p.sub{margin:14px 0 4px;color:var(--muted);font-size:13px}
  h2{font-size:13px;text-transform:uppercase;letter-spacing:.6px;color:var(--muted);margin:26px 0 0;padding-top:16px;border-top:1px solid var(--line)}
  h2.first{border-top:0;padding-top:0;margin-top:18px}
  label{display:block;font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.6px;margin:16px 0 6px}
  label.check{display:flex;align-items:flex-start;gap:10px;margin-top:16px;text-transform:none;letter-spacing:0;font-size:15px;color:var(--fg);cursor:pointer}
  label.check input{width:auto;margin-top:4px;flex:none}
  input,textarea{width:100%;padding:11px 12px;background:var(--field);color:var(--fg);border:1px solid var(--line);border-radius:10px;font-size:15px;outline:none}
  input:focus{border-color:var(--accent)}
  .pskrow{position:relative}
  .toggle{position:absolute;right:10px;top:9px;font-size:12px;color:var(--muted);background:none;border:0;cursor:pointer}
  .genbtn{margin-top:8px;padding:9px 14px;font-size:13px;font-weight:600;color:var(--fg);background:var(--field);border:1px solid var(--line);border-radius:10px;cursor:pointer}
  .genbtn:hover{border-color:var(--accent)}
  .genbtn:disabled{opacity:.5;cursor:default}
  .hint{color:var(--muted);font-size:12px;margin-top:6px}
  label.check + .hint{margin-left:24px}
  .grid2{display:flex;gap:8px;flex-wrap:wrap}
  .grid2 > div{flex:1;min-width:130px}
  .callout{border:1px solid var(--line);border-radius:10px;padding:10px 12px;font-size:13px;color:var(--muted);margin-top:16px}
  .callout a{color:var(--fg)}
  .links a{display:block;color:var(--fg);margin-top:8px;font-size:14px}
  button.save{width:100%;margin-top:26px;padding:12px;border:0;border-radius:10px;background:var(--accent);color:var(--bg);font-size:15px;font-weight:600;cursor:pointer}
  .savenote{color:var(--muted);font-size:12px;text-align:center;margin-top:8px}
  a.backtop{color:var(--fg);font-size:13px;font-weight:600;text-decoration:none;border:1px solid var(--line);padding:7px 14px;border-radius:10px}
</style></head>
<body>
  <form method="POST" autocomplete="off" id="settingsForm">
    <div class="top">
      <div class="titlerow">
        <h1>Settings</h1>
        <a class="backtop" href="/">← Dashboard</a>
      </div>
      <div class="tabs" role="tablist" aria-label="Settings sections">
        <button type="button" class="tab" role="tab" id="tab-device" aria-controls="pane-device" aria-selected="true">This device</button>
        <button type="button" class="tab" role="tab" id="tab-network" aria-controls="pane-network" aria-selected="false" tabindex="-1">Network</button>
        <button type="button" class="tab" role="tab" id="tab-discovery" aria-controls="pane-discovery" aria-selected="false" tabindex="-1">Discovery &amp; relays</button>
        <button type="button" class="tab" role="tab" id="tab-sharing" aria-controls="pane-sharing" aria-selected="false" tabindex="-1">Sharing</button>
        <button type="button" class="tab" role="tab" id="tab-admin" aria-controls="pane-admin" aria-selected="false" tabindex="-1">Admin &amp; login</button>
      </div>
    </div>

    <!-- ===== This device ===== -->
    <section role="tabpanel" id="pane-device" aria-labelledby="tab-device">
      <p class="sub">Settings for this computer only.</p>

      <label for="friendly_name">Device name</label>
      <input id="friendly_name" name="friendly_name" type="text" value="{{FRIENDLY}}" spellcheck="false" autocapitalize="off" placeholder="e.g. laptop">
      <div class="hint">Shown next to this device in every dashboard.</div>

      <label for="last_octet">Overlay IP</label>
      <div style="display:flex;align-items:center;gap:8px">
        <span id="ipprefix" style="color:var(--muted);font-family:ui-monospace,Menlo,monospace;white-space:nowrap">10.22.55.</span>
        <input id="last_octet" name="last_octet" type="text" inputmode="numeric" maxlength="3" value="{{LASTOCTET}}" style="max-width:96px" spellcheck="false" placeholder="auto">
      </div>
      <div class="hint">Just the last number (1–254). Blank = assigned automatically (recommended). To make an address permanent, assign it to this device in the dashboard's node settings.</div>

      <label for="port">UDP listen port</label>
      <input id="port" name="port" type="number" value="{{PORT}}" min="1" max="65535" placeholder="automatic">
      <div class="hint">Blank = automatic. An automatic port is stable and unique to this device, so several devices behind one router never compete for the same port.</div>

      <label class="check"><input type="checkbox" name="ipv6" {{IPV6CHECK}}> IPv6 transport</label>
      <div class="hint">Connect directly over IPv6 where this computer has a public IPv6 address — no NAT in the way. The overlay itself stays IPv4. Applies on reconnect.</div>

      <div class="callout">Full VPN and the choice of exit node are on the <a href="/">dashboard's main page</a>.</div>
    </section>

    <!-- ===== Network ===== -->
    <section role="tabpanel" id="pane-network" aria-labelledby="tab-network" hidden>
      {{NEWNETWORK}}

      <div data-net="join">
        <label for="join_code">Join code</label>
        <textarea id="join_code" name="join_code" rows="3" spellcheck="false" autocapitalize="off" autocomplete="off" placeholder="apgo-join:…" style="font:12px/1.4 ui-monospace,Menlo,monospace;word-break:break-all"></textarea>
        <div class="hint">On a panel of that network open <b>Join QR</b>, copy the join code and paste it here. It brings every setting, including which admin key to trust. Then approve this computer on that panel.</div>
      </div>

      <div data-net="manual">
        <h2 id="byhand">Or enter it by hand</h2>
        <p class="sub">These must be the same on every device in the network.</p>

        <label for="network_name">Network name</label>
        <input id="network_name" name="network_name" type="text" value="{{NETWORK}}" spellcheck="false" autocapitalize="off">

        <label for="psk">Pre-shared key</label>
        <div class="pskrow">
          <input id="psk" name="psk" type="password" value="{{PSK}}" spellcheck="false" autocapitalize="off">
          <button type="button" class="toggle" onclick="var p=document.getElementById('psk');p.type=p.type==='password'?'text':'password';this.textContent=p.type==='password'?'Show':'Hide'">Show</button>
        </div>
        <button type="button" class="genbtn" onclick="var b=new Uint8Array(32);crypto.getRandomValues(b);document.getElementById('psk').value='base64:'+btoa(String.fromCharCode.apply(null,b))">Generate a random key</button>
        <div class="hint">The key your other devices use.</div>

        <label for="admin_key_fp">Admin key fingerprint</label>
        <input id="admin_key_fp" name="admin_key_fp" value="{{ADMINFP}}" placeholder="sha256:… (from another admin panel)" autocomplete="off" spellcheck="false">
        <div class="hint">Pins the network admin key: any other key a device offers is refused. Without it you confirm the key on the dashboard after connecting.</div>

      </div>

      <label for="overlay_cidr">Overlay subnet</label>
      <input id="overlay_cidr" name="overlay_cidr" type="text" value="{{CIDR}}" spellcheck="false" placeholder="10.22.55.0/24">

      <h2>Network-wide policy</h2>
      <div class="links">
        <a href="/network">Discovery for every node, security policy &amp; identity rotation →</a>
        <a href="/zero-trust">Zero trust: device certificates &amp; access rules →</a>
      </div>
      <div class="hint">Settings for other devices (relay, exit, IPv6, name and address) are in each node's <b>Settings…</b> sheet on the dashboard.</div>
    </section>

    <!-- ===== Discovery & relays ===== -->
    <section role="tabpanel" id="pane-discovery" aria-labelledby="tab-discovery" hidden>
      <p class="sub">How this device finds your other devices, and what it does when a direct connection fails.</p>
      <input type="hidden" name="discovery_switches" value="1">

      <label class="check"><input type="checkbox" name="trackers_enabled" id="trackers_enabled" {{TRACKERSCHECK}}> Announce to public BitTorrent trackers</label>
      <div class="hint" id="trackers_hint">The default way to find your devices. Switch it off to stop publishing this computer's address to public trackers once the DHT or a rendezvous server is doing the job; the tracker list is kept. Applies on reconnect.</div>
      {{TRACKERSLIVE}}
      <div style="margin-left:24px">
        <label for="trackers">Trackers</label>
        <textarea id="trackers" name="trackers" rows="6" spellcheck="false" autocapitalize="off" placeholder="udp://tracker.example.org:6969/announce" style="width:100%;box-sizing:border-box;font-family:ui-monospace,Menlo,monospace;font-size:12px">{{TRACKERS}}</textarea>
        <div class="hint">One per line. Applies within a minute while connected, otherwise on connect.</div>
      </div>

      <label class="check"><input type="checkbox" name="dht" {{DHTCHECK}}> Find peers through the BitTorrent DHT</label>
      <div class="hint">A second way to find your devices when trackers are blocked or down. The DHT only carries addresses; joining still needs your pre-shared key. Applies on reconnect.</div>

      <label class="check"><input type="checkbox" name="rendezvous_enabled" id="rendezvous_enabled" {{RVONCHECK}}> Use rendezvous servers</label>
      <div class="hint" id="rendezvous_hint">Your own HTTPS discovery server: works on networks that block BitTorrent, and on its own lets you switch trackers and the DHT off. Unticking keeps the addresses below. Applies on reconnect.</div>
      {{RVLIVE}}
      <div style="margin-left:24px">
        <label for="rendezvous">Server URLs</label>
        <input id="rendezvous" name="rendezvous" type="text" value="{{RENDEZVOUS}}" spellcheck="false" autocapitalize="off" placeholder="https://rv.example.com">
        <div class="hint">Comma-separated.</div>
        <label for="rendezvous_kind">Sign in with</label>
        <select id="rendezvous_kind" name="rendezvous_kind">
          <option value="basic" {{RVKINDBASIC}}>Username and password</option>
          <option value="token" {{RVKINDTOKEN}}>Token</option>
        </select>
        <div class="grid2" id="rv_basic">
          <div><label for="rendezvous_user">Username</label>
            <input id="rendezvous_user" name="rendezvous_user" type="text" value="{{RVUSER}}" spellcheck="false" autocapitalize="off" placeholder="blank if open"></div>
          <div><label for="rendezvous_pass">Password</label>
            <input id="rendezvous_pass" name="rendezvous_pass" type="password" value="{{RVPASS}}" autocomplete="new-password"></div>
        </div>
        <div id="rv_token">
          <label for="rendezvous_token">Token</label>
          <input id="rendezvous_token" name="rendezvous_token" type="password" value="{{RVTOKEN}}" spellcheck="false" autocomplete="off" placeholder="blank if open">
        </div>
        <div class="hint">Leave blank if the server is open. Included in the Join QR code, so phones that scan it need no typing.</div>
        <button type="button" class="genbtn" id="rv_test">Test rendezvous servers</button>
        <div id="rv_test_out" aria-live="polite"></div>
      </div>
      <div class="hint" style="margin-top:14px">At least one of these three always stays on. A network admin can also set them for every device at once (Network tab → Discovery for every node), which takes precedence over the boxes here.</div>

      <label class="check"><input type="checkbox" name="use_public_relays" {{USERELAYSCHECK}}> Use public relays when a direct path fails</label>
      <div class="hint">Last resort when two devices can't connect through their routers: they meet through a volunteer relay, which can belong to any network and only forwards encrypted data it cannot read. It is found through the DHT, trackers or your rendezvous server, whichever are on. Applies on reconnect.</div>
    </section>

    <!-- ===== Sharing ===== -->
    <section role="tabpanel" id="pane-sharing" aria-labelledby="tab-sharing" hidden>
      <p class="sub">What this device offers to others. Each uses this computer's bandwidth.</p>

      <label class="check"><input type="checkbox" id="exit_node" name="exit_node" {{EXITNODECHECK}}> Internal exit node</label>
      <input type="hidden" name="exit_node_was" value="{{EXITNODEWAS}}">
      <div class="hint">Lets devices on <b>your</b> network send their internet traffic out through this computer (they see it with a green <b style="color:#3fb950">E</b>). This is a network admin setting: it is signed and shared with every node. Applies immediately.</div>
      <div id="exit_admin_pw" style="margin-left:24px" hidden>
        <label for="exit_admin_password">Network admin password</label>
        <input id="exit_admin_password" name="exit_admin_password" type="password" autocomplete="current-password">
        <div class="hint">Needed to change this setting. An admin device's passphrase works too.</div>
      </div>
      <script>(function(){var b=document.getElementById("exit_node"),p=document.getElementById("exit_admin_pw"),w=b.checked;b.addEventListener("change",function(){p.hidden=(b.checked===w);});})();</script>

      <label class="check"><input type="checkbox" name="public_relay" {{PUBLICRELAYCHECK}}> Be a public relay</label>
      <div class="hint">Forwards encrypted traffic for <b>anyone's</b> devices that can't connect directly. It can read nothing. Best on a machine with a good connection that stays online. Applies on reconnect.</div>

      <label class="check"><input type="checkbox" id="public_exit" name="public_exit" {{PUBLICEXITCHECK}}> Public exit node</label>
      <div class="hint" id="public_exit_hint">Lets <b>any</b> APGO user send internet traffic out through this computer. They reach the internet only — never your network, your LAN or this computer — and outbound mail is blocked. <b>Their traffic leaves from your IP address.</b> Needs <i>Find peers through the BitTorrent DHT</i> (Discovery tab) and <i>Be a public relay</i>.</div>
      <input type="hidden" name="public_exit_was" value="{{PUBLICEXITWAS}}">
      {{PXSIGN}}
      <div id="public_exit_limits" style="margin-left:24px">
        <div class="grid2">
          <div><label for="public_exit_up">Upload limit</label><input id="public_exit_up" name="public_exit_up" type="text" value="{{PXUP}}" placeholder="e.g. 20mbit" spellcheck="false"></div>
          <div><label for="public_exit_down">Download limit</label><input id="public_exit_down" name="public_exit_down" type="text" value="{{PXDOWN}}" placeholder="e.g. 50mbit" spellcheck="false"></div>
        </div>
        <div class="grid2">
          <div><label for="public_exit_quota">Monthly quota</label><input id="public_exit_quota" name="public_exit_quota" type="text" value="{{PXQUOTA}}" placeholder="e.g. 200GB" spellcheck="false"></div>
          <div><label for="public_exit_max_clients">Max people at once</label><input id="public_exit_max_clients" name="public_exit_max_clients" type="number" min="1" max="1024" value="{{PXMAX}}" placeholder="16"></div>
          <div><label for="public_exit_per_client">Per person</label><input id="public_exit_per_client" name="public_exit_per_client" type="text" value="{{PXPER}}" placeholder="10mbit" spellcheck="false"></div>
        </div>
        <div class="hint">Blank = unlimited (per person defaults to 10 Mbit/s). Separate from the relay and internal exit budgets.</div>
      </div>
    </section>

    <!-- ===== Admin & login ===== -->
    <section role="tabpanel" id="pane-admin" aria-labelledby="tab-admin" hidden>
      <h2 class="first">Network admin key</h2>
      {{ADMINSECTION}}

      {{DASHSECTION}}
    </section>

    <button class="save" type="submit">Save</button>
    <div class="savenote">Saves every tab.</div>
  </form>
  <script>` + rendezvousTestJS + `</script>
  <script>
    (function(){
      // Tabs. All panes stay in ONE form so a single Save keeps every field;
      // the tabs only show and hide them. The open tab is kept in the URL
      // hash so a reload (or the redirect after an error) lands back on it.
      var tabs=[].slice.call(document.querySelectorAll('[role=tab]'));
      function show(id, focus){
        tabs.forEach(function(t){
          var on = t.id === id;
          t.setAttribute('aria-selected', on ? 'true' : 'false');
          t.tabIndex = on ? 0 : -1;
          document.getElementById(t.getAttribute('aria-controls')).hidden = !on;
          if (on && focus) t.focus();
        });
        try { history.replaceState(null, '', '#' + id.replace('tab-','')); } catch(e) {}
      }
      tabs.forEach(function(t, i){
        t.addEventListener('click', function(){ show(t.id); });
        t.addEventListener('keydown', function(e){
          var n = e.key === 'ArrowRight' ? 1 : e.key === 'ArrowLeft' ? -1 : 0;
          if (e.key === 'Home') { show(tabs[0].id, true); e.preventDefault(); }
          else if (e.key === 'End') { show(tabs[tabs.length-1].id, true); e.preventDefault(); }
          else if (n) { show(tabs[(i + n + tabs.length) % tabs.length].id, true); e.preventDefault(); }
        });
      });
      // A blank form starts with the network: create one, or join one.
      var ways=[].slice.call(document.querySelectorAll('input[name=net_action]'));
      function way(){
        if (!ways.length) return;
        var v=ways.filter(function(w){ return w.checked; })[0].value;
        [].forEach.call(document.querySelectorAll('[data-net]'), function(d){ d.style.display = d.getAttribute('data-net')===v ? '' : 'none'; });
        document.getElementById('byhand').style.display='none';
      }
      ways.forEach(function(w){ w.addEventListener('change', way); });
      way();
      var h = (location.hash || '').slice(1);
      if (h && document.getElementById('tab-' + h)) show('tab-' + h);
      else if (ways.length) show('tab-network');
      // A field that fails validation on a hidden tab would block Save with
      // no visible reason: switch to its tab so the browser can point at it.
      document.getElementById('settingsForm').addEventListener('invalid', function(e){
        var pane = e.target.closest('[role=tabpanel]');
        if (pane && pane.hidden) show(pane.getAttribute('aria-labelledby'));
      }, true);

      // Overlay IP prefix follows the subnet (Network tab).
      var cidr=document.getElementById('overlay_cidr'), pre=document.getElementById('ipprefix'), oct=document.getElementById('last_octet');
      function upd(){ var p=((cidr.value||'10.22.55.0/24').split('/')[0]).split('.'); pre.textContent = p.length>=3 ? (p[0]+'.'+p[1]+'.'+p[2]+'.') : ''; }
      cidr.addEventListener('input', upd);
      oct.addEventListener('input', function(){ this.value=this.value.replace(/[^0-9]/g,'').slice(0,3); });
      upd();

      // Public exit needs the DHT and the public relay.
      var px=document.getElementById('public_exit'), lim=document.getElementById('public_exit_limits'), hint=document.getElementById('public_exit_hint');
      var dht=document.querySelector('input[name=dht]'), pr=document.querySelector('input[name=public_relay]');
      function sync(){
        var ok = dht.checked && pr.checked;
        px.disabled = !ok;
        if (!ok) px.checked = false;
        lim.style.display = px.checked ? '' : 'none';
        hint.style.opacity = ok ? '1' : '.6';
      }
      [px,dht,pr].forEach(function(e){ e.addEventListener('change', sync); });
      sync();

      // At least one way to find peers stays on: trackers, the DHT, or a
      // rendezvous server that is ticked AND has an address. The last one on
      // cannot be unticked (the save refuses it too).
      var trk=document.getElementById('trackers_enabled'), rvon=document.getElementById('rendezvous_enabled'),
          rvurl=document.getElementById('rendezvous'), trh=document.getElementById('trackers_hint'),
          rvh=document.getElementById('rendezvous_hint');
      var trText=trh.textContent, rvText=rvh.textContent;
      function gate(){
        var url=rvurl.value.trim()!=='';
        if(!trk.checked && !dht.checked && !(rvon.checked && url)) trk.checked = true;
        var n=(trk.checked?1:0)+(dht.checked?1:0)+((rvon.checked&&url)?1:0);
        trk.disabled = trk.checked && n===1;
        dht.disabled = dht.checked && n===1;
        rvon.disabled = rvon.checked && url && n===1;
        trh.textContent = trk.disabled ? 'Trackers are the only way this computer can currently find your devices. Tick the DHT or a rendezvous server (with its address) first.' : trText;
        rvh.textContent = rvon.disabled ? 'The rendezvous server is the only way this computer can currently find your devices. Tick trackers or the DHT before unticking it.' : rvText;
      }
      [trk,dht,rvon].forEach(function(e){ e.addEventListener('change', gate); });
      rvurl.addEventListener('input', gate);
      // A disabled checkbox is not submitted; re-enable on submit so the last
      // method left on is saved as on.
      document.getElementById('settingsForm').addEventListener('submit', function(){ trk.disabled=false; dht.disabled=false; rvon.disabled=false; });
      gate();
      var kind=document.getElementById('rendezvous_kind');
      function showKind(){
        var tok=kind.value==='token';
        document.getElementById('rv_basic').style.display=tok?'none':'';
        document.getElementById('rv_token').style.display=tok?'':'none';
      }
      kind.addEventListener('change', showKind);
      showKind();

      // "Test rendezvous servers": each comma-separated address with the
      // sign-in in the boxes, tested by the app (rendezvoustest.go). The
      // standalone window's token rides along in location.search.
      var rvBtn=document.getElementById('rv_test'), rvOut=document.getElementById('rv_test_out');
      rvTestWatch(rvBtn, rvOut, rvurl, ['rendezvous_kind','rendezvous_user','rendezvous_pass','rendezvous_token']
        .map(function(id){ return document.getElementById(id); }));
      rvBtn.addEventListener('click', function(){
        rvTest(rvBtn, rvOut, rvurl.value.split(','), {kind: kind.value,
          user: document.getElementById('rendezvous_user').value, pass: document.getElementById('rendezvous_pass').value,
          token: document.getElementById('rendezvous_token').value}, '/api/rendezvous-test' + location.search);
      });
    })();
  </script>
</body></html>`

const savedPage = `<!DOCTYPE html><html><head><meta charset="utf-8"><title>Saved</title>
<style>body{background:#000;color:#fff;font:16px/1.6 -apple-system,system-ui,sans-serif;display:flex;height:100vh;margin:0;align-items:center;justify-content:center}
@media (prefers-color-scheme: light){body{background:#fff;color:#000}}</style></head>
<body><div style="text-align:center"><h2>Settings saved ✓</h2><p>You can close this tab and click <b>Connect</b> in the APGO menu.</p></div></body></html>`

// rendezvousAuthFromForm turns the sign-in selector and its boxes into the
// one string the client takes: "user:pass" = HTTP Basic, a bare value = a
// Bearer token, "" = no credential. kind "" is a form from before the
// selector, read the old way (the token went in the username box).
func rendezvousAuthFromForm(kind, user, pass, token string) (string, error) {
	user, pass, token = strings.TrimSpace(user), strings.TrimSpace(pass), strings.TrimSpace(token)
	switch kind {
	case "token":
		if strings.Contains(token, ":") {
			return "", fmt.Errorf("a rendezvous token can't contain \":\" — it would be sent as username:password")
		}
		return token, nil
	case "basic":
		switch {
		case user == "" && pass == "":
			return "", nil
		case user == "" || pass == "":
			return "", fmt.Errorf("rendezvous sign-in: enter both the username and the password (or choose Token)")
		case strings.Contains(user, ":"):
			return "", fmt.Errorf("a rendezvous username can't contain \":\"")
		}
		return user + ":" + pass, nil
	}
	if user == "" {
		return "", nil
	}
	if pass == "" {
		return user, nil
	}
	return user + ":" + pass, nil
}

// checkDiscoverySwitches refuses a Settings save that would leave this device
// no way to find the others: trackers, the DHT, or a rendezvous server that is
// switched on and has an address. (The client would keep trackers on anyway;
// refusing here means the form does not claim to have saved something it did
// not.)
func checkDiscoverySwitches(trackers, dht, rendezvous bool, servers []string) error {
	hasServer := false
	for _, s := range servers {
		if strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "http://") {
			hasServer = true
		}
	}
	if trackers || dht || (rendezvous && hasServer) {
		return nil
	}
	if rendezvous {
		return fmt.Errorf("with trackers and the DHT off, a rendezvous server is the only way to find your devices — enter its https:// address")
	}
	return fmt.Errorf("keep at least one way to find your devices on: trackers, the DHT, or a rendezvous server")
}
