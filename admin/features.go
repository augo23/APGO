package main

// features.go adds three admin capabilities, all rendered as in-page styled
// forms (no browser pop-ups):
//   - device approval (admission control): approve/deny pending devices
//   - network rotation: change the network name + PSK (compromise recovery)
//   - tracker management: add / remove BitTorrent trackers live
//
// Signing happens here (with the admin password) and the signed record is handed
// to the local client, which floods it across the mesh.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// --- device approval -----------------------------------------------------

func handleAPIApprove(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	if r.Header.Get("X-Requested-With") != "overlay-admin" {
		http.Error(w, "missing X-Requested-With header", http.StatusBadRequest)
		return
	}
	var req struct {
		PubKey   string `json:"pubkey"`
		Action   string `json:"action"` // "approve" | "deny"
		Password string `json:"password"`
		Net      string `json:"net"` // "" / "main" or a secondary network id
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 8192))
	if json.Unmarshal(body, &req) != nil || req.PubKey == "" {
		http.Error(w, "bad request (device public key required)", http.StatusBadRequest)
		return
	}
	if req.Action != "approve" && req.Action != "deny" {
		req.Action = "approve"
	}
	if !canSignAdmin() {
		http.Error(w, "No admin key exists yet. Create one on the Admin key page.", http.StatusBadRequest)
		return
	}
	at, err := ztAtID(req.Net)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if req.Password == "" && passwordNeededOn(at, false) {
		http.Error(w, "admin password required", http.StatusUnauthorized)
		return
	}
	if akf, ok := currentAdminKeyFile(); ok {
		distributeSealedKey(akf)
	}
	msg, err := ztApprove(at, req.Password, req.PubKey, req.Action, false)
	if err == errWrongPassword {
		http.Error(w, "incorrect admin password", http.StatusUnauthorized)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	if msg != "" {
		log.Printf("[zt] device %s: %s", req.PubKey, msg)
	}
	ztJSON(w, http.StatusOK, map[string]any{"ok": true, "message": msg})
}

// --- network rotation (name + PSK) ---------------------------------------

// handleAPISetIPv6 proxies the per-node IPv6 transport toggle to the client
// control socket. Local per-node setting; applies on the node's next restart.
func handleAPISetIPv6(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	if r.Header.Get("X-Requested-With") != "overlay-admin" {
		http.Error(w, "missing X-Requested-With header", http.StatusBadRequest)
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
	code, resp, err := ctlPost("/api/set-ipv6", body)
	proxyJSON(w, code, resp, err)
}

// handleAPIRendezvousConfig proxies the rendezvous discovery config (server
// list + credential) to/from the local client control socket. GET never
// returns the credential itself, only whether one is set.
func handleAPIRendezvousConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		code, resp, err := ctlGet("/api/rendezvous-config")
		proxyJSON(w, code, resp, err)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "GET or POST only", http.StatusMethodNotAllowed)
		return
	}
	if r.Header.Get("X-Requested-With") != "overlay-admin" {
		http.Error(w, "missing X-Requested-With header", http.StatusBadRequest)
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	code, resp, err := ctlPost("/api/rendezvous-config", body)
	proxyJSON(w, code, resp, err)
}

// handleAPIRendezvousTest is the "Test" button beside every rendezvous form.
// The node runs the test (client/rendezvoustest.go): announces come from it,
// not from this panel's container, and it alone holds the saved credential.
// POST {server, kind, user, pass, token, use_saved} -> {ok, level, message, ms}.
func handleAPIRendezvousTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	if r.Header.Get("X-Requested-With") != "overlay-admin" {
		http.Error(w, "missing X-Requested-With header", http.StatusBadRequest)
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	// A test may wait out a 10 s timeout twice (an older server is asked a
	// second way), longer than the control socket's usual 6 s.
	cl := ctlClient()
	cl.Timeout = 30 * time.Second
	resp, err := cl.Post("http://unix/api/rendezvous-test", "application/json", bytes.NewReader(body))
	if err != nil {
		proxyJSON(w, 0, nil, err)
		return
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode == http.StatusNotFound {
		proxyJSON(w, http.StatusOK, []byte(`{"ok":false,"level":"error","message":`+
			`"This node's APGO client is too old to run the test. Update it, then try again."}`), nil)
		return
	}
	proxyJSON(w, resp.StatusCode, b, nil)
}

// handleAPIDiscovery proxies this node's discovery and relay switches — the
// DHT, using public relays, and serving as one — to and from the client's
// control socket.
//
// It was missing, and that is the whole reason those settings appeared not to
// exist. The client has served /api/discovery for a while, but this panel
// proxies an explicit ALLOWLIST of endpoints, so anything absent from that list
// is simply not reachable through it: the dashboard's fetch would 404 no matter
// what the page rendered. On a containerized node there is no desktop Settings
// window either, which left the DHT and both relay halves with no interface at
// all except the admin-signed node-config modal — unavailable on a network with
// no admin key.
//
// GET returns live state (what the node is ACTUALLY doing, not what a record
// says); POST applies and persists. The client refuses two combinations on
// purpose — a public relay with no rate limit, and one with the DHT off — and
// proxyJSON passes those messages through so the panel can show the reason.
func handleAPIDiscovery(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		code, resp, err := ctlGet("/api/discovery")
		proxyJSON(w, code, resp, err)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "GET or POST only", http.StatusMethodNotAllowed)
		return
	}
	if r.Header.Get("X-Requested-With") != "overlay-admin" {
		http.Error(w, "missing X-Requested-With header", http.StatusBadRequest)
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	code, resp, err := ctlPost("/api/discovery", body)
	proxyJSON(w, code, resp, err)
}

func handleAPINetwork(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	if r.Header.Get("X-Requested-With") != "overlay-admin" {
		http.Error(w, "missing X-Requested-With header", http.StatusBadRequest)
		return
	}
	var req struct {
		NetworkName string `json:"network_name"`
		PSK         string `json:"psk"`
		Password    string `json:"password"`
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 8192))
	if json.Unmarshal(body, &req) != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	req.NetworkName = strings.TrimSpace(req.NetworkName)
	req.PSK = strings.TrimSpace(req.PSK)
	if req.NetworkName == "" || req.PSK == "" {
		http.Error(w, "both a network name and a PSK are required", http.StatusBadRequest)
		return
	}
	if !strings.HasPrefix(req.PSK, "base64:") {
		http.Error(w, "PSK must start with base64: (use Generate to make one)", http.StatusBadRequest)
		return
	}
	if !adminKeyAvailable() {
		http.Error(w, "No admin key exists yet. Create one on the Admin key page.", http.StatusBadRequest)
		return
	}
	if req.Password == "" {
		http.Error(w, "admin password required", http.StatusUnauthorized)
		return
	}
	rec, err := signNetworkConfig(req.Password, req.NetworkName, req.PSK)
	if err == errWrongPassword {
		http.Error(w, "incorrect admin password", http.StatusUnauthorized)
		return
	}
	if err != nil {
		http.Error(w, "signing failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	recBytes, _ := json.Marshal(rec)
	code, resp, err := ctlPost("/api/network-config-signed", recBytes)
	proxyJSON(w, code, resp, err)
}

// handleAPIPolicy toggles a network-wide policy (post-quantum on/off) with the
// admin password; the signed policy is applied live on every node.
func handleAPIPolicy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	if r.Header.Get("X-Requested-With") != "overlay-admin" {
		http.Error(w, "missing X-Requested-With header", http.StatusBadRequest)
		return
	}
	var req struct {
		PubKey      string `json:"pubkey"` // "" = network-wide
		PostQuantum bool   `json:"post_quantum"`
		Password    string `json:"password"`
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 8192))
	if json.Unmarshal(body, &req) != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if !canSignAdmin() {
		http.Error(w, "No admin key exists yet. Create one on the Admin key page.", http.StatusBadRequest)
		return
	}
	if req.Password == "" && passwordNeeded(false) {
		http.Error(w, "admin password required", http.StatusUnauthorized)
		return
	}
	rec, err := signNetworkPolicy(req.Password, req.PubKey, req.PostQuantum)
	if err == errWrongPassword {
		http.Error(w, "incorrect admin password", http.StatusUnauthorized)
		return
	}
	if err != nil {
		http.Error(w, "signing failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if akf, ok := currentAdminKeyFile(); ok {
		distributeSealedKey(akf)
	}
	recBytes, _ := json.Marshal(rec)
	code, resp, err := ctlPost("/api/policy-signed", recBytes)
	proxyJSON(w, code, resp, err)
}

func handleNetworkPage(w http.ResponseWriter, r *http.Request) {
	if !authed(r) {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	current := ""
	pq := false
	if _, b, err := ctlGet("/api/join-info"); err == nil {
		var m struct {
			NetworkName string `json:"network_name"`
		}
		if json.Unmarshal(b, &m) == nil {
			current = m.NetworkName
		}
	}
	ipv6 := true
	if _, b, err := ctlGet("/api/info"); err == nil {
		var m struct {
			PostQuantum bool `json:"post_quantum"`
			IPv6        bool `json:"ipv6"`
		}
		if json.Unmarshal(b, &m) == nil {
			pq = m.PostQuantum
			ipv6 = m.IPv6
		}
	}
	fmt.Fprint(w, networkPage(current, pq, ipv6))
}

func networkPage(current string, pq, ipv6 bool) string {
	pqChecked := ""
	if pq {
		pqChecked = "checked"
	}
	ipv6Checked := ""
	if ipv6 {
		ipv6Checked = "checked"
	}
	return pageShell("Settings", `
  <style>
    .tabs{display:flex;gap:2px;overflow-x:auto;scrollbar-width:none;border-bottom:1px solid var(--line);margin:0 0 18px}
    .tabs::-webkit-scrollbar{display:none}
    .tab{flex:none;background:none;border:0;border-bottom:2px solid transparent;border-radius:0;color:var(--muted);font:inherit;font-size:14px;font-weight:600;padding:9px 12px;cursor:pointer;white-space:nowrap}
    .tab:hover{color:var(--fg)}
    .tab[aria-selected=true]{color:var(--fg);border-bottom-color:var(--accent)}
    h2.sec{font-size:16px;margin:26px 0 4px;padding-top:18px;border-top:1px solid var(--line)}
    textarea{box-sizing:border-box}
  </style>
  <div class="tabs" role="tablist" aria-label="Settings sections">
    <button type="button" class="tab" role="tab" id="tab-device" aria-controls="pane-device" aria-selected="true">This device</button>
    <button type="button" class="tab" role="tab" id="tab-discovery" aria-controls="pane-discovery" aria-selected="false" tabindex="-1">Discovery &amp; relays</button>
    <button type="button" class="tab" role="tab" id="tab-sharing" aria-controls="pane-sharing" aria-selected="false" tabindex="-1">Sharing</button>
    <button type="button" class="tab" role="tab" id="tab-network" aria-controls="pane-network" aria-selected="false" tabindex="-1">Network</button>
    <button type="button" class="tab" role="tab" id="tab-admin" aria-controls="pane-admin" aria-selected="false" tabindex="-1">Admin &amp; login</button>
  </div>
  <section role="tabpanel" id="pane-device" aria-labelledby="tab-device">
  <h1>This device</h1>
  <p class="sub">Rename this device or move it to a different overlay address. Applies as an admin-signed provision — every node on the mesh learns the change within seconds. (This replaces the old "Edit this device" button on the dashboard.)</p>
  <label>Device name</label>
  <input id="selfName" type="text" spellcheck="false" autocapitalize="off">
  <label>Overlay IP (last octet or full address — blank = keep current)</label>
  <input id="selfIp" type="text" spellcheck="false" autocapitalize="off">
  <button type="button" class="primary" onclick="saveSelf()">Apply device settings…</button>
  <p id="smsg" class="msg"></p>

  <hr style="border:0;border-top:1px solid var(--line);margin:26px 0">

  <h1>Transport</h1>
  <p class="sub">IPv6 dual-stack transport. Where a node has a routable IPv6 address (many home ISPs and phone hotspots), peers connect directly over v6 with no NAT — this is what fixes CGNAT/hotspot reachability. The overlay itself stays IPv4. Per-node setting; applies to THIS node on its next restart.</p>
  <label style="display:flex;align-items:center;gap:8px;text-transform:none;letter-spacing:0">
    <input id="ipv6" type="checkbox" `+ipv6Checked+` style="width:auto" onchange="setIPv6()"> IPv6 dual-stack transport
  </label>
  <p id="imsg" class="msg"></p>

  </section>
  <section role="tabpanel" id="pane-discovery" aria-labelledby="tab-discovery" hidden>

  <h1>Discovery &amp; relays</h1>
  <p class="sub">How this node finds its peers, and whether it helps other members reach each
  other. Per-node setting, applied and persisted immediately; the transport changes take effect
  on this node's next restart.</p>
  <label style="display:flex;align-items:center;gap:8px;text-transform:none;letter-spacing:0">
    <input id="dcTrackers" type="checkbox" style="width:auto" onchange="localGate()"> Announce to public BitTorrent trackers
  </label>
  <p class="sub" style="margin:4px 0 14px 24px" id="dcTrackersNote">The default way to find peers.
  Switch it off to stop publishing this node's address to public trackers once the DHT or a
  rendezvous server is doing the job &mdash; the tracker list is kept either way.</p>
  <div style="margin:-6px 0 14px 24px">
    <label for="trk">Trackers <span class="lc">&mdash; one per line</span></label>
    <textarea id="trk" rows="6" spellcheck="false" placeholder="udp://tracker.example.org:6969/announce" style="width:100%;background:var(--field);color:var(--fg);border:1px solid var(--line);border-radius:10px;padding:11px 12px;font-family:ui-monospace,Menlo,monospace;font-size:13px;outline:none"></textarea>
  </div>

  <label style="display:flex;align-items:center;gap:8px;text-transform:none;letter-spacing:0">
    <input id="dcDht" type="checkbox" style="width:auto" onchange="localGate()"> Find peers through the BitTorrent DHT
  </label>
  <p class="sub" style="margin:4px 0 14px 24px">A second discovery path, independent of the
  tracker list &mdash; useful when trackers are blocked, rate-limited or down. It carries endpoint
  addresses only; joining still requires this network's pre-shared key.</p>


  <h2 class="sec">Rendezvous server</h2>
  <p class="sub">HTTP(S) discovery servers for networks that block BitTorrent — an alternative to trackers. One URL per line. If your server requires a credential, fill in the username and password (HTTP Basic), or put a token in the username box alone (Bearer). Both are included in this network's Join QR, so phones scanning it get working discovery with no typing. Leave the list blank to use the server this node was deployed with (RENDEZVOUS_SERVERS), if any.</p>
  <label style="display:flex;align-items:center;gap:8px;text-transform:none;letter-spacing:0">
    <input id="rvOn" type="checkbox" style="width:auto" onchange="localGate()"> Use rendezvous servers
  </label>
  <p id="rvNote" class="sub" style="margin:4px 0 8px 24px"></p>
  <p id="rvHealth" class="sub" style="margin:4px 0 8px 24px;white-space:pre-line" aria-live="polite"></p>
  <label>Server URLs</label>
  <textarea id="rvServers" rows="2" spellcheck="false" style="width:100%;background:var(--field);color:var(--fg);border:1px solid var(--line);border-radius:10px;padding:11px 12px;font-family:ui-monospace,Menlo,monospace;font-size:13px;outline:none" placeholder="https://rv.example.com" oninput="localGate()"></textarea>
  <label for="rvKind">Sign in with</label>
  <select id="rvKind" onchange="rvShowKind()">
    <option value="basic">Username and password</option>
    <option value="token">Token</option>
  </select>
  <div id="rvBasic">
    <label for="rvUser">Username</label>
    <input id="rvUser" type="text" spellcheck="false" autocapitalize="off">
    <label for="rvPass">Password (blank keeps the saved password)</label>
    <input id="rvPass" type="password" autocomplete="new-password">
  </div>
  <div id="rvTokenRow" style="display:none">
    <label for="rvToken">Token (blank keeps the saved token)</label>
    <input id="rvToken" type="password" autocomplete="off" spellcheck="false">
  </div>
  <label style="display:flex;align-items:center;gap:8px;text-transform:none;letter-spacing:0">
    <input id="rvClear" type="checkbox" style="width:auto"> Forget the credential saved here
  </label>
  <button type="button" class="rvtest" id="rvTestBtn" onclick="rvTestSelf()">Test rendezvous servers</button>
  <div id="rvTestOut" aria-live="polite"></div>


  <h2 class="sec">Relays</h2>
  <label style="display:flex;align-items:center;gap:8px;text-transform:none;letter-spacing:0">
    <input id="dcUseRelays" type="checkbox" style="width:auto"> Use public relays when a direct path fails
  </label>
  <p class="sub" style="margin:4px 0 14px 24px">Last-resort reachability: two nodes that cannot
  punch through their NATs meet through a volunteer relay, which can belong to any network. It is
  found through the DHT, trackers or your rendezvous server, whichever are on. The relay forwards
  ciphertext only &mdash; it holds no key and can read nothing.</p>

  <label style="display:flex;align-items:center;gap:8px;text-transform:none;letter-spacing:0">
    <input id="dcPublicRelay" type="checkbox" style="width:auto" onchange="dcSync()"> Be a public relay for others
  </label>
  <p class="sub" style="margin:4px 0 8px 24px">Offers this node as one of those relays, to anyone
  &mdash; not only your own network. It spends your bandwidth on strangers' encrypted traffic, so
  at least one limit below is required. Others find it through the DHT, trackers and rendezvous
  servers, whichever are on here; with only a rendezvous server, just the networks that use the
  same one.</p>
  <div id="dcLimits" style="display:none;margin-left:24px">
    <label for="dcUp">Upload limit <span class="lc">&mdash; e.g. 5mbit, blank = none</span></label>
    <input id="dcUp" type="text" spellcheck="false" autocapitalize="off" placeholder="5mbit">
    <label for="dcDown">Download limit</label>
    <input id="dcDown" type="text" spellcheck="false" autocapitalize="off" placeholder="5mbit">
    <label for="dcQuota">Period quota <span class="lc">&mdash; e.g. 200GB</span></label>
    <input id="dcQuota" type="text" spellcheck="false" autocapitalize="off" placeholder="200GB">
  </div>

  <button type="button" class="primary" onclick="saveAllDiscovery()">Save discovery &amp; relay settings</button>
  <p id="rmsg" class="msg"></p>
  <p id="dcmsg" class="msg"></p>
  <p id="tmsg" class="msg"></p>
  </section>
  <section role="tabpanel" id="pane-sharing" aria-labelledby="tab-sharing" hidden>

  <h1>Exit node</h1>
  <p class="sub"><strong>Internal exit node</strong> is set per device from the dashboard (click a
  device, then Settings). It serves only devices on this network.</p>
  <label style="display:flex;align-items:center;gap:8px;text-transform:none;letter-spacing:0">
    <input id="pxOn" type="checkbox" style="width:auto" onchange="pxSync()"> Public exit node &mdash; share this server's internet with any APGO user
  </label>
  <p class="sub" style="margin:4px 0 8px 24px">Any APGO user whose own network has no exit can
  send internet traffic out through this server, and it will appear to come from this server's IP
  address. They can reach <strong>public internet addresses only</strong>: this server, its LAN,
  your overlay network and private ranges are blocked, and outgoing mail (port 25) is refused.
  Each user is limited to 10&nbsp;Mbps. Needs the DHT and &ldquo;Be a public relay&rdquo; on the Discovery &amp; relays tab
  (saved and running) first.</p>
  <p id="pxGate" class="warn" style="margin-left:24px"></p>
  <div id="pxLimits" style="display:none;margin-left:24px">
    <label for="pxUp">Public exit upload limit (Mbps) <span class="lc">&mdash; blank = unlimited</span></label>
    <input id="pxUp" type="number" min="0" step="0.1">
    <label for="pxDown">Public exit download limit (Mbps)</label>
    <input id="pxDown" type="number" min="0" step="0.1">
    <label for="pxQuota">Public exit quota (GB) <span class="lc">&mdash; blank = none</span></label>
    <input id="pxQuota" type="number" min="0" step="1">
    <label for="pxMax">Max users at once <span class="lc">&mdash; blank = 16</span></label>
    <input id="pxMax" type="number" min="1" max="1024" step="1">
  </div>
  <p id="pxLive" class="sub" style="margin-left:24px"></p>
  <button type="button" class="primary" onclick="savePublicExit()">Save exit settings…</button>
  <p id="pxmsg" class="msg"></p>

  <hr style="border:0;border-top:1px solid var(--line);margin:26px 0">

  <h1>SOCKS5 proxy</h1>
  <p class="sub">Lets applications on THIS machine reach overlay addresses through a local proxy
  port, without them needing to know anything about the overlay. Point a browser or curl at it
  with remote DNS (<code>curl --socks5-hostname 127.0.0.1:1080 http://10.22.55.22/</code>) so
  overlay names resolve here rather than on the client.</p>
  <p class="sub"><strong>Binding anything other than 127.0.0.1 requires a username and
  password.</strong> An open proxy port lets anyone who can reach it use this node as a way into
  the overlay without ever being admitted to it — the node refuses to start it that way.</p>
  <label for="skListen">Listen address <span class="lc">— blank = proxy off</span></label>
  <input id="skListen" type="text" spellcheck="false" autocapitalize="off" placeholder="127.0.0.1:1080">
  <label for="skUser">Username</label>
  <input id="skUser" type="text" spellcheck="false" autocapitalize="off" autocomplete="off">
  <label for="skPass">Password <span class="lc">— blank leaves it unchanged</span></label>
  <input id="skPass" type="password" autocomplete="new-password">
  <label style="display:flex;align-items:center;gap:8px;text-transform:none;letter-spacing:0">
    <input id="skOverlayOnly" type="checkbox" style="width:auto"> Overlay destinations only
  </label>
  <button type="button" class="primary" onclick="saveSocks()">Save proxy settings…</button>
  <p id="skmsg" class="msg"></p>

  </section>
  <section role="tabpanel" id="pane-network" aria-labelledby="tab-network" hidden>

`+netDiscoveryHTML+`
  <hr style="border:0;border-top:1px solid var(--line);margin:26px 0">

  <h1>Security policy</h1>
  <p class="sub">Toggle the hybrid post-quantum layer (ML-KEM-768) for the WHOLE network with the network admin password. It applies live to every device on every platform — no reconnect. Slightly slower; safe to roll out (peers negotiate automatically).</p>
  <label style="display:flex;align-items:center;gap:8px;text-transform:none;letter-spacing:0">
    <input id="pq" type="checkbox" `+pqChecked+` style="width:auto"> Post-quantum encryption (network-wide)
  </label>
  <button type="button" class="primary" onclick="applyPolicy()">Apply security policy…</button>
  <p id="pmsg" class="msg"></p>

  <hr style="border:0;border-top:1px solid var(--line);margin:26px 0">

  <h1>Zero trust</h1>
  <p class="sub">A device gets in only with a certificate, which it gets when you approve it. See which
  devices have one, renew them, let other devices manage the network, and set access rules.</p>
  <p class="sub"><a href="/zero-trust">Certificates and access rules →</a></p>

  <hr style="border:0;border-top:1px solid var(--line);margin:26px 0">

  <h1>Rotate network identity</h1>
  <p class="sub">Rotate the network name and PSK — every approved device receives the change and reconnects. Use this if the network is ever compromised. Devices that are offline or removed will not follow.</p>
  <p class="warn">Changing these briefly disconnects the whole mesh while nodes reconnect under the new identity.</p>

  <label>New network name</label>
  <input id="netname" type="text" spellcheck="false" value="`+html.EscapeString(current)+`">

  <label>New pre-shared key</label>
  <div class="row">
    <input id="psk" type="text" spellcheck="false" placeholder="base64:…">
    <button type="button" class="gen" onclick="genPsk()">Generate</button>
  </div>

  <button type="button" class="primary" onclick="rotate()">Apply rotation…</button>
  <p id="msg" class="msg"></p>

  </section>
  <section role="tabpanel" id="pane-admin" aria-labelledby="tab-admin" hidden>

  <h1>Dashboard login</h1>
  <p class="sub">Change the username/password for THIS node's dashboard (separate from the network admin password).</p>
  <label>Current password</label>
  <input id="accCur" type="password" autocomplete="off">
  <label>New username</label>
  <input id="accUser" type="text" spellcheck="false" autocapitalize="off" value="`+html.EscapeString(currentUsername())+`">
  <label>New password (min 6 characters)</label>
  <input id="accPw" type="password" autocomplete="off">
  <label>Confirm new password</label>
  <input id="accPw2" type="password" autocomplete="off">
  <button type="button" class="primary" onclick="saveAccount()">Change dashboard login</button>
  <p id="amsg" class="msg"></p>

  <hr style="border:0;border-top:1px solid var(--line);margin:26px 0">
  <h1>More settings</h1>
  <p class="sub"><a href="/adminkey">Network admin key &amp; password →</a></p>
  </section>
`, netDiscoveryJS+`
// Tabs: show/hide panes; the open tab is kept in the URL hash.
(function(){
  const tabs=[...document.querySelectorAll('[role=tab]')];
  function show(id, focus){
    tabs.forEach(t=>{
      const on=t.id===id;
      t.setAttribute('aria-selected', on?'true':'false');
      t.tabIndex=on?0:-1;
      document.getElementById(t.getAttribute('aria-controls')).hidden=!on;
      if(on&&focus) t.focus();
    });
    try{ history.replaceState(null,'','#'+id.replace('tab-','')); }catch(e){}
  }
  tabs.forEach((t,i)=>{
    t.addEventListener('click',()=>show(t.id));
    t.addEventListener('keydown',e=>{
      const n=e.key==='ArrowRight'?1:e.key==='ArrowLeft'?-1:0;
      if(n){ show(tabs[(i+n+tabs.length)%tabs.length].id,true); e.preventDefault(); }
    });
  });
  const h=(location.hash||'').slice(1);
  if(h&&document.getElementById('tab-'+h)) show('tab-'+h);
})();
// Tracker list (Discovery & relays tab).
let trkLoaded='';
(async()=>{
  try{
    const r=await fetch('/api/trackers',{headers:{'X-Requested-With':'overlay-admin'}});
    if(!r.ok) return;
    const j=await r.json();
    trkLoaded=(j.trackers||[]).join('\n');
    document.getElementById('trk').value=trkLoaded;
  }catch(e){}
})();
async function saveTrackers(){
  const msg=document.getElementById('tmsg');
  const list=document.getElementById('trk').value.split('\n').map(s=>s.trim()).filter(s=>s);
  if(list.join('\n')===trkLoaded){ msg.textContent=''; return; }
  if(!list.length){ msg.textContent='Tracker list not saved: it can\'t be empty (switch trackers off instead).'; msg.style.color='#e6b400'; return; }
  try{
    const r=await fetch('/api/trackers',{method:'POST',headers:{'Content-Type':'application/json','X-Requested-With':'overlay-admin'},
      body:JSON.stringify({trackers:list})});
    const t=await r.text(); let j={}; try{ j=JSON.parse(t); }catch(e){}
    if(r.ok){ trkLoaded=(j.trackers||list).join('\n'); document.getElementById('trk').value=trkLoaded;
      msg.textContent='Tracker list saved — applies within a minute.'; msg.style.color='#38c172'; }
    else{ msg.textContent='Tracker list: failed: '+t.trim(); msg.style.color='#e6b400'; }
  }catch(e){ msg.textContent='Tracker list: request failed — is the client running?'; msg.style.color='#e6b400'; }
}
// One Save for the whole tab. Rendezvous goes first so a newly entered server
// counts before trackers or the DHT are switched off.
async function saveAllDiscovery(){
  await saveRendezvous();
  await saveDiscovery();
  await saveTrackers();
}
// "This device" — prefill from the client, apply via the same admin-signed
// provision API the per-peer Edit buttons use.
let selfInfo = {pubkey:"", ip:"", name:""};
(async () => {
  try {
    const r = await fetch('/api/info', {headers:{'X-Requested-With':'overlay-admin'}});
    if(!r.ok) return;
    const j = await r.json();
    selfInfo = {pubkey: j.public_key||'', ip: j.overlay_ip||'', name: j.friendly_name||''};
    const n = document.getElementById('selfName');
    if(n && !n.value) n.value = selfInfo.name;
    const ip = document.getElementById('selfIp');
    if(ip) ip.placeholder = selfInfo.ip || 'e.g. 42';
  } catch(e) {}
})();
// Last-known live discovery state from the node (rendezvous-config GET).
let rvState = {};
// Rendezvous discovery — load current config, then save via the client's
// control API. The credential is never echoed back by the server, so the
// password box starts blank and is only sent when the admin types one.
(async () => {
  try {
    const r = await fetch('/api/rendezvous-config', {headers:{'X-Requested-With':'overlay-admin'}});
    if(!r.ok) return;
    const j = await r.json();
    rvState = j;
    const t = document.getElementById('rvServers');
    if(t) t.value = (j.servers||[]).join('\n');
    document.getElementById('rvOn').checked = j.enabled !== false;
    // The node never returns the credential itself: only the username (for
    // username/password) and which kind is saved.
    const isToken = (j.rendezvous_auth_style || '') === 'bearer token';
    document.getElementById('rvKind').value = isToken ? 'token' : 'basic';
    document.getElementById('rvUser').value = j.auth_user || '';
    if(j.auth_set && !isToken) document.getElementById('rvPass').placeholder = '(saved — leave blank to keep it)';
    if(isToken) document.getElementById('rvToken').placeholder = '(saved — leave blank to keep it)';
    rvShowKind();
  } catch(e) {}
  localGate();
  rvTestSelfSync();
})();
/* At least one way to find peers stays on: trackers, the DHT, or a rendezvous
   server that is switched on and has an address. The last one on cannot be
   switched off here (the node refuses it too). A switch an admin-signed
   setting decides is outranked, and says so. */
function localGate(){
  const tr=document.getElementById('dcTrackers'), dht=document.getElementById('dcDht'), rv=document.getElementById('rvOn');
  if(!tr || !dht || !rv) return;
  const url=document.getElementById('rvServers').value.trim()!=='';
  const n=(tr.checked?1:0)+(dht.checked?1:0)+((rv.checked&&url)?1:0);
  tr.disabled = tr.checked && n===1;
  dht.disabled = dht.checked && n===1;
  rv.disabled = rv.checked && url && n===1;
  const as = rvState.admin_set || {};
  const by = ' set by an admin-signed setting, which wins over the one here (change it under Discovery for every node, or in this node\'s sheet on the dashboard).';
  document.getElementById('dcTrackersNote').textContent =
    (tr.checked && n===1) ? 'Trackers are the only way this node can currently find peers — turn on the DHT or a rendezvous server first.'
    : ((rv.checked && url && rvState.rendezvous_working)
        ? 'Your rendezvous server answers, so trackers can be switched off once all your devices use that server. This node\'s address is then no longer published on public trackers; the tracker list is kept.'
        : 'The default way to find peers. Switch it off to stop publishing this node\'s address to public trackers once the DHT or a rendezvous server is doing the job — the tracker list is kept either way.') + (as.trackers_on ? ' This switch is'+by : '');
  document.getElementById('rvNote').textContent =
    (rv.checked && url && n===1) ? 'The rendezvous server is the only way this node can currently find peers — turn on trackers or the DHT first.'
    : (rvState.forced ? 'Note: '+rvState.forced+'.' : (as.rendezvous_on ? 'Switched'+by : ''));
  // How each server behaved when this node last asked it.
  document.getElementById('rvHealth').textContent = (rv.checked ? (rvState.rendezvous_health||[]) : []).map(h =>
    h.server + ': ' + (h.state==='ok' ? 'connected, answered '+(h.seconds_ago<90 ? 'just now' : Math.round(h.seconds_ago/60)+' minutes ago')
      : h.state==='error' ? 'NOT working: '+h.problem : 'not asked yet')).join('\n');
}
function rvShowKind(){
  const tok = document.getElementById('rvKind').value === 'token';
  document.getElementById('rvBasic').style.display = tok ? 'none' : '';
  document.getElementById('rvTokenRow').style.display = tok ? '' : 'none';
}
// "Test rendezvous servers": each address in the box, with the sign-in as
// saving would use it (a blank password or token keeps the saved one, unless
// "Forget the credential" is ticked). The node runs the test.
function rvTestSelf(){
  const forget = document.getElementById('rvClear').checked;
  rvTest(document.getElementById('rvTestBtn'), document.getElementById('rvTestOut'),
    document.getElementById('rvServers').value.split('\n'),
    forget ? {kind:'basic'} : {kind: document.getElementById('rvKind').value,
      user: document.getElementById('rvUser').value, pass: document.getElementById('rvPass').value,
      token: document.getElementById('rvToken').value, use_saved: true});
}
const rvTestSelfSync = rvTestWatch(document.getElementById('rvTestBtn'), document.getElementById('rvTestOut'),
  document.getElementById('rvServers'),
  ['rvKind','rvUser','rvPass','rvToken','rvClear'].map(id => document.getElementById(id)));
async function saveRendezvous(){
  const msg = document.getElementById('rmsg');
  msg.textContent='Saving…'; msg.style.color='';
  const servers = document.getElementById('rvServers').value
    .split('\n').map(s=>s.trim()).filter(s=>s);
  const body = JSON.stringify({
    servers,
    enabled: document.getElementById('rvOn').checked,
    kind: document.getElementById('rvKind').value,
    // A token goes in "user" alone; the node ignores "pass" for a token.
    user: document.getElementById('rvKind').value === 'token'
      ? document.getElementById('rvToken').value.trim()
      : document.getElementById('rvUser').value.trim(),
    pass: document.getElementById('rvKind').value === 'token' ? '' : document.getElementById('rvPass').value,
    clear_auth: document.getElementById('rvClear').checked,
  });
  try {
    const r = await fetch('/api/rendezvous-config', {method:'POST',
      headers:{'Content-Type':'application/json','X-Requested-With':'overlay-admin'}, body});
    const t = await r.text();
    let j = {};
    try { j = JSON.parse(t); } catch(e) {}
    msg.textContent = r.ok
      ? ('Saved and in use now — rendezvous '+(j.rendezvous_active ? 'on ('+(j.rendezvous_servers||[]).join(', ')+', '+j.rendezvous_auth_style+')' : 'off')+'.')
      : ('Failed: '+t.trim());
    msg.style.color = r.ok ? '#38c172' : '#e6b400';
    if(r.ok){
      rvState = j;
      document.getElementById('rvPass').value='';
      document.getElementById('rvToken').value='';
      document.getElementById('rvClear').checked=false;
      localGate();
    }
  } catch(e) {
    msg.textContent='Request failed — is the client running?'; msg.style.color='#e6b400';
  }
}
async function saveSelf(){
  const msg = document.getElementById('smsg');
  const name = document.getElementById('selfName').value.trim();
  let ip = document.getElementById('selfIp').value.trim();
  if(!selfInfo.pubkey){ msg.textContent='The client is not connected yet — try again in a moment.'; msg.style.color='#e6b400'; return; }
  if(!name && !ip){ msg.textContent='Enter a device name or an overlay IP.'; msg.style.color='#e6b400'; return; }
  // A bare last-octet is expanded against this node's current subnet prefix.
  if(ip && !ip.includes('.')){
    const b = (selfInfo.ip||'10.22.55.0').split('/')[0].split('.');
    if(b.length >= 3) ip = b[0]+'.'+b[1]+'.'+b[2]+'.'+ip;
  }
  msg.textContent='';
  const ok = await withAdminPassword({title:'Apply device settings', who:(name||selfInfo.name||'This device')+(ip?' → '+ip:''), ok:'Apply', working:'Applying…'},
    async (password) => {
      try {
        const r = await fetch('/api/provision', {method:'POST',
          headers:{'Content-Type':'application/json','X-Requested-With':'overlay-admin'},
          body: JSON.stringify({pubkey: selfInfo.pubkey, address: ip, name, password})});
        return r.ok ? null : ('Failed: '+(await r.text()).trim());
      } catch(e) { return 'Request failed — is the client running?'; }
    });
  if(ok){ msg.textContent='Applied — the mesh picks it up within seconds.'; msg.style.color='#38c172'; }
}
async function saveAccount(){
  const msg=document.getElementById('amsg');
  const pw=document.getElementById('accPw').value;
  if(pw!==document.getElementById('accPw2').value){
    msg.textContent="The new passwords don't match — type the same password in both boxes.";
    msg.style.color='#e6b400'; return;
  }
  msg.textContent='Saving…'; msg.style.color='';
  const body=new URLSearchParams({current_password:document.getElementById('accCur').value,
    new_username:document.getElementById('accUser').value,new_password:pw,new_password2:pw});
  const r=await fetch('/account',{method:'POST',headers:{'X-Requested-With':'overlay-admin'},body});
  const t=await r.text();
  msg.textContent = r.ok ? t : ('Failed: '+t.trim());
  msg.style.color = r.ok ? '#38c172' : '#e6b400';
  if(r.ok){for(const id of ['accCur','accPw','accPw2'])document.getElementById(id).value='';}
}
async function setIPv6(){
  const msg=document.getElementById('imsg'); msg.textContent='Saving…';
  const on=document.getElementById('ipv6').checked;
  const r=await fetch('/api/set-ipv6',{method:'POST',headers:{'Content-Type':'application/json','X-Requested-With':'overlay-admin'},
    body:JSON.stringify({enabled:on})});
  const t=await r.text();
  msg.textContent = r.ok ? ('IPv6 '+(on?'enabled':'disabled')+' — restart this node to apply.') : ('Failed: '+t);
  msg.style.color = r.ok ? '#38c172' : '#e6b400';
}
// SOCKS5 proxy for THIS node. Goes through the same admin-signed node-config
// record as the per-node sheet, targeting our own key, so there is one code
// path and one audit trail rather than a second local-only endpoint.
async function loadSocks(){
  try{
    const r=await fetch('/api/node-config-get',{headers:{'X-Requested-With':'overlay-admin'}});
    if(!r.ok) return;
    const d=await r.json();
    document.getElementById('skListen').value=d.socks5_listen||'';
    document.getElementById('skUser').value=d.socks5_user||'';
    document.getElementById('skOverlayOnly').checked=!!d.socks5_overlay_only;
    document.getElementById('skPass').placeholder=d.socks5_has_pass?'set — leave blank to keep':'';
  }catch(e){}
}
async function saveSocks(){
  const msg=document.getElementById('skmsg');
  // Signed for THIS node's key. Without the pubkey the record would be the
  // network-wide default and open a proxy on every node.
  if(!selfInfo.pubkey){ msg.textContent='The client is not connected yet — try again in a moment.'; msg.style.color='#e6b400'; return; }
  const listen=document.getElementById('skListen').value.trim();
  const user=document.getElementById('skUser').value.trim();
  const host=listen.replace(/:[0-9]+$/,'');
  const loop=host===''||host==='127.0.0.1'||host==='::1'||host==='[::1]'||host==='localhost';
  // Warn before the round trip: the node refuses this configuration, and a
  // rejection arriving as a generic failure is harder to act on than a
  // sentence naming the reason.
  if(listen && !loop && !user){
    msg.textContent='A proxy on '+host+' needs a username and password — the node will refuse to start it.';
    msg.style.color='#e6b400'; return;
  }
  msg.textContent='';
  const body={pubkey:selfInfo.pubkey, socks5_listen:listen, socks5_user:user,
              socks5_overlay_only:document.getElementById('skOverlayOnly').checked};
  const sp=document.getElementById('skPass').value;
  if(sp!=='') body.socks5_pass=sp;   // blank = leave unchanged
  const ok=await withAdminPassword({title:'Save proxy settings', who:listen?('SOCKS5 proxy on '+listen):'Turn the SOCKS5 proxy off', ok:'Save', working:'Signing…'},
    async (password)=>{
      const r=await fetch('/api/node-config',{method:'POST',
        headers:{'Content-Type':'application/json','X-Requested-With':'overlay-admin'},
        body:JSON.stringify({...body, password})});
      return r.ok?null:('Failed: '+(await r.text()));
    });
  if(ok){
    msg.textContent=listen?('Proxy listening on '+(listen)+'.'):'Proxy disabled.'; msg.style.color='#38c172';
    document.getElementById('skPass').value=''; loadSocks();
  }
}
loadSocks();
// Discovery + relays for THIS node. A LOCAL setting (no admin key, no
// signature) proxied to the client's /api/discovery, which persists it to
// NODE_SETTINGS_FILE. Kept on this page rather than the per-node sheet because
// it is not a network-wide policy — each node decides how it finds peers.
function dcSync(){
  const pr=document.getElementById('dcPublicRelay').checked;
  document.getElementById('dcLimits').style.display = pr ? 'block' : 'none';
}
async function loadDiscovery(){
  try{
    const r=await fetch('/api/discovery',{headers:{'X-Requested-With':'overlay-admin'}});
    if(!r.ok) return;
    const d=await r.json();
    // Report what the node is ACTUALLY doing right now, not what a record
    // claims it should be — that gap is the whole reason for a live panel.
    document.getElementById('dcDht').checked         = !!(d.dht && d.dht.enabled);
    document.getElementById('dcTrackers').checked    = !(d.discovery && d.discovery.trackers_on === false);
    if(d.discovery) rvState = Object.assign({}, rvState, d.discovery);
    document.getElementById('dcUseRelays').checked   = !!(d.relay_client && d.relay_client.enabled);
    document.getElementById('dcPublicRelay').checked = !!(d.public_relay && d.public_relay.enabled);
    dcSync();
    localGate();
    pxRunning = !!(d.dht && d.dht.enabled) && !!(d.public_relay && d.public_relay.enabled);
    pxSync();
  }catch(e){}
}
async function saveDiscovery(){
  const msg=document.getElementById('dcmsg'); msg.textContent='Saving…'; msg.style.color='';
  const body=JSON.stringify({
    dht:               document.getElementById('dcDht').checked,
    trackers_on:       document.getElementById('dcTrackers').checked,
    use_public_relays: document.getElementById('dcUseRelays').checked,
    public_relay:      document.getElementById('dcPublicRelay').checked,
    up_limit:          document.getElementById('dcUp').value.trim(),
    down_limit:        document.getElementById('dcDown').value.trim(),
    quota:             document.getElementById('dcQuota').value.trim(),
  });
  try{
    const r=await fetch('/api/discovery',{method:'POST',
      headers:{'Content-Type':'application/json','X-Requested-With':'overlay-admin'}, body});
    const t=await r.text();
    // The client refuses two things on purpose — a public relay with no limit,
    // and relying on a rendezvous server that doesn't answer — and its message
    // names the fix, so show it rather than a generic failure.
    msg.textContent = r.ok ? 'Saved — restart this node to apply the transport changes.' : ('Failed: '+t.trim());
    msg.style.color = r.ok ? '#38c172' : '#e6b400';
    if(r.ok) loadDiscovery();
  }catch(e){
    msg.textContent='Request failed — is the client running?'; msg.style.color='#e6b400';
  }
}
loadDiscovery();
// Public exit for THIS node: an admin-signed node-config record for our own
// key, like the SOCKS proxy. The public-exit fields are only sent when the box
// is ticked or already was: any of them makes a V2 record, which nodes on an
// older APGO cannot verify.
let pxRunning = false, pxWas = false;
function pxMbps(bps){ return bps>0 ? +((bps*8)/1e6).toFixed(2) : ''; }
function pxGB(b){ return b>0 ? +(b/1e9).toFixed(2) : ''; }
function pxField(id, unit){
  const v=(document.getElementById(id).value||'').trim(); if(v==='') return '';
  const n=parseFloat(v); return (isFinite(n)&&n>0) ? n+unit : '';
}
function pxSync(){
  const box=document.getElementById('pxOn');
  const gate=document.getElementById('pxGate');
  if(!pxRunning && !box.checked){
    box.disabled=true;
    gate.textContent='Turn on the DHT and "Be a public relay for others" on the Discovery & relays tab, save, and restart this node first.';
  } else { box.disabled=false; gate.textContent=''; }
  document.getElementById('pxLimits').style.display = box.checked ? 'block' : 'none';
}
async function loadPublicExit(){
  try{
    const r=await fetch('/api/node-config-get',{headers:{'X-Requested-With':'overlay-admin'}});
    if(!r.ok) return;
    const d=await r.json();
    const live=d.public_exit_live||{};
    const on=!!d.public_exit || !!live.enabled || !!live.waiting;
    pxWas = on || !!d.public_exit_up_bps || !!d.public_exit_down_bps || !!d.public_exit_quota_bytes || !!d.public_exit_max_clients;
    document.getElementById('pxOn').checked=on;
    document.getElementById('pxUp').value=pxMbps(d.public_exit_up_bps);
    document.getElementById('pxDown').value=pxMbps(d.public_exit_down_bps);
    document.getElementById('pxQuota').value=pxGB(d.public_exit_quota_bytes);
    document.getElementById('pxMax').value=d.public_exit_max_clients>0?d.public_exit_max_clients:'';
    const lv=document.getElementById('pxLive');
    lv.textContent = live.error ? ('Not running: '+live.error)
      : live.waiting ? ('Waiting: '+live.waiting+(d.public_exit?'.':'. Save to allow it.'))
      : (live.enabled && live.prerequisite) ? ('Paused: '+live.prerequisite)
      : live.enabled ? ('Running — '+(live.clients||0)+' user(s) connected right now.') : '';
    pxSync();
  }catch(e){}
}
async function savePublicExit(){
  const msg=document.getElementById('pxmsg'); msg.textContent=''; msg.style.color='';
  if(!selfInfo.pubkey){ msg.textContent='The client is not connected yet — try again in a moment.'; msg.style.color='#e6b400'; return; }
  const on=document.getElementById('pxOn').checked;
  if(!on && !pxWas){ msg.textContent='Nothing to change.'; return; }
  const maxRaw=document.getElementById('pxMax').value.trim();
  const max=maxRaw===''?null:Number(maxRaw);
  if(max!==null && !(Number.isInteger(max)&&max>=1&&max<=1024)){
    msg.textContent='Max users must be a whole number from 1 to 1024.'; msg.style.color='#e6b400'; return;
  }
  const body={pubkey:selfInfo.pubkey, public_exit:on,
    public_exit_up:pxField('pxUp','mbit'), public_exit_down:pxField('pxDown','mbit'),
    public_exit_quota:pxField('pxQuota','GB')};
  if(max!==null) body.public_exit_max_clients=max;
  const ok=await withAdminPassword({title: on?'Become a public exit node':'Stop being a public exit node',
      who: on?'Any APGO user will be able to reach the internet through this server\'s IP address.':'Public exit users are disconnected.',
      ok: on?'Turn on':'Turn off', danger:on, working:'Signing…'},
    async (password)=>{
      const r=await fetch('/api/node-config',{method:'POST',
        headers:{'Content-Type':'application/json','X-Requested-With':'overlay-admin'},
        body:JSON.stringify({...body, password})});
      return r.ok?null:('Failed: '+(await r.text()));
    });
  if(ok){ msg.textContent=on?'Public exit node enabled.':'Public exit node disabled.'; msg.style.color='#38c172'; pxWas=true; setTimeout(loadPublicExit, 1500); }
}
loadPublicExit();
function genPsk(){
  const b=new Uint8Array(32); crypto.getRandomValues(b);
  let s=btoa(String.fromCharCode.apply(null,b));
  document.getElementById('psk').value='base64:'+s;
}
async function applyPolicy(){
  const msg=document.getElementById('pmsg'); msg.textContent='';
  const on=document.getElementById('pq').checked;
  const ok=await withAdminPassword({title:'Apply security policy', who:'Post-quantum encryption '+(on?'ON':'OFF')+' for every device on the network.', ok:'Apply', working:'Signing + distributing…'},
    async (password)=>{
      const r=await fetch('/api/policy',{method:'POST',headers:{'Content-Type':'application/json','X-Requested-With':'overlay-admin'},
        body:JSON.stringify({post_quantum:on,password})});
      return r.ok?null:('Failed: '+(await r.text()));
    });
  if(ok){ msg.textContent='Security policy applied network-wide.'; msg.style.color='#38c172'; }
}
async function rotate(){
  const msg=document.getElementById('msg'); msg.textContent='';
  const network_name=document.getElementById('netname').value, psk=document.getElementById('psk').value;
  const ok=await withAdminPassword({title:'Rotate network identity', who:'Every device reconnects under the new name and key. Offline devices will not follow.', ok:'Rotate', danger:true, working:'Signing + distributing…'},
    async (password)=>{
      const r=await fetch('/api/network',{method:'POST',headers:{'Content-Type':'application/json','X-Requested-With':'overlay-admin'},
        body:JSON.stringify({network_name,psk,password})});
      return r.ok?null:('Failed: '+(await r.text()));
    });
  if(ok){ msg.textContent='Rotation sent. Devices will reconnect under the new identity shortly.'; msg.style.color='#38c172'; }
}
`)
}

// --- tracker management --------------------------------------------------

func handleAPITrackers(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		if r.Header.Get("X-Requested-With") != "overlay-admin" {
			http.Error(w, "missing X-Requested-With header", http.StatusBadRequest)
			return
		}
		body, _ := io.ReadAll(io.LimitReader(r.Body, 65536))
		code, resp, err := ctlPost("/api/trackers", body)
		proxyJSON(w, code, resp, err)
		return
	}
	code, resp, err := ctlGet("/api/trackers")
	proxyJSON(w, code, resp, err)
}

func handleTrackersPage(w http.ResponseWriter, r *http.Request) {
	if !authed(r) {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprint(w, trackersPage())
}

func trackersPage() string {
	return pageShell("Trackers", `
  <h1>Torrent trackers</h1>
  <p class="sub">These trackers help nodes discover each other. One tracker per line, separated by one blank line — edit the box to add or remove them. Changes apply within a minute, no restart.</p>
  <textarea id="trk" spellcheck="false" placeholder="udp://tracker.example.org:6969/announce

udp://tracker.opentrackr.org:1337/announce" style="width:100%;height:220px;background:var(--field);color:var(--fg);border:1px solid var(--line);border-radius:10px;padding:11px 12px;font-family:ui-monospace,Menlo,monospace;font-size:13px;outline:none"></textarea>
  <button type="button" class="primary" onclick="saveT()" style="margin-top:14px">Save changes</button>
  <p id="msg" class="msg"></p>
  <p class="sub" style="margin-top:18px"><a href="/network">← Back to Settings</a></p>
`, `
async function load(){
  const r=await fetch('/api/trackers',{headers:{'X-Requested-With':'overlay-admin'}});
  const j=await r.json(); document.getElementById('trk').value=(j.trackers||[]).join('\n\n');
}
async function saveT(){
  const msg=document.getElementById('msg'); msg.textContent='Saving…';
  const list=document.getElementById('trk').value.split('\n').map(s=>s.trim()).filter(s=>s.length>0);
  const r=await fetch('/api/trackers',{method:'POST',headers:{'Content-Type':'application/json','X-Requested-With':'overlay-admin'},
    body:JSON.stringify({trackers:list})});
  const j=await r.json().catch(()=>({}));
  if(r.ok){document.getElementById('trk').value=(j.trackers||list).join('\n\n');msg.textContent='Saved.';msg.style.color='#38c172';}
  else{msg.textContent='Save failed: '+(await r.text().catch(()=>''));msg.style.color='#e6b400';}
}
load();
`)
}

// pageShell wraps body + script in the shared dark-themed page used across the
// admin panel.
func pageShell(title, body, script string) string {
	return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>APGO — ` + html.EscapeString(title) + `</title>
<link rel="icon" type="image/svg+xml" href="/static/logo.svg">
<style>
  :root{--bg:#000;--panel:#0c0c0c;--fg:#fff;--muted:#9aa0a6;--line:#242424;--accent:#fff;--field:#111}
  @media (prefers-color-scheme:light){:root{--bg:#fff;--panel:#f6f6f6;--fg:#0a0a0a;--muted:#5f6368;--line:#e2e2e2;--accent:#000;--field:#fff}}
  *{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 -apple-system,system-ui,sans-serif;display:flex;justify-content:center;padding:28px}
  .card{width:100%;max-width:560px;background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:26px}
  h1{font-size:19px;margin:0 0 4px}p.sub{color:var(--muted);font-size:13px;margin:4px 0 14px}
  p.warn{color:#e6b400;font-size:12px;margin:0 0 16px}
  label{display:block;font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.6px;margin:16px 0 6px}
  input{width:100%;padding:11px 12px;background:var(--field);color:var(--fg);border:1px solid var(--line);border-radius:10px;font-size:15px;outline:none}
  input:focus{border-color:var(--accent)}
  select{width:100%;padding:10px 12px;background:var(--field);color:var(--fg);border:1px solid var(--line);border-radius:10px;font-size:15px;outline:none}
  select:focus{border-color:var(--accent)}
  .row{display:flex;gap:8px}.row input{flex:1}
  button{cursor:pointer;border:0;border-radius:10px;font-size:14px;font-weight:600}
  .gen{padding:0 16px;background:var(--field);color:var(--fg);border:1px solid var(--line)}
  .primary{width:100%;margin-top:22px;padding:12px;background:var(--accent);color:var(--bg)}
  .rvtest{margin-top:12px;padding:9px 16px;background:var(--field);color:var(--fg);border:1px solid var(--line)}
  .rvtest:disabled{opacity:.5;cursor:default}
  .msg{font-size:13px;margin-top:10px;min-height:1em}
  .tlist{margin:6px 0 12px}
  .trow{display:flex;align-items:center;gap:8px;padding:8px 10px;border:1px solid var(--line);border-radius:9px;margin-bottom:6px}
  .turl{flex:1;font-size:13px;word-break:break-all}
  .rm{background:transparent;color:#e06c6c;border:1px solid var(--line);padding:5px 10px}
  /* In-page links (e.g. "More settings") follow the theme foreground (white on
     the dark theme) instead of browser-default blue. */
  a{color:var(--fg)}
  a.back{display:inline-block;margin-top:18px;color:var(--muted);font-size:13px;text-decoration:none;border:1px solid var(--line);padding:9px 16px;border-radius:10px}
  a.backtop{display:inline-block;margin:0 0 16px;color:var(--fg);font-size:13px;font-weight:600;text-decoration:none;border:1px solid var(--line);padding:7px 14px;border-radius:10px}
</style></head><body>
  <div class="card">
    <a class="backtop" href="/">← Back</a>
` + body + `
    <div><a class="back" href="/">← Back to dashboard</a></div>
  </div>
` + adminPasswordDialog + `
<script>
` + rendezvousTestJS + script + `
</script>
</body></html>`
}

// handleAPINodeConfig signs and forwards a per-node runtime config change.
//
// The panel sends HUMAN rate strings ("5mbit", "200GB", "" = unlimited) and
// tri-state booleans (null = leave unchanged). They are parsed to bytes/sec
// HERE, before signing, so the signature covers the number that will actually
// be enforced on the target node -- if the target re-parsed a string, two nodes
// could disagree about what was signed.
func handleAPINodeConfig(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Requested-With") == "" {
		http.Error(w, "missing X-Requested-With header", http.StatusBadRequest)
		return
	}
	var req struct {
		PubKey       string    `json:"pubkey"` // "" = network-wide
		DHT          *bool     `json:"dht"`
		UseRelays    *bool     `json:"use_public_relays"`
		PublicRelay  *bool     `json:"public_relay"`
		ExitNode     *bool     `json:"exit_node"`
		Trackers       *[]string `json:"trackers"`
		TrackersOn     *bool     `json:"trackers_on"`
		Rendezvous     *string   `json:"rendezvous"`
		RendezvousAuth *string   `json:"rendezvous_auth"`
		// Rendezvous on/off (OVLYNODECFG4). Sent only when it changes or the
		// stored record already carries it, so panels that never touch it
		// keep producing records older nodes can verify.
		RendezvousOn *bool `json:"rendezvous_on"`
		Socks5Listen      *string `json:"socks5_listen"`
		Socks5User        *string `json:"socks5_user"`
		Socks5Pass        *string `json:"socks5_pass"`
		Socks5OverlayOnly *bool   `json:"socks5_overlay_only"`
		RelayUp      *string   `json:"relay_up"`
		RelayDown    *string   `json:"relay_down"`
		RelayQuota   *string   `json:"relay_quota"`
		ExitUp       *string   `json:"exit_up"`
		ExitDown     *string   `json:"exit_down"`
		ExitQuota    *string   `json:"exit_quota"`
		// Public exit node (share with any APGO user).
		PublicExit           *bool   `json:"public_exit"`
		PublicExitUp         *string `json:"public_exit_up"`
		PublicExitDown       *string `json:"public_exit_down"`
		PublicExitQuota      *string `json:"public_exit_quota"`
		PublicExitMaxClients *int64  `json:"public_exit_max_clients"`
		// IPv6 transport (applies on the target's next restart). Sent only
		// when the admin changed it, so an Apply does not force every record
		// to the v3 format that older nodes cannot verify.
		IPv6 *bool `json:"ipv6"`
		// RefreshRoutes: true = stamp a one-shot "refresh routes" request.
		RefreshRoutes bool   `json:"refresh_routes"`
		Password     string    `json:"password"`
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 32768))
	if json.Unmarshal(body, &req) != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if !canSignAdmin() {
		http.Error(w, "No admin key exists yet. Create one on the Admin key page.", http.StatusBadRequest)
		return
	}
	if req.Password == "" && passwordNeeded(false) {
		http.Error(w, "admin password required", http.StatusUnauthorized)
		return
	}

	rate := func(p *string) *int64 {
		if p == nil {
			return nil
		}
		v := parseAdminRate(*p)
		return &v
	}
	c := SignedNodeConfig{
		PubKey:       req.PubKey,
		DHT:          req.DHT,
		UseRelays:    req.UseRelays,
		PublicRelay:  req.PublicRelay,
		ExitNode:     req.ExitNode,
		Trackers:       req.Trackers,
		TrackersOn:     req.TrackersOn,
		Rendezvous:     req.Rendezvous,
		RendezvousAuth: req.RendezvousAuth,
		RendezvousOn:   req.RendezvousOn,
		Socks5Listen:      req.Socks5Listen,
		Socks5User:        req.Socks5User,
		Socks5Pass:        req.Socks5Pass,
		Socks5OverlayOnly: req.Socks5OverlayOnly,
		RelayUp:      rate(req.RelayUp),
		RelayDown:    rate(req.RelayDown),
		RelayQuota:   rate(req.RelayQuota),
		ExitUp:       rate(req.ExitUp),
		ExitDown:     rate(req.ExitDown),
		ExitQuota:    rate(req.ExitQuota),
		PublicExit:           req.PublicExit,
		PublicExitUp:         rate(req.PublicExitUp),
		PublicExitDown:       rate(req.PublicExitDown),
		PublicExitQuota:      rate(req.PublicExitQuota),
		PublicExitMaxClients: req.PublicExitMaxClients,
		IPv6:                 req.IPv6,
	}
	if req.RefreshRoutes {
		now := time.Now().Unix()
		c.RefreshRoutes = &now
	}
	// Carry over every field this change leaves unset from the record the
	// node holds for the same target (nodeconfigmerge.go). A client that
	// predates /api/node-config-record answers 404, and the change is signed
	// on its own, as before.
	if code, b, err := ctlGet("/api/node-config-record?pubkey=" + url.QueryEscape(c.PubKey)); err == nil && code == http.StatusOK {
		var prev SignedNodeConfig
		if json.Unmarshal(b, &prev) == nil && prev.PubKey == c.PubKey {
			c = mergeNodeConfig(prev, c)
		}
	}
	if why := discoveryRuleError(c); why != "" {
		http.Error(w, why, http.StatusBadRequest)
		return
	}
	if c.PublicExitMaxClients != nil && (*c.PublicExitMaxClients < 1 || *c.PublicExitMaxClients > 1024) {
		http.Error(w, "public exit: max clients must be between 1 and 1024", http.StatusBadRequest)
		return
	}
	// A public exit is only allowed on a node that already offers public
	// service: DHT on and public relay on. Refuse at signing time when the
	// same record turns either off (the node itself enforces it too).
	if c.PublicExit != nil && *c.PublicExit {
		if (c.DHT != nil && !*c.DHT) || (c.PublicRelay != nil && !*c.PublicRelay) {
			http.Error(w, "a public exit node must also have the DHT and public relay turned on", http.StatusBadRequest)
			return
		}
	}

	// A public relay with a blank budget is allowed: the target applies an
	// automatic one (80% of its own estimated capacity). It needs no particular
	// discovery method: it is listed wherever the node itself looks.

	rec, err := signNodeConfig(req.Password, c)
	if err == errWrongPassword {
		http.Error(w, "incorrect admin password", http.StatusUnauthorized)
		return
	}
	if err != nil {
		http.Error(w, "signing failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	recBytes, _ := json.Marshal(rec)
	code, resp, err := ctlPost("/api/node-config", recBytes)
	if err == nil && code == http.StatusOK {
		ztFollowExit(req.Password, req.PubKey, req.ExitNode) // zero trust: the certificate has to allow it
	}
	proxyJSON(w, code, resp, err)
}

// handleAPINodeConfigGet proxies the read side through to the local client.
func handleAPINodeConfigGet(w http.ResponseWriter, r *http.Request) {
	q := ""
	if pk := r.URL.Query().Get("pubkey"); pk != "" {
		q = "?pubkey=" + url.QueryEscape(pk)
	} else if r.URL.Query().Get("scope") == "network" {
		q = "?scope=network" // the network-wide record, not this node's
	}
	code, resp, err := ctlGet("/api/node-config" + q)
	proxyJSON(w, code, resp, err)
}

// parseAdminRate mirrors client/bandwidth.go parseRate: "5mbit" / "20MB" /
// "200GB" / "" -> bytes per second (or bytes, for a quota). Bit units are
// divided by 8; byte units are taken as-is. "" and "unlimited" mean 0.
func parseAdminRate(s string) int64 {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" || s == "unlimited" || s == "none" || s == "0" {
		return 0
	}
	mult := int64(1)
	bits := false
	switch {
	case strings.HasSuffix(s, "gbit"), strings.HasSuffix(s, "gbps"):
		mult, bits, s = 1e9, true, s[:len(s)-4]
	case strings.HasSuffix(s, "mbit"), strings.HasSuffix(s, "mbps"):
		mult, bits, s = 1e6, true, s[:len(s)-4]
	case strings.HasSuffix(s, "kbit"), strings.HasSuffix(s, "kbps"):
		mult, bits, s = 1e3, true, s[:len(s)-4]
	case strings.HasSuffix(s, "tb"):
		mult, s = 1e12, s[:len(s)-2]
	case strings.HasSuffix(s, "gb"):
		mult, s = 1e9, s[:len(s)-2]
	case strings.HasSuffix(s, "mb"):
		mult, s = 1e6, s[:len(s)-2]
	case strings.HasSuffix(s, "kb"):
		mult, s = 1e3, s[:len(s)-2]
	case strings.HasSuffix(s, "b"):
		s = s[:len(s)-1]
	}
	f, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil || f <= 0 {
		return 0
	}
	v := int64(f * float64(mult))
	if bits {
		v /= 8
	}
	return v
}
