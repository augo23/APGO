package main

// features.go adds device approval (admission control), network name/PSK
// rotation, and tracker management to the desktop admin panel — mirroring the
// container admin. All UI is in-page (no browser pop-ups).

import (
	"encoding/json"
	"io"
	"log"
	"strconv"
	"net/url"
	"net/http"
	"strings"
	"time"
)

func handleAdminApprove(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		PubKey   string `json:"pubkey"`
		Action   string `json:"action"`
		Password string `json:"password"`
		Net      string `json:"net"` // "" / "main" or a secondary network id
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 8192))
	if json.Unmarshal(body, &req) != nil || req.PubKey == "" {
		http.Error(w, "device public key required", http.StatusBadRequest)
		return
	}
	if req.Action != "approve" && req.Action != "deny" {
		req.Action = "approve"
	}
	if !canSignAdmin() {
		http.Error(w, "No network admin key exists yet. Create one in Settings.", http.StatusBadRequest)
		return
	}
	other := otherNetwork(req.Net)
	if req.Password == "" && passwordNeeded(other) {
		http.Error(w, "admin password required", http.StatusUnauthorized)
		return
	}
	// Bound to the network it is for (approvalbind.go).
	sock, sockErr := netSocketByID(req.Net)
	if sockErr != nil {
		http.Error(w, sockErr.Error(), http.StatusBadRequest)
		return
	}
	netTag := networkTagOn(sock)
	rec, err := signApprovalBound(req.Password, req.PubKey, req.Action, netTag, other)
	if err == errWrongPassword {
		http.Error(w, "incorrect admin password", http.StatusUnauthorized)
		return
	}
	if err != nil {
		http.Error(w, "signing failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	if pub := adminPublicKeyB64(); pub != "" {
		pushAdminPubKey(pub)
	}
	recBytes, _ := json.Marshal(rec)
	code, resp, err := ctlDoOn(sock, "POST", "/api/approve-signed", recBytes)
	// The key is unlocked now: migrate this network's older, unbound
	// approvals so they can no longer be replayed elsewhere.
	inBackground(func() { resignUnboundApprovals(req.Password, sock, netTag, other) })
	// Zero trust: an approval admits nobody by itself; certify the device too.
	if err == nil && code == http.StatusOK && req.Action == "approve" && other {
		approveOnOther(req.Password, sock, "")
	}
	if err == nil && code == http.StatusOK && req.Action == "approve" && !other {
		if msg := ztCertifyApproved(req.Password, req.PubKey); msg != "" {
			log.Printf("[zt] device %s: %s", req.PubKey, msg)
			resp, _ = json.Marshal(map[string]any{"ok": true, "message": msg})
		}
	}
	writeCtlReply(w, code, resp, err)
}

func handleAdminNetwork(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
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
		http.Error(w, "PSK must start with base64: (use Generate)", http.StatusBadRequest)
		return
	}
	if !adminKeyAvailable() {
		http.Error(w, "No network admin key exists yet. Create one in Settings.", http.StatusBadRequest)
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
	proxyCtl(w, "POST", "/api/network-config-signed", recBytes)
}

func handleAdminPolicy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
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
		http.Error(w, "No network admin key exists yet. Create one in Settings.", http.StatusBadRequest)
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
	if pub := adminPublicKeyB64(); pub != "" {
		pushAdminPubKey(pub)
	}
	recBytes, _ := json.Marshal(rec)
	proxyCtl(w, "POST", "/api/policy-signed", recBytes)
}

// defaultDesktopTrackers mirrors the client's built-in list, used when neither
// the running client nor a stored trackers.txt has anything yet.
func defaultDesktopTrackers() []string {
	return []string{
		"udp://tracker.opentrackr.org:1337/announce",
		"udp://tracker.openbittorrent.com:6969/announce",
		"udp://exodus.desync.com:6969/announce",
		"udp://tracker.torrent.eu.org:451/announce",
		"udp://tracker.leechers-paradise.org:6969/announce",
		"udp://tracker.pomeranian.cc:6969/announce",
	}
}

// readTrackersFile loads the stored trackers.txt (one per line), or nil.
func readTrackersFile() []string {
	b, err := readAppFile(trackersPath())
	if err != nil {
		return nil
	}
	var out []string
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

// writeTrackersFile persists the list to trackers.txt so it survives even when
// the client isn't running, and the client picks it up (TRACKERS_FILE) on start.
// One tracker per line, separated by ONE blank line — the canonical format of
// config/trackers.txt, shared by every platform's tracker editor. (Readers skip
// blank lines, so files in either format parse fine.)
func writeTrackersFile(list []string) error {
	return writeAppFile(trackersPath(), []byte(strings.Join(list, "\n\n")+"\n"), 0o600)
}

// parseTrackerLines reads a tracker box: one per line, blank lines ignored,
// duplicates dropped.
func parseTrackerLines(text string) []string {
	var out []string
	seen := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		if s := strings.TrimSpace(line); s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// currentTrackers is the list the Settings box shows: the running client's,
// else the stored trackers.txt, else the built-in defaults.
func currentTrackers() []string {
	if _, b, err := ctlDo("GET", "/api/trackers", nil); err == nil {
		var m struct {
			Trackers []string `json:"trackers"`
		}
		if json.Unmarshal(b, &m) == nil && len(m.Trackers) > 0 {
			return m.Trackers
		}
	}
	if list := readTrackersFile(); len(list) > 0 {
		return list
	}
	return defaultDesktopTrackers()
}

func handleAdminTrackers(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 65536))
		// Persist to the stored file first so it sticks whether or not the
		// client is currently running, then hand it to the live client too.
		var req struct {
			Trackers []string `json:"trackers"`
		}
		if json.Unmarshal(body, &req) == nil && len(req.Trackers) > 0 {
			_ = writeTrackersFile(req.Trackers)
		}
		_, resp, err := ctlDo("POST", "/api/trackers", body)
		if err != nil {
			// Client not running — the file write above is the source of truth.
			writeJSON(w, map[string]any{"trackers": readTrackersFile()})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(resp)
		return
	}
	// GET: prefer the live client; fall back to the stored file, then defaults,
	// so the box always autopopulates.
	if _, b, err := ctlDo("GET", "/api/trackers", nil); err == nil {
		var m struct {
			Trackers []string `json:"trackers"`
		}
		if json.Unmarshal(b, &m) == nil && len(m.Trackers) > 0 {
			writeJSON(w, map[string]any{"trackers": m.Trackers})
			return
		}
	}
	list := readTrackersFile()
	if len(list) == 0 {
		list = defaultDesktopTrackers()
	}
	writeJSON(w, map[string]any{"trackers": list})
}

func networkPageHTML() string {
	current := ""
	pqChecked := ""
	if _, b, err := ctlDo("GET", "/api/join-info", nil); err == nil {
		var m struct {
			NetworkName string `json:"network_name"`
		}
		if json.Unmarshal(b, &m) == nil {
			current = m.NetworkName
		}
	}
	if _, b, err := ctlDo("GET", "/api/info", nil); err == nil {
		var m struct {
			PostQuantum bool `json:"post_quantum"`
		}
		if json.Unmarshal(b, &m) == nil && m.PostQuantum {
			pqChecked = "checked"
		}
	}
	return featurePageShell("Network settings", `
`+netDiscoveryHTML+`
  <hr style="border:0;border-top:1px solid var(--line);margin:26px 0">
  <h1>Security policy</h1>
  <p class="sub">Toggle the hybrid post-quantum layer (ML-KEM-768) for the WHOLE network with the network admin password. Applies live to every device on every platform — no reconnect. Slightly slower; safe to roll out.</p>
  <label style="display:flex;align-items:center;gap:8px;text-transform:none;letter-spacing:0"><input id="pq" type="checkbox" `+pqChecked+` style="width:auto"> Post-quantum encryption (network-wide)</label>
  <button type="button" class="primary" onclick="applyPolicy()">Apply security policy…</button>
  <p id="pmsg" class="msg"></p>
  <hr style="border:0;border-top:1px solid var(--line);margin:26px 0">
  <h1>Network settings</h1>
  <p class="sub">Rotate the network name and PSK — every approved device receives the change and reconnects. Use this if the network is ever compromised. Offline or removed devices will not follow.</p>
  <p class="warn">Changing these briefly disconnects the whole mesh while nodes reconnect.</p>
  <label>New network name</label>
  <input id="netname" type="text" spellcheck="false" value="`+htmlEsc(current)+`">
  <label>New pre-shared key</label>
  <div class="row"><input id="psk" type="text" spellcheck="false" placeholder="base64:…"><button type="button" class="gen" onclick="genPsk()">Generate</button></div>
  <button type="button" class="primary" onclick="rotate()">Apply rotation…</button>
  <p id="msg" class="msg"></p>
  <p class="sub" style="margin-top:18px"><a href="/settings" style="color:var(--fg)">← Back to Settings</a></p>
`, netDiscoveryJS+`
function genPsk(){const b=new Uint8Array(32);crypto.getRandomValues(b);document.getElementById('psk').value='base64:'+btoa(String.fromCharCode.apply(null,b));}
async function applyPolicy(){
 const msg=document.getElementById('pmsg');msg.textContent='';
 const on=document.getElementById('pq').checked;
 const ok=await withAdminPassword({title:'Apply security policy',who:'Post-quantum encryption '+(on?'ON':'OFF')+' for every device on the network.',ok:'Apply',working:'Signing + distributing…'},
  async(password)=>{const r=await fetch('/api/policy',{method:'POST',headers:{'Content-Type':'application/json','X-Requested-With':'overlay-admin'},body:JSON.stringify({post_quantum:on,password})});
   return r.ok?null:('Failed: '+(await r.text()));});
 if(ok){msg.textContent='Security policy applied network-wide.';msg.style.color='#38c172';}}
async function rotate(){
 const msg=document.getElementById('msg');msg.textContent='';
 const network_name=document.getElementById('netname').value,psk=document.getElementById('psk').value;
 const ok=await withAdminPassword({title:'Rotate network identity',who:'Every device reconnects under the new name and key. Offline devices will not follow.',ok:'Rotate',danger:true,working:'Signing + distributing…'},
  async(password)=>{const r=await fetch('/api/network',{method:'POST',headers:{'Content-Type':'application/json','X-Requested-With':'overlay-admin'},body:JSON.stringify({network_name,psk,password})});
   return r.ok?null:('Failed: '+(await r.text()));});
 if(ok){msg.textContent='Rotation sent. Devices reconnect shortly.';msg.style.color='#38c172';}}
`)
}

func trackersPageHTML() string {
	return featurePageShell("Trackers", `
  <h1>Torrent trackers</h1>
  <p class="sub">These help nodes discover each other. One tracker per line, separated by one blank line — edit the box to add or remove them. Changes apply within a minute, no restart.</p>
  <textarea id="trk" spellcheck="false" placeholder="udp://tracker.example.org:6969/announce" style="width:100%;height:220px;background:var(--field);color:var(--fg);border:1px solid var(--line);border-radius:10px;padding:11px 12px;font-family:ui-monospace,Menlo,monospace;font-size:13px;outline:none"></textarea>
  <button type="button" class="primary" onclick="saveT()" style="margin-top:14px">Save changes</button>
  <p id="msg" class="msg"></p>
  <p class="sub" style="margin-top:18px"><a href="/settings" style="color:var(--fg)">← Back to Settings</a></p>
`, `
async function load(){const r=await fetch('/api/trackers');const j=await r.json();document.getElementById('trk').value=(j.trackers||[]).join('\n\n');}
async function saveT(){const msg=document.getElementById('msg');msg.textContent='Saving…';const list=document.getElementById('trk').value.split('\n').map(s=>s.trim()).filter(s=>s.length>0);const r=await fetch('/api/trackers',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({trackers:list})});const j=await r.json().catch(()=>({}));if(r.ok){document.getElementById('trk').value=(j.trackers||list).join('\n\n');msg.textContent='Saved.';msg.style.color='#38c172';}else{msg.textContent='Save failed';msg.style.color='#e6b400';}}
load();
`)
}

func featurePageShell(title, body, script string) string {
	return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>APGO — ` + htmlEsc(title) + `</title>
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
  .tlist{margin:6px 0 12px}.trow{display:flex;align-items:center;gap:8px;padding:8px 10px;border:1px solid var(--line);border-radius:9px;margin-bottom:6px}
  .turl{flex:1;font-size:13px;word-break:break-all}.rm{background:transparent;color:#e06c6c;border:1px solid var(--line);padding:5px 10px}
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
func handleAdminNodeConfig(w http.ResponseWriter, r *http.Request) {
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
		http.Error(w, "No network admin key exists yet. Create one in Settings.", http.StatusBadRequest)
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
	if code, b, err := ctlDo("GET", "/api/node-config-record?pubkey="+url.QueryEscape(c.PubKey), nil); err == nil && code == http.StatusOK {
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

	// Refuse an unlimited public relay at the point of signing, not only on the
	// target. Catching it here means the admin gets a sentence explaining the
	// problem while the form is still open, rather than a record that every
	// node silently declines to apply.
	// A blank budget is allowed: the target applies an automatic one (80% of
	// its own estimated capacity). Only the DHT dependency is still a hard
	// requirement, because a relay nobody can discover is simply broken.
	if c.PublicRelay != nil && *c.PublicRelay {
		if c.DHT != nil && !*c.DHT {
			http.Error(w, "the public relay advertises itself through the DHT — enable the DHT too, "+
				"or nobody can find this relay", http.StatusBadRequest)
			return
		}
	}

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
	if proxyCtl(w, "POST", "/api/node-config", recBytes) {
		ztFollowExit(req.Password, req.PubKey, req.ExitNode) // zero trust: the certificate has to allow it
	}
}

// handleAPINodeConfigGet proxies the read side through to the local client.
func handleAdminNodeConfigGet(w http.ResponseWriter, r *http.Request) {
	q := ""
	if pk := r.URL.Query().Get("pubkey"); pk != "" {
		q = "?pubkey=" + url.QueryEscape(pk)
	} else if r.URL.Query().Get("scope") == "network" {
		q = "?scope=network" // the network-wide record, not this node's
	}
	proxyCtl(w, "GET", "/api/node-config"+q, nil)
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
