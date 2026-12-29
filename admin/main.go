// overlay-admin is a small, standalone web dashboard for an APGO node. It runs
// in its own container, reads the client's logs and live session list, and can
// revoke (kick) a connected peer. It talks to the client over a unix-domain
// socket on a shared volume — it never opens a network connection to the
// client. Access to the dashboard itself is gated by a username/password
// supplied through the compose environment.
package main

import (
	"context"
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

//go:embed static
var staticFS embed.FS

var (
	adminUser     = env("ADMIN_USER", "admin")
	adminPass     = os.Getenv("ADMIN_PASSWORD")
	listenAddr    = env("ADMIN_LISTEN", ":8088")
	controlSocket = env("CONTROL_SOCKET", "/shared/control.sock")
	logFile       = env("LOG_FILE", "/shared/overlay-client.log")
	tlsCert       = os.Getenv("ADMIN_TLS_CERT")
	tlsKey        = os.Getenv("ADMIN_TLS_KEY")
)

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	// One-time setup: `overlay-admin genkey` creates the password-encrypted
	// admin signing key and prints the public key to distribute to nodes.
	if len(os.Args) > 1 && os.Args[1] == "genkey" {
		runGenKey()
		return
	}
	// `overlay-admin joincode` prints the join code for adding a machine.
	if len(os.Args) > 1 && os.Args[1] == "joincode" {
		runJoinCode()
		return
	}
	// `apgo ...` (a link to this program): the command line, cli.go.
	if isCLI(os.Args) {
		os.Exit(runCLI(panelCLI(), os.Args[1:]))
	}

	loadLoginThrottle() // restore brute-force backoff state across restarts
	if mustSetup() {
		setupCode = newSetupCode()
		log.Println("============================================================")
		log.Println("[admin] No dashboard login is configured yet.")
		log.Printf("[admin]   Open the dashboard (port %s) to create your", listenAddr)
		log.Println("[admin]   username and password. It asks for this setup code:")
		log.Printf("[admin]       %s", setupCode)
		log.Println("============================================================")
	}

	mux := panelMux()
	startZTRenewer()

	// If we hold the admin key locally, distribute the encrypted blob to our
	// client so it (and every node) can trust + store it.
	if adminKeyConfigured() {
		go func() {
			if akf, err := loadAdminKeyFile(); err == nil {
				distributeSealedKey(akf)
			}
		}()
	}

	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           securityHeaders(crossOriginGuard(mux)),
		ReadHeaderTimeout: 10 * time.Second,
	}

	// WAIT FOR THE ADDRESS TO EXIST.
	//
	// ADMIN_LISTEN is normally pinned to the node's OVERLAY address so the
	// dashboard is published on the overlay and nowhere else. That address
	// only exists once the overlay client has created and configured its TUN
	// — and in a multi-container pod both start at the same instant, so this
	// process routinely gets here first and bind() fails with EADDRNOTAVAIL.
	//
	// Exiting would be wrong: the container restarts, races again, and can
	// crash-loop indefinitely while the cause ("the interface isn't up yet")
	// looks like a configuration error. Retry instead — the interface appears
	// within a second or two of the client starting, and the wait is bounded
	// so a genuinely bad address is still reported clearly.
	ln, err := listenWhenAddressAppears(listenAddr, 3*time.Minute)
	if err != nil {
		log.Fatalf("[admin] cannot listen on %s: %v", listenAddr, err)
	}

	if tlsCert != "" && tlsKey != "" {
		log.Printf("overlay-admin listening on %s (https)", listenAddr)
		log.Fatal(srv.ServeTLS(ln, tlsCert, tlsKey))
	}
	log.Printf("overlay-admin listening on %s (http) — put it behind TLS or an SSH tunnel for real use", listenAddr)
	log.Fatal(srv.Serve(ln))
}

// panelMux is the dashboard: its pages and the API behind their buttons. The
// command line uses the same API (cliglue.go).
func panelMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/login", handleLogin)
	mux.HandleFunc("/setup", handleSetup)
	mux.HandleFunc("/logout", handleLogout)
	mux.HandleFunc("/static/", handleStatic)                   // public assets (logo) for the login page
	mux.HandleFunc("/static/rvtest.js", serveRendezvousTestJS) // rendezvous "Test" button (rvtestui.go)
	mux.HandleFunc("/favicon.ico", handleFavicon)
	mux.HandleFunc("/api/info", requireAuthAPI(handleAPIInfo))
	mux.HandleFunc("/api/config", requireAuthAPI(handleAPIConfig))
	mux.HandleFunc("/api/sessions", requireAuthAPI(handleAPISessions))
	mux.HandleFunc("/api/retry-direct", requireAuthAPI(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("X-Requested-With") != "overlay-admin" {
			http.Error(w, "POST with X-Requested-With required", http.StatusBadRequest)
			return
		}
		body, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
		code, resp, err := ctlPost("/api/retry-direct", body)
		if err != nil {
			http.Error(w, "client not reachable", http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_, _ = w.Write(resp)
	}))
	mux.HandleFunc("/api/revocations", requireAuthAPI(handleAPIRevocations))
	mux.HandleFunc("/api/revoke", requireAuthAPI(handleAPIRevoke))
	mux.HandleFunc("/api/provision", requireAuthAPI(handleAPIProvision))
	mux.HandleFunc("/api/logs", requireAuthAPI(handleAPILogs))
	mux.HandleFunc("/account", handleAccount)
	mux.HandleFunc("/adminkey", handleAdminKey)
	mux.HandleFunc("/qr", handleQR)
	mux.HandleFunc("/network", handleNetworkPage)
	mux.HandleFunc("/trackers", handleTrackersPage)
	mux.HandleFunc("/api/approve", requireAuthAPI(handleAPIApprove))
	mux.HandleFunc("/api/network", requireAuthAPI(handleAPINetwork))
	mux.HandleFunc("/api/set-ipv6", requireAuthAPI(handleAPISetIPv6))
	mux.HandleFunc("/api/rendezvous-config", requireAuthAPI(handleAPIRendezvousConfig))
	mux.HandleFunc("/api/rendezvous-test", requireAuthAPI(handleAPIRendezvousTest))
	mux.HandleFunc("/api/discovery", requireAuthAPI(handleAPIDiscovery))
	mux.HandleFunc("/api/trackers", requireAuthAPI(handleAPITrackers))
	mux.HandleFunc("/api/policy", requireAuthAPI(handleAPIPolicy))
	// Per-node runtime config: DHT, relay participation, public-relay and
	// exit-node duty, and the bandwidth budget for each.
	mux.HandleFunc("/api/node-config", requireAuthAPI(handleAPINodeConfig))
	mux.HandleFunc("/api/node-config-get", requireAuthAPI(handleAPINodeConfigGet))
	mux.HandleFunc("/api/discovery-network", requireAuthAPI(handleDiscoveryNetwork))
	mux.HandleFunc("/api/networks", requireAuthAPI(handleAPINetworks))
	mux.HandleFunc("/api/network-add", requireAuthAPI(handleAPINetworkAdd))
	mux.HandleFunc("/api/network-remove", requireAuthAPI(handleAPINetworkRemove))
	mux.HandleFunc("/api/network-set", requireAuthAPI(handleAPINetworkSet))
	mux.HandleFunc("/api/network-profile", requireAuthAPI(handleAPINetworkProfile))
	mux.HandleFunc("/api/netshares", requireAuthAPI(handleAPINetShares))
	mux.HandleFunc("/api/net-sessions", requireAuthAPI(handleAPINetSessions))
	mux.HandleFunc("/api/share", requireAuthAPI(handleAPIShare))
	mux.HandleFunc("/network-setup", handleNetworkSetup)
	registerZT(mux)
	mux.HandleFunc("/", handleIndex)
	return mux
}

// listenWhenAddressAppears binds addr, retrying while the failure is "that
// address is not on this host yet" (the overlay interface is still coming up).
// Any other error — a port already in use, a malformed address — is returned
// immediately, because retrying those only hides the real problem.
func listenWhenAddressAppears(addr string, budget time.Duration) (net.Listener, error) {
	deadline := time.Now().Add(budget)
	warned := false
	for {
		ln, err := net.Listen("tcp", addr)
		if err == nil {
			return ln, nil
		}
		if !errors.Is(err, syscall.EADDRNOTAVAIL) || time.Now().After(deadline) {
			return nil, err
		}
		if !warned {
			log.Printf("[admin] %s is not on this host yet (the overlay interface is still coming up) — "+
				"waiting up to %v for it", addr, budget)
			warned = true
		}
		time.Sleep(time.Second)
	}
}

// --- sessions (login cookie -> expiry) -----------------------------------

type sessionStore struct {
	mu sync.Mutex
	m  map[string]time.Time
}

var sessions = &sessionStore{m: map[string]time.Time{}}

const sessionTTL = 8 * time.Hour

func (s *sessionStore) create() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	tok := hex.EncodeToString(b)
	s.mu.Lock()
	s.m[tok] = time.Now().Add(sessionTTL)
	s.mu.Unlock()
	return tok
}

func (s *sessionStore) valid(tok string) bool {
	if tok == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	exp, ok := s.m[tok]
	if !ok {
		return false
	}
	if time.Now().After(exp) {
		delete(s.m, tok)
		return false
	}
	return true
}

func (s *sessionStore) destroy(tok string) {
	s.mu.Lock()
	delete(s.m, tok)
	s.mu.Unlock()
}

func authed(r *http.Request) bool {
	c, err := r.Cookie("sid")
	if err != nil {
		return false
	}
	return sessions.valid(c.Value)
}

// --- client control-socket proxy -----------------------------------------

func ctlClient() *http.Client {
	return &http.Client{
		Timeout: 6 * time.Second,
		Transport: &http.Transport{
			// The client is made per call, so a kept-alive connection could never
			// be reused and stayed open on both ends for good.
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", controlSocket)
			},
		},
	}
}

func ctlGet(path string) (int, []byte, error) {
	resp, err := ctlClient().Get("http://unix" + path)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return resp.StatusCode, b, nil
}

func ctlPost(path string, body []byte) (int, []byte, error) {
	resp, err := ctlClient().Post("http://unix"+path, "application/json", strings.NewReader(string(body)))
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, b, nil
}

// --- middleware & pages ---------------------------------------------------

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

// crossOriginGuard refuses state-changing requests (anything but GET, HEAD and
// OPTIONS) that a browser marks as coming from another origin, using
// Sec-Fetch-Site or, from older browsers, Origin against Host. The SameSite
// cookie already keeps other sites out; this also covers same-site origins
// (another port or subdomain of the same host) and every POST handler,
// including the HTML forms that never had an X-Requested-With check.
// Non-browser clients send neither header and pass unchanged.
func crossOriginGuard(next http.Handler) http.Handler {
	return http.NewCrossOriginProtection().Handler(next)
}

func requireAuthAPI(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if mustSetup() {
		// First run with no compose credentials: create the login before
		// anything else (no temporary password to dig out of the logs).
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	if !authed(r) {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if clientNeedsSetup() {
		// The overlay node has no network config yet — configure it from the web.
		http.Redirect(w, r, "/network-setup", http.StatusSeeOther)
		return
	}
	serveEmbedded(w, "static/index.html", "text/html; charset=utf-8")
}

// clientNeedsSetup reports whether the overlay client is unconfigured (waiting
// for its network name + PSK).
func clientNeedsSetup() bool {
	code, body, err := ctlGet("/api/info")
	if err != nil || code != 200 {
		return false
	}
	var m struct {
		NeedsSetup bool `json:"needs_setup"`
	}
	return json.Unmarshal(body, &m) == nil && m.NeedsSetup
}

// handleNetworkSetup shows a first-run network setup form (parity with the macOS
// app's settings window) and posts it to the client's setup API.
func handleNetworkSetup(w http.ResponseWriter, r *http.Request) {
	if !authed(r) {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if !clientNeedsSetup() {
		http.Redirect(w, r, "/", http.StatusSeeOther) // it has a network already
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if r.Method == http.MethodPost {
		_ = r.ParseForm()
		// All in one request: the client saves it and exits, so there is no
		// second chance to hand it anything.
		servers := []string{}
		for _, v := range strings.Split(r.FormValue("rendezvous"), ",") {
			if v = strings.TrimSpace(v); v != "" {
				servers = append(servers, v)
			}
		}
		rvAuth := strings.TrimSpace(r.FormValue("rendezvous_user"))
		if p := strings.TrimSpace(r.FormValue("rendezvous_pass")); p != "" {
			rvAuth += ":" + p
		}
		setup := map[string]any{
			"overlay_cidr":  strings.TrimSpace(r.FormValue("overlay_cidr")),
			"friendly_name": strings.TrimSpace(r.FormValue("friendly_name")),
			"address":       strings.TrimSpace(r.FormValue("address")),
			"post_quantum":  true,

			"rendezvous_servers": servers,
			"rendezvous_auth":    rvAuth,
		}
		fail := func(msg string) { fmt.Fprint(w, networkSetupPage("Setup failed: "+msg)) }
		next, what := "/", "Returning to the dashboard…"
		var created newNetwork
		action := r.FormValue("net_action")
		switch action {
		case "create":
			// The admin key first, so that the node is closed from its first
			// packet (securestart.go).
			var err error
			created, err = createNetwork(r.FormValue("new_network_name"), r.FormValue("new_admin_password"), r.FormValue("new_admin_password_confirm"))
			if err != nil {
				fail(err.Error())
				return
			}
			setup["network_name"], setup["psk"] = created.Name, created.PSK
			setup["admin_key_fp"], setup["zero_trust"] = created.adminFP(), true
			what = "It lets nobody in until you approve them. It is ready in about a minute; then add devices with <b>Join QR</b> on the dashboard."
		case "join":
			code := strings.TrimSpace(r.FormValue("join_code"))
			if code == "" {
				fail("paste the join code, or choose another way to get a network")
				return
			}
			setup["join_code"] = code
			what = "Now approve this node on a panel that manages the network."
		case "manual":
			fp := strings.TrimSpace(r.FormValue("admin_key_fp"))
			setup["network_name"], setup["psk"] = strings.TrimSpace(r.FormValue("network_name")), strings.TrimSpace(r.FormValue("psk"))
			setup["admin_key_fp"] = fp
			if fmt.Sprint(setup["psk"]) == "" {
				fail("enter the network's key. To make a new network, choose Create a new network")
				return
			}
			if fp == "" {
				// Which admin to trust is a person's decision, on that page.
				next, what = "/adminkey", "Next: the network's admin key…"
			}
		default:
			fail("choose how this node gets its network")
			return
		}
		if err := setUpNode(setup); err != nil {
			if action == "create" {
				created.discard()
			}
			fail(err.Error())
			return
		}
		if action == "create" {
			created.finishWhenConnected(r.FormValue("new_admin_password"))
		}
		// The client saves the settings and restarts; move on shortly.
		fmt.Fprint(w, `<!DOCTYPE html><meta charset="utf-8"><meta http-equiv="refresh" content="8;url=`+next+`">
<body style="background:#000;color:#fff;font:15px/1.6 system-ui;display:flex;height:100vh;margin:0;align-items:center;justify-content:center;text-align:center">
<div style="max-width:440px;padding:20px"><h2>Network configured ✓</h2><p>The node is restarting to apply it. `+what+`</p></div></body>`)
		return
	}
	fmt.Fprint(w, networkSetupPage(""))
}

// setUpNode gives a node without a network its settings. It saves them and
// restarts.
func setUpNode(setup map[string]any) error {
	payload, _ := json.Marshal(setup)
	code, body, err := ctlPost("/api/setup", payload)
	if err != nil {
		return errors.New("the client isn't reachable")
	}
	if code != http.StatusOK {
		return errors.New(strings.TrimSpace(string(body)))
	}
	return nil
}

func networkSetupPage(msg string) string {
	banner := ""
	if msg != "" {
		banner = `<p class="msg">` + html.EscapeString(msg) + `</p>`
	}
	return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>APGO — network setup</title>
<link rel="icon" type="image/svg+xml" href="/static/logo.svg">
<style>
  :root{--bg:#000;--panel:#0c0c0c;--fg:#fff;--muted:#9aa0a6;--line:#242424;--accent:#fff;--field:#111}
  @media (prefers-color-scheme:light){:root{--bg:#fff;--panel:#f6f6f6;--fg:#0a0a0a;--muted:#5f6368;--line:#e2e2e2;--accent:#000;--field:#fff}}
  *{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 -apple-system,system-ui,sans-serif;display:flex;justify-content:center;padding:28px}
  form{width:100%;max-width:460px;background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:26px}
  .brand{display:flex;flex-direction:column;align-items:center;gap:10px;margin-bottom:6px}.brand img{width:52px;height:52px;border-radius:13px}
  h1{font-size:18px;margin:0;text-align:center}p.sub{color:var(--muted);font-size:13px;text-align:center;margin:6px 0 4px}
  label{display:block;font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.6px;margin:16px 0 6px}
  input{width:100%;padding:11px 12px;background:var(--field);color:var(--fg);border:1px solid var(--line);border-radius:10px;font-size:15px;outline:none}
  input:focus{border-color:var(--accent)}.hint{color:var(--muted);font-size:12px;margin-top:6px}
  button{width:100%;margin-top:22px;padding:12px;border:0;border-radius:10px;background:var(--accent);color:var(--bg);font-size:15px;font-weight:600;cursor:pointer}
  .msg{color:#e6b400;font-size:13px;text-align:center;margin-top:10px}
  h2{font-size:15px;margin:22px 0 0;padding-top:16px;border-top:1px solid var(--line)}
  textarea{width:100%;padding:10px 12px;background:var(--field);color:var(--fg);border:1px solid var(--line);border-radius:10px;font:12px/1.4 ui-monospace,Menlo,monospace;word-break:break-all}
  label.way{display:flex;gap:10px;align-items:flex-start;text-transform:none;letter-spacing:0;font-size:15px;color:var(--fg);cursor:pointer}label.way input{width:auto;margin-top:5px}label.way small{color:var(--muted)}
</style></head><body>
<form method="POST" autocomplete="off">` + banner + `
  <div class="brand"><img src="/static/logo.svg" alt="APGO"><h1>Set up this node</h1></div>
  <label class="way"><input type="radio" name="net_action" value="create" checked> <span>Create a new network<br><small>This is the first device. It lets nobody in until you approve them.</small></span></label>
  <label class="way"><input type="radio" name="net_action" value="join"> <span>Join a network with a code<br><small>From <b>Join QR</b> on a device that is already in it.</small></span></label>
  <label class="way"><input type="radio" name="net_action" value="manual"> <span>Join a network by hand<br><small>With its name and key.</small></span></label>

  <div data-net="create">
    <label for="new_network_name">Network name</label>
    <input id="new_network_name" name="new_network_name" type="text" spellcheck="false" autocapitalize="off" placeholder="e.g. blue-heron-42" title="Pick a name nobody else is likely to use: your devices find each other by it.">
    <label for="new_admin_password">Network admin password (min 12 characters)</label>
    <input id="new_admin_password" name="new_admin_password" type="password" autocomplete="new-password">
    <label for="new_admin_password_confirm">Confirm the network admin password</label>
    <input id="new_admin_password_confirm" name="new_admin_password_confirm" type="password" autocomplete="new-password">
    <div class="hint">You need it to approve, change and remove devices. It cannot be recovered, and it is not your dashboard login. The network key is generated for you; other devices get everything they need from the join QR.</div>
  </div>

  <div data-net="join">
    <label for="join_code">Join code</label>
    <textarea id="join_code" name="join_code" rows="4" spellcheck="false" autocapitalize="off" placeholder="apgo-join:…"></textarea>
    <div class="hint">It brings every setting, including which admin key to trust.</div>
  </div>

  <div data-net="manual">
    <label for="network_name">Network name</label>
    <input id="network_name" name="network_name" type="text" spellcheck="false" autocapitalize="off">
    <label for="psk">Pre-shared key</label>
    <input id="psk" name="psk" type="password" spellcheck="false" autocapitalize="off" autocomplete="off" placeholder="base64:…">
    <div class="hint">The key your other devices use.</div>
    <label for="admin_key_fp">Admin key fingerprint (recommended)</label>
    <input id="admin_key_fp" name="admin_key_fp" type="text" spellcheck="false" autocapitalize="off" placeholder="sha256:… (Admin key page of another panel)">
    <div class="hint">This node then trusts that admin and no other. Without it you confirm the admin key on the next page.</div>
  </div>

  <div data-net="create manual">
  <label for="overlay_cidr">Overlay subnet (CIDR)</label>
  <input id="overlay_cidr" name="overlay_cidr" type="text" value="10.22.55.0/24" spellcheck="false">

  <label for="address">Overlay IP for THIS node (optional)</label>
  <input id="address" name="address" type="text" spellcheck="false" placeholder="blank = auto-assign, or e.g. 10.22.55.5/24">
  <div class="hint">Blank is recommended. Other devices give a manual address to the first device that uses it; assign it from the admin panel to make it permanent.</div>

  </div>

  <label for="friendly_name">Device name (optional)</label>
  <input id="friendly_name" name="friendly_name" type="text" spellcheck="false">

  <div data-net="create manual">
  <label for="rendezvous">Rendezvous server URL (optional)</label>
  <input id="rendezvous" name="rendezvous" type="text" spellcheck="false" autocapitalize="off" placeholder="https://rv.example.com">
  <div class="hint">HTTP(S) discovery for networks that block BitTorrent. Leave blank to use trackers. You can add or change this later in Settings.</div>

  <label for="rendezvous_user">Rendezvous username or token (optional)</label>
  <input id="rendezvous_user" name="rendezvous_user" type="text" spellcheck="false" autocapitalize="off">
  <label for="rendezvous_pass">Rendezvous password</label>
  <input id="rendezvous_pass" name="rendezvous_pass" type="password" placeholder="blank if using a token">
  <div class="hint">Only if the server requires a credential: username <b>and</b> password (HTTP Basic), or just a token in the box above (Bearer). Both are carried in the Join QR for phones.</div>
  <button type="button" id="rvTestBtn" onclick="setupRvTest()" style="margin-top:12px;padding:9px 16px;background:var(--field);color:var(--fg);border:1px solid var(--line);font-weight:600">Test rendezvous server</button>
  <div id="rvTestOut" aria-live="polite"></div>
  <style>#rvTestBtn:disabled{opacity:.5;cursor:default}</style>
  <script>` + rendezvousTestJS + `
  function setupRvTest(){
    rvTest(document.getElementById('rvTestBtn'), document.getElementById('rvTestOut'),
      document.getElementById('rendezvous').value.split(','),
      {user: document.getElementById('rendezvous_user').value, pass: document.getElementById('rendezvous_pass').value});
  }
  rvTestWatch(document.getElementById('rvTestBtn'), document.getElementById('rvTestOut'),
    document.getElementById('rendezvous'), [document.getElementById('rendezvous_user'), document.getElementById('rendezvous_pass')]);
  var ways=[].slice.call(document.querySelectorAll('input[name=net_action]'));
  function way(){
    var v=ways.filter(function(w){ return w.checked; })[0].value;
    [].forEach.call(document.querySelectorAll('[data-net]'), function(d){ d.style.display = d.getAttribute('data-net').split(' ').indexOf(v)>=0 ? '' : 'none'; });
    document.getElementById('go').textContent = v==='create' ? 'Create network' : 'Join network';
  }
  ways.forEach(function(w){ w.addEventListener('change', way); });
  way();
  </script>
  </div>

  <button type="submit" id="go">Save &amp; connect</button>
</form></body></html>`
}

func handleLogin(w http.ResponseWriter, r *http.Request) {
	// No login exists yet — nothing to sign in with; create one instead.
	if mustSetup() {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	switch r.Method {
	case http.MethodGet:
		if authed(r) {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		serveEmbedded(w, "static/login.html", "text/html; charset=utf-8")
	case http.MethodPost:
		// Per-IP brute-force backoff: after a few failures a source must wait.
		ip := clientIP(r)
		if ok, wait := loginBegin(ip); !ok {
			w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
			http.Redirect(w, r, "/login?e=2", http.StatusSeeOther)
			return
		}
		_ = r.ParseForm()
		u := r.FormValue("username")
		p := r.FormValue("password")
		if !checkLogin(u, p) {
			http.Redirect(w, r, "/login?e=1", http.StatusSeeOther)
			return
		}
		loginSucceeded(ip)
		http.SetCookie(w, &http.Cookie{
			Name:     "sid",
			Value:    sessions.create(),
			Path:     "/",
			HttpOnly: true,
			SameSite: http.SameSiteStrictMode,
			Secure:   tlsCert != "",
			MaxAge:   int(sessionTTL.Seconds()),
		})
		http.Redirect(w, r, "/", http.StatusSeeOther)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// handleSetup is the one-time create-account page, shown only while no login
// exists (blank compose credentials and no saved credentials file).
func handleSetup(w http.ResponseWriter, r *http.Request) {
	// First-run: no saved credentials and no compose ADMIN_PASSWORD — the
	// setup page is reachable WITHOUT auth so the operator can create the
	// login on first visit (there is no password to sign in with yet). It
	// takes the one-time code from this panel's log instead (setupcode.go).
	// The moment credentials exist, this page is gone for good.
	// Read the body before taking the lock: a slow sender must not hold it.
	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
	_ = r.ParseForm()
	setupMu.Lock()
	defer setupMu.Unlock()
	if !mustSetup() {
		if !authed(r) {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if r.Method == http.MethodPost {
		_ = r.ParseForm()
		ip := clientIP(r)
		if ok, wait := loginBegin(ip); !ok {
			fmt.Fprint(w, setupPage(fmt.Sprintf("Too many attempts. Try again in %d seconds.", int(wait.Seconds())+1)))
			return
		}
		if !setupCodeOK(r.FormValue("code")) {
			fmt.Fprint(w, setupPage("That setup code is not right. Use the one from this panel's latest start."))
			return
		}
		loginSucceeded(ip)
		u := strings.TrimSpace(r.FormValue("username"))
		p := r.FormValue("password")
		if u == "" || len(p) < 6 {
			fmt.Fprint(w, setupPage("Enter a username and a password of at least 6 characters."))
			return
		}
		if p != r.FormValue("password2") {
			fmt.Fprint(w, setupPage("The passwords don't match — type the same password in both boxes."))
			return
		}
		nc, err := newCreds(u, p)
		if err == nil {
			err = saveCreds(nc)
		}
		if err != nil {
			fmt.Fprint(w, setupPage("Could not save: "+err.Error()))
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name: "sid", Value: sessions.create(), Path: "/", HttpOnly: true,
			SameSite: http.SameSiteStrictMode, Secure: tlsCert != "", MaxAge: int(sessionTTL.Seconds()),
		})
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	fmt.Fprint(w, setupPage(""))
}

func setupPage(msg string) string {
	banner := ""
	if msg != "" {
		banner = `<p class="msg">` + html.EscapeString(msg) + `</p>`
	}
	return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>APGO — create login</title><link rel="icon" type="image/svg+xml" href="/static/logo.svg">
<style>
  :root{--bg:#000;--panel:#0c0c0c;--fg:#fff;--muted:#9aa0a6;--line:#242424;--accent:#fff;--field:#111}
  @media (prefers-color-scheme:light){:root{--bg:#fff;--panel:#f6f6f6;--fg:#0a0a0a;--muted:#5f6368;--line:#e2e2e2;--accent:#000;--field:#fff}}
  *{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 -apple-system,system-ui,sans-serif;display:flex;justify-content:center;padding:28px}
  form{width:100%;max-width:400px;background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:26px}
  .brand{display:flex;flex-direction:column;align-items:center;gap:10px;margin-bottom:10px}.brand img{width:52px;height:52px;border-radius:13px}
  h1{font-size:18px;margin:0;text-align:center}label{display:block;font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.6px;margin:14px 0 6px}
  input{width:100%;padding:11px 12px;background:var(--field);color:var(--fg);border:1px solid var(--line);border-radius:10px;font-size:15px;outline:none}
  input:focus{border-color:var(--accent)}button{width:100%;margin-top:20px;padding:12px;border:0;border-radius:10px;background:var(--accent);color:var(--bg);font-size:15px;font-weight:600;cursor:pointer}
  .sub{color:var(--muted);font-size:13px;text-align:center;margin:0 0 6px}.msg{color:#e6b400;font-size:13px;text-align:center}
</style></head><body>
<form method="POST" autocomplete="off">
  <div class="brand"><img src="/static/logo.svg" alt="APGO"><h1>Create dashboard login</h1></div>
  <p class="sub">First-time setup: choose the username and password for this dashboard.</p>
  <label>Setup code</label><input name="code" autofocus spellcheck="false" autocapitalize="characters" placeholder="XXXX-XXXX-XXXX">
  <p class="sub" style="margin-top:6px">Printed in this panel's log when it started, for example <code>docker logs apgo-admin</code>.</p>
  <label>Username</label><input name="username" value="` + html.EscapeString(adminUser) + `" spellcheck="false" autocapitalize="off">
  <label>Password</label><input name="password" type="password">
  <label>Confirm password</label><input name="password2" type="password">
  <button type="submit">Create</button>` + banner + `
</form></body></html>`
}

// handleAdminKey lets an authenticated operator create the network admin
// signing key from the web UI (if none exists yet) and shows the public key.
// The key is then auto-seeded to all peers.
func handleAdminKey(w http.ResponseWriter, r *http.Request) {
	if !authed(r) {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if r.Method == http.MethodPost {
		_ = r.ParseForm()
		// Confirm the admin key peers offer (adminoffers.go).
		if fp := r.FormValue("trust_fp"); fp != "" {
			if err := confirmAdminOffer(fp); err != nil {
				fmt.Fprint(w, adminKeyPage(err.Error()))
				return
			}
			fmt.Fprint(w, adminKeyPage("This node now trusts the network's admin key. If the network admits devices by approval, approve this node on an admin's panel next."))
			return
		}
		// Binding a key and changing its password both check the admin key
		// password. Same backoff as /login, or a stolen session could guess
		// that password here as fast as the KDF allows.
		ip := clientIP(r)
		checksPassword := r.FormValue("bind_password") != "" || r.FormValue("new_password") != "" || adminKeyAvailable()
		if checksPassword {
			if ok, wait := loginBegin(ip); !ok {
				fmt.Fprint(w, adminKeyPage(fmt.Sprintf("Too many attempts. Try again in %d seconds.", int(wait.Seconds())+1)))
				return
			}
		}
		// Bind another network's key file to this network (adminkeybind.go).
		if bp := r.FormValue("bind_password"); bp != "" {
			if err := bindForeignAdminKey(bp); err != nil {
				fmt.Fprint(w, adminKeyPage(err.Error()))
				return
			}
			loginSucceeded(ip)
			fmt.Fprint(w, adminKeyPage("Admin key bound to this network and distributed to every node."))
			return
		}
		// Change password if a usable signing key is present; otherwise create one.
		if r.FormValue("new_password") != "" || adminKeyAvailable() {
			if r.FormValue("new_password") != r.FormValue("confirm_password") {
				fmt.Fprint(w, adminKeyPage("The new passwords don't match — type the same password in both boxes."))
				return
			}
			if err := changeAdminPassword(r.FormValue("current_password"), r.FormValue("new_password")); err != nil {
				fmt.Fprint(w, adminKeyPage(err.Error()))
				return
			}
			loginSucceeded(ip)
			fmt.Fprint(w, adminKeyPage("Network admin password changed — the re-encrypted key is being distributed to every node."))
			return
		}
		if r.FormValue("password") != r.FormValue("confirm_password") {
			fmt.Fprint(w, adminKeyPage("The passwords don't match — type the same password in both boxes."))
			return
		}
		if _, err := genAdminKey(r.FormValue("password")); err != nil {
			fmt.Fprint(w, adminKeyPage(err.Error()))
			return
		}
		msg := "Admin key created. "
		if r.FormValue("zero_trust") == "on" {
			msg += newNetworkZTMessage(r.FormValue("password"))
		} else {
			msg += "Zero trust is off, as you chose: any device with the network key can connect. The encrypted admin key is being distributed to every node."
		}
		fmt.Fprint(w, adminKeyPage(msg))
		return
	}
	fmt.Fprint(w, adminKeyPage(""))
}

func adminKeyPage(msg string) string {
	banner := ""
	if msg != "" {
		banner = `<p class="msg">` + html.EscapeString(msg) + `</p>`
	}
	inner, offers := "", ""
	if akf, ok := currentAdminKeyFile(); ok && akf.PublicKey != "" {
		inner = `<p class="sub">The network admin key is set up and distributed (encrypted) to every node, so you can sign from any node with the network admin password. Its public key:</p>
  <textarea readonly onclick="this.select()">ADMIN_PUBLIC_KEY=` + html.EscapeString(akf.PublicKey) + `</textarea>
  <p class="sub" style="margin-top:12px">Its fingerprint. Devices that join with the join QR pin it automatically; on nodes configured by hand, set it as <code>ADMIN_KEY_FP</code> (or <code>admin_key_fp</code> in the config) so they refuse any other admin key a peer offers:</p>
  <textarea readonly onclick="this.select()" style="height:48px">ADMIN_KEY_FP=` + html.EscapeString(adminKeyFingerprintB64(akf.PublicKey)) + `</textarea>
  <p class="sub" style="margin-top:18px">Change the network admin password (re-encrypts and re-distributes the key):</p>
  <label>Current network admin password</label><input name="current_password" type="password">
  <label>New network admin password (min 12 characters)</label><input name="new_password" type="password">
  <label>Confirm new network admin password</label><input name="confirm_password" type="password">
  <button type="submit">Change network admin password</button>`
	} else {
		note := ""
		offers = adminOffersHTML(adminKeyOffers())
		if networkHasAdminKey() {
			// A public key is trusted but the encrypted signing key isn't here.
			note = `<p class="msg">This node trusts an admin key but the encrypted signing key hasn't reached it. If the network already has one, it should sync within a few keepalive cycles once connected. If this is a fresh network (or a leftover key from a previous one), create a new key below — it will replace the trusted one.</p>`
		}
		if foreignAdminKeyFile() {
			// adminkeybind.go: a key file from a different network is here.
			note += `<p class="msg">The admin key file on this machine belongs to a different network, so it is not used here. Creating a key below moves it aside (it is kept). To use it on this network instead, enter its password:</p>
  <label>Password of the existing admin key</label><input name="bind_password" type="password">
  <button type="submit">Use the existing key on this network</button>`
		}
		if offers != "" {
			inner = `<h2 style="font-size:16px;margin:26px 0 6px;padding-top:18px;border-top:1px solid var(--line)">Or create a new one</h2>
  <p class="msg" style="text-align:left">Only if you are sure this network has no admin yet. A second admin key splits the network.</p>`
		}
		inner += `<p class="sub">No network admin key here yet. Create one to enable signed, network-wide revocations, approvals, and IP/name changes — the encrypted key is distributed to every node so you can manage from anywhere with the <b>network admin password</b>. This is separate from your dashboard login.</p>
  <label>Set the network admin password (min 12 characters)</label><input name="password" type="password" autofocus>
  <label>Confirm the network admin password</label><input name="confirm_password" type="password">
  <label style="display:flex;gap:8px;align-items:flex-start"><input type="checkbox" name="zero_trust" checked style="width:auto;margin-top:4px"> <span>Zero trust (recommended)</span></label>
  <p class="sub">A device gets in only after you approve it, not just because it knows the network key. Signing stays on this machine: other nodes get no copy of the admin key, so back up this one, and certify other admin devices on the Zero trust page. Public exit nodes are switched off.</p>
  <button type="submit">Create network admin key</button>` + note
	}
	return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>APGO — admin key</title><link rel="icon" type="image/svg+xml" href="/static/logo.svg">
<style>
  :root{--bg:#000;--panel:#0c0c0c;--fg:#fff;--muted:#9aa0a6;--line:#242424;--accent:#fff;--field:#111}
  @media (prefers-color-scheme:light){:root{--bg:#fff;--panel:#f6f6f6;--fg:#0a0a0a;--muted:#5f6368;--line:#e2e2e2;--accent:#000;--field:#fff}}
  *{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 -apple-system,system-ui,sans-serif;display:flex;justify-content:center;padding:28px}
  .card{width:100%;max-width:460px;background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:26px}
  .brand{display:flex;flex-direction:column;align-items:center;gap:10px;margin-bottom:8px}.brand img{width:52px;height:52px;border-radius:13px}
  h1{font-size:18px;margin:0;text-align:center}label{display:block;font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.6px;margin:14px 0 6px}
  input{width:100%;padding:11px 12px;background:var(--field);color:var(--fg);border:1px solid var(--line);border-radius:10px;font-size:15px;outline:none}
  textarea{width:100%;height:70px;background:var(--field);color:var(--fg);border:1px solid var(--line);border-radius:10px;padding:10px;font-family:ui-monospace,Menlo,monospace}
  input:focus{border-color:var(--accent)}button{width:100%;margin-top:18px;padding:12px;border:0;border-radius:10px;background:var(--accent);color:var(--bg);font-size:15px;font-weight:600;cursor:pointer}
  .sub{color:var(--muted);font-size:13px}.msg{color:#e6b400;font-size:13px;text-align:center}a{color:var(--muted)}
 a.backtop{display:inline-block;margin:0 0 14px;color:var(--fg);font-size:13px;font-weight:600;text-decoration:none;border:1px solid var(--line);padding:7px 14px;border-radius:10px}
</style></head><body>
<div class="card">
  <a class="backtop" href="/">← Back</a>
  <div class="brand"><img src="/static/logo.svg" alt="APGO"><h1>Admin key</h1></div>
  ` + banner + offers + `<form method="POST" autocomplete="off">` + inner + `</form>
  <p style="margin-top:14px;text-align:center"><a href="/">← Back to dashboard</a></p>
</div></body></html>`
}

func handleAccount(w http.ResponseWriter, r *http.Request) {
	if !authed(r) {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if r.Method == http.MethodPost {
		_ = r.ParseForm()
		// AJAX callers (the inline Dashboard-login section on /network) get
		// plain-text responses instead of a full HTML page.
		ajax := r.Header.Get("X-Requested-With") == "overlay-admin"
		fail := func(msg string) {
			if ajax {
				http.Error(w, msg, http.StatusBadRequest)
			} else {
				fmt.Fprint(w, accountPage(msg))
			}
		}
		cur := r.FormValue("current_password")
		nu := strings.TrimSpace(r.FormValue("new_username"))
		np := r.FormValue("new_password")
		if nu == "" || len(np) < 6 {
			fail("Username is required and the new password must be at least 6 characters.")
			return
		}
		// Password typed twice — a typo'd dashboard password is a lockout.
		if np != r.FormValue("new_password2") {
			fail("The new passwords don't match — type the same password in both boxes.")
			return
		}
		// Same backoff as /login: a stolen session must not be able to
		// guess the password here unthrottled.
		ip := clientIP(r)
		if ok, wait := loginBegin(ip); !ok {
			fail(fmt.Sprintf("Too many attempts. Try again in %d seconds.", int(wait.Seconds())+1))
			return
		}
		if !verifyCurrentPassword(cur) {
			fail("Current password is incorrect.")
			return
		}
		loginSucceeded(ip)
		nc, err := newCreds(nu, np)
		if err == nil {
			err = saveCreds(nc)
		}
		if err != nil {
			fail("Could not save: " + err.Error())
			return
		}
		if ajax {
			fmt.Fprint(w, "Saved. Sign out and back in with the new credentials.")
		} else {
			fmt.Fprint(w, accountPage("Saved. Sign out and back in with the new credentials."))
		}
		return
	}
	fmt.Fprint(w, accountPage(""))
}

func accountPage(msg string) string {
	banner := ""
	if msg != "" {
		banner = `<p class="msg">` + html.EscapeString(msg) + `</p>`
	}
	return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>APGO — account</title><link rel="icon" type="image/svg+xml" href="/static/logo.svg">
<style>
  :root{--bg:#000;--panel:#0c0c0c;--fg:#fff;--muted:#9aa0a6;--line:#242424;--accent:#fff;--field:#111}
  @media (prefers-color-scheme:light){:root{--bg:#fff;--panel:#f6f6f6;--fg:#0a0a0a;--muted:#5f6368;--line:#e2e2e2;--accent:#000;--field:#fff}}
  *{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 -apple-system,system-ui,sans-serif;display:flex;justify-content:center;padding:28px}
  form{width:100%;max-width:400px;background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:26px}
  h1{font-size:18px;margin:0 0 16px}label{display:block;font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.6px;margin:14px 0 6px}
  input{width:100%;padding:11px 12px;background:var(--field);color:var(--fg);border:1px solid var(--line);border-radius:10px;font-size:15px;outline:none}
  input:focus{border-color:var(--accent)}button{width:100%;margin-top:20px;padding:12px;border:0;border-radius:10px;background:var(--accent);color:var(--bg);font-size:15px;font-weight:600;cursor:pointer}
  .msg{color:#e6b400;font-size:13px}a{color:var(--muted)}
</style></head><body>
<form method="POST" autocomplete="off">
  <h1>Change dashboard login</h1>` + banner + `
  <label>Current password</label><input name="current_password" type="password" autofocus>
  <label>New username</label><input name="new_username" value="` + html.EscapeString(currentUsername()) + `" spellcheck="false" autocapitalize="off">
  <label>New password</label><input name="new_password" type="password">
  <label>Confirm new password</label><input name="new_password2" type="password">
  <button type="submit">Save</button>
  <p style="margin-top:14px"><a href="/">← Back to dashboard</a></p>
</form></body></html>`
}

func handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("sid"); err == nil {
		sessions.destroy(c.Value)
	}
	http.SetCookie(w, &http.Cookie{Name: "sid", Value: "", Path: "/", MaxAge: -1})
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func handleStatic(w http.ResponseWriter, r *http.Request) {
	// Only the logo is public (the login page needs it before auth).
	if strings.TrimPrefix(r.URL.Path, "/static/") == "logo.svg" {
		serveEmbedded(w, "static/logo.svg", "image/svg+xml")
		return
	}
	http.NotFound(w, r)
}

func handleFavicon(w http.ResponseWriter, r *http.Request) {
	serveEmbedded(w, "static/logo.svg", "image/svg+xml")
}

func serveEmbedded(w http.ResponseWriter, name, ctype string) {
	b, err := staticFS.ReadFile(name)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", ctype)
	_, _ = w.Write(b)
}

// --- API ------------------------------------------------------------------

func handleAPIInfo(w http.ResponseWriter, r *http.Request) {
	code, body, err := ctlGet("/api/info")
	proxyJSON(w, code, body, err)
}

func handleAPISessions(w http.ResponseWriter, r *http.Request) {
	code, body, err := ctlGet("/api/sessions")
	proxyJSON(w, code, body, err)
}

func handleAPIConfig(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"admin_configured": adminKeyAvailable()})
}

func handleAPIRevocations(w http.ResponseWriter, r *http.Request) {
	code, body, err := ctlGet("/api/revocations")
	proxyJSON(w, code, body, err)
}

// pushAdminPubKey tells our client the admin public key so it seeds it to peers.
// Retries because the client control socket may not be up yet at startup.
func pushAdminPubKey() {
	akf, err := loadAdminKeyFile()
	if err != nil || akf.PublicKey == "" {
		return
	}
	body, _ := json.Marshal(map[string]string{"pubkey": akf.PublicKey})
	for i := 0; i < 15; i++ {
		if code, _, err := ctlPost("/api/set-admin-pubkey", body); err == nil && code == http.StatusOK {
			return
		}
		time.Sleep(2 * time.Second)
	}
}

// handleAPIRevoke signs a revoke/restore record with the admin key (gated by
// the operator's password) and hands it to the client to verify, apply, and
// propagate. If no admin key has been set up yet it falls back to an unsigned,
// local-only kick so the button still does something during initial setup.
func handleAPIRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	if r.Header.Get("X-Requested-With") != "overlay-admin" {
		http.Error(w, "missing X-Requested-With header", http.StatusBadRequest)
		return
	}
	var req struct {
		Remote   string `json:"remote"`
		PubKey   string `json:"pubkey"`
		Password string `json:"password"`
		Action   string `json:"action"`
		Local    bool   `json:"local"`
		Net      string `json:"net"` // "" / "main" or a secondary network id
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 8192))
	if json.Unmarshal(body, &req) != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	sock, sockErr := netSocketByID(req.Net)
	if sockErr != nil {
		http.Error(w, sockErr.Error(), http.StatusBadRequest)
		return
	}

	// Accept of a LOCAL (unsigned) revocation — no signing or password needed.
	if req.Action == "restore" && req.Local {
		if req.PubKey == "" {
			http.Error(w, "peer public key required", http.StatusBadRequest)
			return
		}
		b, _ := json.Marshal(map[string]string{"pubkey": req.PubKey})
		code, resp, err := ctlPostOn(sock, "/api/local-restore", b)
		proxyJSON(w, code, resp, err)
		return
	}

	if canSignAdmin() {
		if req.PubKey == "" {
			http.Error(w, "peer public key required", http.StatusBadRequest)
			return
		}
		other := otherNetwork(req.Net)
		if req.Password == "" && passwordNeeded(other) {
			http.Error(w, "admin password required", http.StatusUnauthorized)
			return
		}
		action := "revoke"
		if req.Action == "restore" {
			action = "restore"
		}
		rec, err := signRevocation(req.Password, req.PubKey, action, other)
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
		code, resp, err := ctlPostOn(sock, "/api/revoke-signed", recBytes)
		proxyJSON(w, code, resp, err)
		return
	}

	// No admin key yet — fall back to an unsigned local kick.
	if req.Remote == "" {
		http.Error(w, "admin key not configured; run `overlay-admin genkey` to enable network-wide revocation", http.StatusBadRequest)
		return
	}
	b, _ := json.Marshal(map[string]string{"remote": req.Remote})
	code, resp, err := ctlPostOn(sock, "/api/revoke", b)
	proxyJSON(w, code, resp, err)
}

// handleAPIProvision signs an overlay-address / friendly-name assignment for a
// target node (gated by the operator's password) and hands it to the client to
// verify, apply, and gossip across the mesh. Requires an admin key.
func handleAPIProvision(w http.ResponseWriter, r *http.Request) {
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
		Address  string `json:"address"`
		Name     string `json:"name"`
		Password string `json:"password"`
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 8192))
	if json.Unmarshal(body, &req) != nil || req.PubKey == "" {
		http.Error(w, "bad request (peer public key required)", http.StatusBadRequest)
		return
	}
	if !canSignAdmin() {
		http.Error(w, "No admin key exists on this network yet. Create one on the Admin key page.", http.StatusBadRequest)
		return
	}
	if req.Password == "" && passwordNeeded(false) {
		http.Error(w, "admin password required", http.StatusUnauthorized)
		return
	}
	if req.Address == "" && req.Name == "" {
		http.Error(w, "nothing to change (provide an address, a name, or both)", http.StatusBadRequest)
		return
	}
	if why := ztRefuseAddress(req.PubKey, req.Address); why != "" {
		http.Error(w, why, http.StatusConflict)
		return
	}
	rec, err := signProvision(req.Password, req.PubKey, strings.TrimSpace(req.Address), strings.TrimSpace(req.Name))
	if err == errWrongPassword {
		http.Error(w, "incorrect admin password", http.StatusUnauthorized)
		return
	}
	if err != nil {
		http.Error(w, "signing failed: "+err.Error(), http.StatusInternalServerError)
		return
	}
	// Make sure the client trusts + holds the admin key so it can verify the
	// signed provision (harmless if it already does).
	if akf, ok := currentAdminKeyFile(); ok {
		distributeSealedKey(akf)
	}
	recBytes, _ := json.Marshal(rec)
	code, resp, err := ctlPost("/api/provision-signed", recBytes)
	if err == nil && code == http.StatusOK {
		ztFollowProvision(req.Password, req.PubKey, req.Address, req.Name)
	}
	proxyJSON(w, code, resp, err)
}

func handleAPILogs(w http.ResponseWriter, r *http.Request) {
	tail := 200
	if v := r.URL.Query().Get("tail"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 2000 {
			tail = n
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"lines": tailFile(logFile, 512<<10, tail)})
}

func proxyJSON(w http.ResponseWriter, code int, body []byte, err error) {
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`{"error":"client control socket unavailable"}`))
		return
	}
	if code == 0 {
		code = http.StatusOK
	}
	w.WriteHeader(code)
	_, _ = w.Write(body)
}

// tailFile returns up to maxLines of the last maxBytes of a file, dropping a
// possibly-partial first line when the file was truncated to the byte window.
func tailFile(path string, maxBytes int64, maxLines int) []string {
	f, err := os.Open(path)
	if err != nil {
		return []string{}
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return []string{}
	}
	start := int64(0)
	if st.Size() > maxBytes {
		start = st.Size() - maxBytes
	}
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return []string{}
	}
	data, _ := io.ReadAll(f)
	text := strings.TrimRight(string(data), "\n")
	if text == "" {
		return []string{}
	}
	lines := strings.Split(text, "\n")
	if start > 0 && len(lines) > 0 {
		lines = lines[1:]
	}
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}
	return lines
}
