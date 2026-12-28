package main

// qr.go renders a password-gated "join QR" for the admin dashboard. Scanning it
// with the APGO iOS/Android app joins the network with no typing.
//
// The QR encodes a small JSON payload with the network name, PSK, overlay subnet
// and any rendezvous servers. Because it contains the PSK it is ONLY reachable
// behind the admin login (authed) — it is never exposed unauthenticated.

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"net/http"

	qrcode "github.com/skip2/go-qrcode"
)

// buildJoinPayload fetches the join details from the local client control socket
// and returns the compact JSON that goes into the QR.
func buildJoinPayload() ([]byte, joinPayload, error) {
	code, body, err := ctlGet("/api/join-info")
	if err != nil || code != 200 {
		if err == nil {
			err = fmt.Errorf("client returned HTTP %d", code)
		}
		return nil, joinPayload{}, err
	}
	var src struct {
		NetworkName       string   `json:"network_name"`
		PSK               string   `json:"psk"`
		OverlayCIDR       string   `json:"overlay_cidr"`
		RendezvousServers []string `json:"rendezvous_servers"`
		RendezvousAuth    string   `json:"rendezvous_auth"`
		Trackers          []string `json:"trackers"`
		Cipher            string   `json:"cipher"`
		PostQuantum       *bool    `json:"post_quantum"`
		PQAuth            *bool    `json:"pq_auth"`
		AdminKeyFP        string   `json:"admin_key_fp"`
		ZeroTrust         bool     `json:"zero_trust"`
	}
	if err := json.Unmarshal(body, &src); err != nil {
		return nil, joinPayload{}, err
	}
	jp := joinPayload{
		Kind:              "apgo-join",
		NetworkName:       src.NetworkName,
		PSK:               src.PSK,
		OverlayCIDR:       src.OverlayCIDR,
		RendezvousServers: src.RendezvousServers,
		RendezvousAuth:    src.RendezvousAuth,
		Trackers:          src.Trackers,
		Cipher:            src.Cipher,
		PostQuantum:       src.PostQuantum,
		PQAuth:            src.PQAuth,
		AdminKeyFP:        src.AdminKeyFP,
		ZeroTrust:         src.ZeroTrust && src.AdminKeyFP != "",
	}
	out, err := json.Marshal(jp)
	return out, jp, err
}

func handleQR(w http.ResponseWriter, r *http.Request) {
	if !authed(r) {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")

	// The QR encodes the network PSK — require re-entering the admin username +
	// password before revealing it.
	if r.Method != http.MethodPost {
		fmt.Fprint(w, qrAuthForm(""))
		return
	}
	// Same per-IP backoff as /login: this form checks the same password, so
	// without it a stolen session could guess the password here unthrottled.
	ip := clientIP(r)
	if ok, wait := loginBegin(ip); !ok {
		fmt.Fprint(w, qrAuthForm(fmt.Sprintf("Too many attempts. Try again in %d seconds.", int(wait.Seconds())+1)))
		return
	}
	_ = r.ParseForm()
	if !checkLogin(r.FormValue("username"), r.FormValue("password")) {
		fmt.Fprint(w, qrAuthForm("Incorrect username or password."))
		return
	}
	loginSucceeded(ip)

	payload, jp, err := buildJoinPayload()
	if err != nil || jp.NetworkName == "" || jp.PSK == "" {
		msg := "the overlay node isn't configured yet (no network name / PSK)."
		if err != nil {
			msg = html.EscapeString(err.Error())
		}
		fmt.Fprint(w, qrPage("", "", "", "", msg))
		return
	}

	png, err := qrcode.Encode(string(payload), qrcode.Medium, 512)
	if err != nil {
		fmt.Fprint(w, qrPage("", "", "", "", "could not render the QR code: "+html.EscapeString(err.Error())))
		return
	}
	dataURI := "data:image/png;base64," + base64.StdEncoding.EncodeToString(png)
	fmt.Fprint(w, qrPage(dataURI, html.EscapeString(jp.NetworkName), html.EscapeString(joinSecurityNote(jp)), encodeJoinCode(payload), ""))
}

// qrAuthForm asks for the admin username + password before the QR is shown.
func qrAuthForm(msg string) string {
	banner := ""
	if msg != "" {
		banner = `<p class="msg">` + html.EscapeString(msg) + `</p>`
	}
	return pageShell("Join QR", `
  <h1>Confirm admin credentials</h1>
  <p class="sub">The join QR contains your network's pre-shared key. Re-enter your admin username and password to reveal it.</p>
  <form method="POST" autocomplete="off">
    <label>Username</label>
    <input name="username" type="text" autocomplete="off" spellcheck="false" autofocus>
    <label>Password</label>
    <input name="password" type="password" autocomplete="off">
    <button type="submit" class="primary">Show join QR</button>
    `+banner+`
  </form>
`, ``)
}

func qrPage(dataURI, network, security, code, msg string) string {
	body := ""
	if dataURI != "" {
		body = `<img class="qr" src="` + dataURI + `" alt="Join QR code" width="300" height="300">
    <p class="net">Network: <strong>` + network + `</strong></p>
    <p class="sec">` + security + `</p>
    <p class="warn">Anyone who has this QR or join code has your network key. Treat it like a password.</p>
    <details class="code"><summary>No camera? Use the join code</summary>
      <p class="sub">On a computer: Settings, Network, <b>Join code</b>. On a container: paste it on the setup page, or set it as <code>APGO_JOIN</code>.</p>
      <textarea id="joincode" readonly rows="5" onclick="this.select()">` + code + `</textarea>
      <button type="button" onclick="var t=document.getElementById('joincode'),b=this;t.select();(navigator.clipboard?navigator.clipboard.writeText(t.value):Promise.reject()).catch(function(){document.execCommand('copy')}).then(function(){b.textContent='Copied'})">Copy join code</button>
    </details>`
	} else {
		body = `<p class="msg">` + msg + `</p>`
	}
	return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>APGO — join QR</title>
<link rel="icon" type="image/svg+xml" href="/static/logo.svg">
<style>
  :root{--bg:#000;--panel:#0c0c0c;--fg:#fff;--muted:#9aa0a6;--line:#242424;--accent:#fff}
  @media (prefers-color-scheme:light){:root{--bg:#fff;--panel:#f6f6f6;--fg:#0a0a0a;--muted:#5f6368;--line:#e2e2e2;--accent:#000}}
  *{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 -apple-system,system-ui,sans-serif;display:flex;justify-content:center;padding:28px}
  .card{width:100%;max-width:420px;background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:26px;text-align:center}
  .brand{display:flex;flex-direction:column;align-items:center;gap:10px;margin-bottom:12px}.brand img{width:52px;height:52px;border-radius:13px}
  h1{font-size:18px;margin:0}p.sub{color:var(--muted);font-size:13px;margin:6px 0 16px}
  .qr{background:#fff;border-radius:12px;padding:12px;width:300px;height:300px;image-rendering:pixelated}
  .net{margin:14px 0 4px;font-size:14px}.warn{color:#e6b400;font-size:12px;margin:8px 0 0}
  .msg{color:#e6b400;font-size:14px}.sec{color:var(--muted);font-size:12px;margin:6px 0 0}
  details.code{margin-top:18px;text-align:left;border-top:1px solid var(--line);padding-top:14px}details.code summary{cursor:pointer;font-size:14px;font-weight:600}
  details.code textarea{width:100%;background:var(--bg);color:var(--fg);border:1px solid var(--line);border-radius:10px;padding:10px;font:12px/1.4 ui-monospace,Menlo,monospace;word-break:break-all}
  details.code button{width:100%;margin-top:8px;padding:10px;border:0;border-radius:10px;background:var(--accent);color:var(--bg);font-weight:600;cursor:pointer}
  a.back{display:inline-block;margin-top:18px;color:var(--muted);font-size:13px;text-decoration:none;border:1px solid var(--line);padding:9px 16px;border-radius:10px}
</style></head><body>
  <div class="card">
    <div class="brand"><img src="/static/logo.svg" alt="APGO"><h1>Join this network</h1></div>
    <p class="sub">In the APGO app, tap <strong>Scan QR</strong> and point it here.</p>
    ` + body + `
    <div><a class="back" href="/">← Back to dashboard</a></div>
  </div>
</body></html>`
}

// joinSecurityNote says what a device that scans the QR will do about the
// admin key and zero trust, so the admin can see it before handing it out.
func joinSecurityNote(jp joinPayload) string {
	fp := jp.AdminKeyFP
	if len(fp) > 23 {
		fp = fp[:23] + "\u2026"
	}
	switch {
	case jp.ZeroTrust:
		return "Zero trust: on. A device that scans this pins the admin key (" + fp +
			") and requires zero trust from its first connection. It is admitted once an admin approves it, which also certifies it."
	case jp.AdminKeyFP != "":
		return "Admin key pinned (" + fp + "). Zero trust is off on this network; devices that join switch to it on their own when the network does."
	default:
		return "This network has no admin key yet. Create it first (Admin key page): devices that join before then trust no admin until someone confirms the key on each of them."
	}
}
