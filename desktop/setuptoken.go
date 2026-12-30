package main

// setuptoken.go protects the panel's first-run "create login" page.
//
// The panel listens on 127.0.0.1, which every account on this computer can
// reach. While no login exists, /setup therefore must not trust whoever asks:
// another local user could create the login first and own the panel. The page
// needs a token that only this app knows. The app hands it to the browser
// through a small redirect page in ~/.apgo that only this user can read, not
// on the browser's command line, which other users can see in `ps`.

import (
	"crypto/subtle"
	"html"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

var (
	setupMu    sync.Mutex // serializes /setup, so only one login can be created
	setupToken = randToken()
)

func setupTokenOK(t string) bool {
	return subtle.ConstantTimeCompare([]byte(t), []byte(setupToken)) == 1
}

func setupRedirectPath() string { return filepath.Join(appDir(), "open-panel.html") }

// openPanel opens a page of the admin panel, going through first-run setup if
// there is no login yet.
func openPanel(path string) {
	if u := panelURL(path); u != "" {
		openBrowser(u)
	}
}

// panelURL is what to open for that page, or "" after saying what is wrong.
func panelURL(path string) string {
	switch {
	case adminAddr == "":
		notify("Admin panel isn't ready yet.")
		return ""
	case credsConfigured():
		return "http://" + adminAddr + path
	case knowsPeers: // the panel sees who asks (peer_linux.go)
		return "http://" + adminAddr + "/setup"
	}
	page, err := writeSetupRedirect()
	if err != nil {
		notify("Could not open the admin panel: " + err.Error())
		return ""
	}
	return page
}

// writeSetupRedirect writes the redirect page and returns its file:// URL.
func writeSetupRedirect() (string, error) {
	target := html.EscapeString("http://" + adminAddr + "/setup?k=" + setupToken)
	body := `<!DOCTYPE html><meta charset="utf-8"><title>APGO</title>` +
		`<meta name="referrer" content="no-referrer">` +
		`<meta http-equiv="refresh" content="0;url=` + target + `">` +
		`<p><a href="` + target + `">Open the APGO admin panel</a></p>`
	p := setupRedirectPath()
	// Remove first: the mode below only applies to a file this creates.
	if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
		return "", err
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		return "", err
	}
	u := filepath.ToSlash(p)
	if !strings.HasPrefix(u, "/") {
		u = "/" + u // C:/Users/... -> file:///C:/Users/...
	}
	return (&url.URL{Scheme: "file", Path: u}).String(), nil
}

// setupBlocked answers a /setup request that did not come from this user.
func setupBlocked(w http.ResponseWriter) {
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write([]byte(authCard("Create dashboard login",
		`<p style="font-size:14px;text-align:center">No login exists yet. To create one, open the admin panel from the APGO icon in the menu bar or system tray, or open APGO from the applications menu.</p>`)))
}
