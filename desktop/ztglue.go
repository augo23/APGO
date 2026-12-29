package main

// ztglue.go adapts the shared zero-trust signer (ztsign.go) to the desktop app.

import (
	"encoding/json"
	"net/http"
	"path/filepath"
)

// A desktop's delegate key is ENCRYPTED with a passphrase chosen for this
// device: ~/.apgo is readable by any program running as the user, and a
// desktop is not always on, so there is no unattended renewal to serve.
const delegateKeyEncrypted = true

// ztNewNetworkCertDays: long, because renewing takes a person with the password
// (ztdefault.go).
const ztNewNetworkCertDays = 90

func ztAlert(msg string) { notify(msg) }

func ztGetJSON(path string, v any) bool {
	code, body, err := ztCtl(http.MethodGet, path, nil)
	return err == nil && code == http.StatusOK && json.Unmarshal(body, v) == nil
}

func delegateKeyFile() string {
	if testDelegateKeyFile != "" {
		return testDelegateKeyFile
	}
	return filepath.Join(appDir(), "delegate-key.json")
}

// testDelegateKeyFile redirects the delegate key in tests.
var testDelegateKeyFile string

func ztCtl(method, path string, body []byte) (int, []byte, error) { return ctlDo(method, path, body) }

func ztBackLink() string { return "/settings#network" }

// ztKeyLink is the page where the network admin password is created.
func ztKeyLink() string { return "/settings#admin" }

// ctlOn calls the control API of the client on sock.
func ctlOn(sock, method, path string, body []byte) (int, []byte, error) {
	return ctlDoOn(sock, method, path, body)
}

func mainCtlSocket() string { return controlSocket() }

// registerZT adds the zero-trust page and API.
func registerZT(mux *http.ServeMux) {
	mux.HandleFunc("/zero-trust", requirePage(handleZTPage))
	mux.HandleFunc("/api/zt-admin", apiAuth(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			handleZTStatus(w, r)
			return
		}
		handleZTAction(w, r)
	}))
	startZTRenewer() // only warns here: the desktop's key is encrypted
}
