package main

// ztglue.go adapts the shared zero-trust signer (ztsign.go) to the container
// admin panel.

import (
	"encoding/json"
	"net/http"
	"path/filepath"
)

// The container's delegate key sits beside the admin key, readable only by
// its owner, UNENCRYPTED: the container is the always-on admin node that
// renews certificates without anyone present. Protect the volume accordingly.
const delegateKeyEncrypted = false

// ztNewNetworkCertDays: this node renews by itself, at half the time, so it can
// be down for two weeks before the first certificate runs out. A device is
// thrown out with a revocation, which works at once; the lifetime is only for
// what nobody thought of.
const ztNewNetworkCertDays = 30

// ztAlert has nowhere to go but the log, which the caller already wrote.
func ztAlert(string) {}

func ztGetJSON(path string, v any) bool {
	code, body, err := ztCtl(http.MethodGet, path, nil)
	return err == nil && code == http.StatusOK && json.Unmarshal(body, v) == nil
}

func delegateKeyFile() string {
	if testDelegateKeyFile != "" {
		return testDelegateKeyFile
	}
	return filepath.Join(filepath.Dir(adminKeyPath()), "delegate-key.json")
}

// testDelegateKeyFile redirects the delegate key in tests.
var testDelegateKeyFile string

func ztCtl(method, path string, body []byte) (int, []byte, error) {
	if method == http.MethodGet {
		return ctlGet(path)
	}
	return ctlPost(path, body)
}

func ztBackLink() string { return "/network#network" }

// ztKeyLink is the page where the network admin password is created.
func ztKeyLink() string { return "/adminkey" }

// ctlOn calls the control API of the client on sock.
func ctlOn(sock, method, path string, body []byte) (int, []byte, error) {
	if method == http.MethodGet {
		return ctlGetOn(sock, path)
	}
	return ctlPostOn(sock, path, body)
}

func mainCtlSocket() string { return controlSocket }

// registerZT adds the zero-trust page and API, and starts unattended renewal.
func registerZT(mux *http.ServeMux) {
	mux.HandleFunc("/zero-trust", func(w http.ResponseWriter, r *http.Request) {
		if !authed(r) {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		handleZTPage(w, r)
	})
	mux.HandleFunc("/api/zt-admin", requireAuthAPI(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			handleZTStatus(w, r)
			return
		}
		handleZTAction(w, r)
	}))
	startZTRenewer()
}
