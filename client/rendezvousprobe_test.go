package main

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// fakeRendezvous mimics rendezvous/main.go: /api/auth-check and
// /api/rendezvous behind a Basic/Bearer check. legacy drops /api/auth-check.
func fakeRendezvous(t *testing.T, user, pass, token string, legacy bool) *httptest.Server {
	t.Helper()
	open := user == "" && token == ""
	authed := func(r *http.Request) bool {
		if open {
			return true
		}
		if u, p, ok := r.BasicAuth(); ok {
			return user != "" && u == user && p == pass
		}
		return token != "" && r.Header.Get("Authorization") == "Bearer "+token
	}
	guard := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !authed(r) {
				w.Header().Set("WWW-Authenticate", `Bearer realm="apgo-rendezvous", charset="UTF-8"`)
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			next(w, r)
		}
	}
	mux := http.NewServeMux()
	if !legacy {
		mux.HandleFunc("/api/auth-check", guard(func(w http.ResponseWriter, r *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "auth_required": !open})
		}))
	}
	mux.HandleFunc("/api/rendezvous", guard(func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Network, Endpoint string }
		if json.NewDecoder(r.Body).Decode(&req) != nil || req.Network == "" || req.Endpoint != "" {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"peers": []string{}})
	}))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestProbeRendezvous(t *testing.T) {
	basic := fakeRendezvous(t, "alice", "pw1", "", false)
	bearer := fakeRendezvous(t, "", "", "tok", false)
	open := fakeRendezvous(t, "", "", "", false)
	legacy := fakeRendezvous(t, "alice", "pw1", "", true)
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html>hello</html>"))
	}))
	defer other.Close()
	proxyAuth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("WWW-Authenticate", `Basic realm="proxy"`)
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer proxyAuth.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://rv.example.com"+r.URL.Path, http.StatusMovedPermanently)
	}))
	defer redirect.Close()
	// A port with nothing listening on it.
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	closed := "http://" + ln.Addr().String()
	ln.Close()

	cases := []struct {
		name, server, cred string
		level              string
		contains           string
	}{
		{"basic ok", basic.URL, "alice:pw1", "ok", "accepted the sign-in"},
		{"trailing slash", basic.URL + "/", "alice:pw1", "ok", "accepted"},
		{"basic wrong password", basic.URL, "alice:nope", "error", "rejected this sign-in"},
		{"basic missing", basic.URL, "", "error", "requires a sign-in"},
		{"bearer ok", bearer.URL, "tok", "ok", "accepted"},
		{"bearer wrong", bearer.URL, "other", "error", "rejected"},
		{"open server", open.URL, "", "ok", "open"},
		{"open server with credential", open.URL, "alice:pw1", "ok", "isn't used"},
		{"legacy server ok", legacy.URL, "alice:pw1", "ok", "older version"},
		{"legacy server wrong", legacy.URL, "alice:x", "error", "rejected"},
		{"not a rendezvous server", other.URL, "", "error", "isn't an APGO rendezvous server"},
		{"wrong path", basic.URL + "/rv", "alice:pw1", "error", "HTTP 404"},
		{"proxy login", proxyAuth.URL, "alice:pw1", "error", "proxy"},
		{"redirect to https", redirect.URL, "", "error", "https://"},
		{"connection refused", closed, "", "error", "onnect"},
		{"https to a plain-HTTP server", strings.Replace(basic.URL, "http://", "https://", 1), "alice:pw1", "error", "use http://"},
		{"blank", "  ", "", "error", "Enter the server's address"},
		{"no scheme", "rv.example.com", "", "error", "https://"},
		{"credentials in URL", "https://a:b@rv.example.com", "", "error", "sign-in boxes"},
		{"query", "https://rv.example.com/?x=1", "", "error", "query"},
		{"link-local", "http://169.254.169.254", "", "error", "won't contact"},
	}
	for _, c := range cases {
		got := probeRendezvous(c.server, c.cred)
		if got.Level != c.level || !strings.Contains(got.Message, c.contains) || got.OK != (c.level == "ok") {
			t.Errorf("%s: got %+v, want level %q containing %q", c.name, got, c.level, c.contains)
		}
	}
}

func TestRendezvousTestCredential(t *testing.T) {
	cases := []struct {
		name                    string
		kind, user, pass, token string
		useSaved                bool
		saved                   string
		want                    string
		wantErr                 bool
	}{
		{name: "basic typed", kind: "basic", user: "alice", pass: "pw", want: "alice:pw"},
		{name: "basic blank, no saved", kind: "basic", want: ""},
		{name: "basic blank keeps saved", kind: "basic", useSaved: true, saved: "alice:pw", want: "alice:pw"},
		{name: "basic same user keeps saved password", kind: "basic", user: "alice", useSaved: true, saved: "alice:pw", want: "alice:pw"},
		{name: "basic new user needs password", kind: "basic", user: "bob", useSaved: true, saved: "alice:pw", wantErr: true},
		{name: "basic half filled", kind: "basic", user: "alice", wantErr: true},
		{name: "basic colon in user", kind: "basic", user: "a:b", pass: "x", wantErr: true},
		{name: "basic blank ignores saved token", kind: "basic", useSaved: true, saved: "tok", want: ""},
		{name: "token typed", kind: "token", token: "tok", want: "tok"},
		{name: "token in user box", kind: "token", user: "tok", want: "tok"},
		{name: "token blank keeps saved", kind: "token", useSaved: true, saved: "tok", want: "tok"},
		{name: "token blank without useSaved", kind: "token", saved: "tok", want: ""},
		{name: "token with colon", kind: "token", token: "a:b", wantErr: true},
		{name: "setup token", user: "tok", want: "tok"},
		{name: "setup basic", user: "alice", pass: "pw", want: "alice:pw"},
		{name: "setup password alone", pass: "pw", wantErr: true},
		{name: "setup blank", want: ""},
	}
	for _, c := range cases {
		got, err := rendezvousTestCredential(c.kind, c.user, c.pass, c.token, c.useSaved, c.saved)
		if (err != nil) != c.wantErr || got != c.want {
			t.Errorf("%s: got %q, %v; want %q (error %v)", c.name, got, err, c.want, c.wantErr)
		}
	}
}
