package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// No credential, no server: an empty or malformed AUTH_USERS (a Secret with
// blank values renders as ":") must not start an open server.
func TestStartupRefusesWithoutCredential(t *testing.T) {
	for _, tc := range []struct {
		users, tokens, allowOpen string
		ok                       bool
	}{
		{"", "", "", false},
		{":", "", "", false},       // both secret values empty
		{"alice:", "", "", false},  // empty password
		{":pw", "", "", false},     // empty username
		{"", " , ", "", false},     // blank tokens
		{"", "", "1", true},        // open on purpose
		{"", "", "no", false},      // not a yes
		{"alice:pw", "", "", true}, // Basic
		{"", "tok", "", true},      // Bearer
	} {
		t.Setenv("AUTH_USERS", tc.users)
		t.Setenv("AUTH_TOKENS", tc.tokens)
		err := loadAuthConfig().startupCheck(tc.allowOpen)
		if (err == nil) != tc.ok {
			t.Errorf("AUTH_USERS=%q AUTH_TOKENS=%q ALLOW_OPEN=%q: err=%v, want ok=%v", tc.users, tc.tokens, tc.allowOpen, err, tc.ok)
		}
	}
	t.Setenv("AUTH_USERS", ":")
	t.Setenv("AUTH_TOKENS", "")
	if err := loadAuthConfig().startupCheck(""); err == nil || !strings.Contains(err.Error(), "no usable") {
		t.Errorf("a set-but-empty AUTH_USERS should say so: %v", err)
	}
}

// Only a request carrying the configured username/password or token gets in.
func TestRequireAuth(t *testing.T) {
	t.Setenv("AUTH_USERS", "apgo:pa:ss")
	t.Setenv("AUTH_TOKENS", "tok123")
	ac := loadAuthConfig()
	h := ac.requireAuth(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	for _, tc := range []struct {
		name string
		set  func(r *http.Request)
		want int
	}{
		{"none", func(r *http.Request) {}, http.StatusUnauthorized},
		{"basic ok (colon in password)", func(r *http.Request) { r.SetBasicAuth("apgo", "pa:ss") }, http.StatusOK},
		{"basic wrong password", func(r *http.Request) { r.SetBasicAuth("apgo", "nope") }, http.StatusUnauthorized},
		{"basic wrong user", func(r *http.Request) { r.SetBasicAuth("root", "pa:ss") }, http.StatusUnauthorized},
		{"bearer ok", func(r *http.Request) { r.Header.Set("Authorization", "Bearer tok123") }, http.StatusOK},
		{"bearer wrong", func(r *http.Request) { r.Header.Set("Authorization", "Bearer tok124") }, http.StatusUnauthorized},
		{"password as bearer", func(r *http.Request) { r.Header.Set("Authorization", "Bearer pa:ss") }, http.StatusUnauthorized},
	} {
		r := httptest.NewRequest(http.MethodPost, "/api/rendezvous", nil)
		tc.set(r)
		w := httptest.NewRecorder()
		h(w, r)
		if w.Code != tc.want {
			t.Errorf("%s: got %d, want %d", tc.name, w.Code, tc.want)
		}
		if w.Code == http.StatusUnauthorized && w.Header().Get("WWW-Authenticate") == "" {
			t.Errorf("%s: 401 without WWW-Authenticate", tc.name)
		}
	}
}

// With a login required, a node whose STUN address differs from the address
// its HTTPS request came from is still recorded (unverified); an open server
// keeps refusing it, and a private address is never recorded.
func TestAcceptEndpointWithLogin(t *testing.T) {
	for _, c := range []struct {
		ep, src string
		auth    bool
		want    string
		ver     bool
	}{
		{"203.0.113.5:6970", "203.0.113.5", false, "203.0.113.5:6970", true},
		{"203.0.113.5:6970", "198.51.100.9", false, "", false},
		{"203.0.113.5:6970", "198.51.100.9", true, "203.0.113.5:6970", false},
		{"192.168.1.5:6970", "198.51.100.9", true, "", false},
		{"100.64.1.5:6970", "198.51.100.9", true, "", false},
	} {
		got, ver := acceptEndpoint(c.ep, c.src, c.auth)
		if got != c.want || ver != c.ver {
			t.Errorf("acceptEndpoint(%q, %q, auth=%v) = %q,%v want %q,%v", c.ep, c.src, c.auth, got, ver, c.want, c.ver)
		}
	}
}
