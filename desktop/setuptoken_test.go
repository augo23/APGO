package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
)

func TestDesktopSetupNeedsTheToken(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	do := func(method, token string) *httptest.ResponseRecorder {
		form := url.Values{"k": {token}, "username": {"me"}, "password": {"hunter22"}, "password2": {"hunter22"}}
		var r *http.Request
		if method == http.MethodPost {
			r = httptest.NewRequest(method, "/setup", strings.NewReader(form.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		} else {
			r = httptest.NewRequest(method, "/setup?k="+url.QueryEscape(token), nil)
		}
		w := httptest.NewRecorder()
		handleSetup(w, r)
		return w
	}
	for _, bad := range []string{"", "0123"} {
		if w := do("GET", bad); w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), setupToken) {
			t.Fatalf("GET with token %q: %d", bad, w.Code)
		}
		if w := do("POST", bad); w.Code != http.StatusForbidden || credsConfigured() {
			t.Fatalf("POST with token %q: %d", bad, w.Code)
		}
	}

	// The page the app opens carries the token and is private to the user.
	link, err := writeSetupRedirect()
	if err != nil || !strings.HasPrefix(link, "file:///") {
		t.Fatalf("%q, %v", link, err)
	}
	fi, err := os.Stat(setupRedirectPath())
	if err != nil || fi.Mode().Perm()&0o077 != 0 {
		t.Fatalf("redirect page: %v %v", fi, err)
	}
	if b, _ := os.ReadFile(setupRedirectPath()); !strings.Contains(string(b), "/setup?k="+setupToken) {
		t.Fatal("the redirect page does not lead to setup")
	}

	if w := do("GET", setupToken); w.Code != 200 || !strings.Contains(w.Body.String(), "password2") {
		t.Fatalf("GET with the token: %d", w.Code)
	}
	if w := do("POST", setupToken); w.Code != http.StatusSeeOther || !credsConfigured() {
		t.Fatalf("POST with the token: %d %s", w.Code, w.Body)
	}
	if _, err := os.Stat(setupRedirectPath()); !os.IsNotExist(err) {
		t.Error("the redirect page was left behind")
	}
}
