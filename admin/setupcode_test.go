package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func postSetup(code string) *httptest.ResponseRecorder {
	form := url.Values{"code": {code}, "username": {"op"}, "password": {"hunter22"}, "password2": {"hunter22"}}
	r := httptest.NewRequest(http.MethodPost, "/setup", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	handleSetup(w, r)
	return w
}

func TestSetupNeedsTheCodeFromTheLog(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("ADMIN_CREDS_FILE", filepath.Join(dir, "credentials.json"))
	t.Setenv("ADMIN_THROTTLE_FILE", filepath.Join(dir, "throttle.json"))
	oldPass, oldCode := adminPass, setupCode
	defer func() { adminPass, setupCode = oldPass, oldCode; loginSucceeded("192.0.2.1") }()
	adminPass = ""

	setupCode = ""
	if postSetup(""); credsConfigured() {
		t.Fatal("an unset code accepted an empty one")
	}
	setupCode = newSetupCode()
	for _, bad := range []string{"", "AAAA-AAAA-AAAA"} {
		if w := postSetup(bad); credsConfigured() || w.Result().Header.Get("Set-Cookie") != "" {
			t.Fatalf("setup accepted code %q", bad)
		}
	}
	// Typed carelessly, but right.
	w := postSetup(" " + strings.ToLower(strings.ReplaceAll(setupCode, "-", " ")) + " ")
	if !credsConfigured() || w.Code != http.StatusSeeOther || !checkLogin("op", "hunter22") {
		t.Fatalf("the right code was refused: %d %s", w.Code, w.Body)
	}
	if postSetup(setupCode); !checkLogin("op", "hunter22") {
		t.Fatal("setup ran twice")
	}
}

// A damaged credentials file must not reopen first-run setup.
func TestDamagedCredentialsKeepSetupClosed(t *testing.T) {
	p := filepath.Join(t.TempDir(), "credentials.json")
	t.Setenv("ADMIN_CREDS_FILE", p)
	oldPass := adminPass
	defer func() { adminPass = oldPass }()
	adminPass = ""
	if !mustSetup() {
		t.Fatal("setup not offered on a fresh install")
	}
	_ = os.WriteFile(p, []byte("{trunc"), 0o600)
	if mustSetup() {
		t.Fatal("setup reopened by a damaged credentials file")
	}
}
