package main

// setupcode.go protects the first-run "create login" page.
//
// With no login configured, /setup has to work without one. It used to accept
// whoever got there first, so anyone who could reach the port of a freshly
// started panel could claim it. Now it also asks for a one-time code that the
// panel prints in its own log at startup: only someone who can read the
// container's log, i.e. who runs it, can create the login. A source address
// check would not do. Behind a published container port or a reverse proxy,
// every visitor appears to come from the same local address.
//
// ADMIN_PASSWORD skips all of this, as before: then a login already exists.

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base32"
	"strings"
	"sync"
)

var (
	setupMu   sync.Mutex // serializes /setup, so only one login can be created
	setupCode string     // set at startup while no login exists; "" refuses all
)

// newSetupCode makes a code of 12 base32 characters (60 bits), grouped for
// typing.
func newSetupCode() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	s := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b)[:12]
	return s[:4] + "-" + s[4:8] + "-" + s[8:]
}

// setupCodeOK compares a typed code, ignoring case, spaces and dashes.
func setupCodeOK(typed string) bool {
	norm := strings.NewReplacer("-", "", " ", "")
	want := norm.Replace(setupCode)
	got := norm.Replace(strings.ToUpper(strings.TrimSpace(typed)))
	return want != "" && subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}
