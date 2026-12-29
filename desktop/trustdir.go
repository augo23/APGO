package main

// trustdir.go prepares the TRUST BASE: a root/SYSTEM-only folder inside the
// protected system dir. In it the privileged client keeps, for each zero-trust
// network, the admin-key pin and the records that decide whom it trusts
// (client/zttrust.go), out of reach of ~/.apgo, which any program running as
// the user can rewrite. The client enrolls this computer by itself; all the app
// has to do is create the folder in the privileged Connect / boot-start step
// and pass its path as APGO_TRUST_BASE.

import (
	"crypto/sha256"
	"encoding/base64"
	"path/filepath"
	"regexp"
	"strings"
)

func trustBasePath() string { return filepath.Join(sysDir(), "trust") }

var pinRE = regexp.MustCompile(`^sha256:[A-Za-z0-9_-]{43}$`)

func adminFPFromB64(b64 string) string {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil || len(raw) == 0 {
		return ""
	}
	h := sha256.Sum256(raw)
	return "sha256:" + base64.RawURLEncoding.EncodeToString(h[:])
}
