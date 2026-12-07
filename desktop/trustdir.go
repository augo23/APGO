package main

// trustdir.go enrolls this computer's privileged client in a TRUST DIRECTORY
// (client/zttrust.go): a root/SYSTEM-only folder inside the protected system
// dir that holds the admin-key pin. Once it exists, the client takes its
// trust anchors from there and ignores ~/.apgo — which any program running as
// the user can rewrite — for anything that decides whom it trusts.
//
// Enrollment happens inside the privileged Connect / boot-start step the user
// already approves, and only when this computer is on a zero-trust network:
// the user turned it on in Settings (or joined with a zero-trust QR), or the
// running client reports that the network switched zero trust on. The pin is
// written ONCE; replacing it later takes a deliberate reset.

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"regexp"
	"strings"
)

func trustDirPath() string { return filepath.Join(sysDir(), "trust") }

var pinRE = regexp.MustCompile(`^sha256:[A-Za-z0-9_-]{43}$`)

// trustEnrollment decides whether the client runs with a trust directory and
// which pin to write if the directory has none yet. enable is false when this
// computer is not on a zero-trust network, or no pin can be determined (the
// client then runs as before rather than refusing every admin key).
func trustEnrollment(c mConfig) (pin string, enable bool) {
	running := struct {
		FP       string `json:"admin_key_fp"`
		Required bool   `json:"zero_trust_required"`
	}{}
	if code, body, err := ctlDo("GET", "/api/info", nil); err == nil && code == 200 {
		_ = json.Unmarshal(body, &running)
	}
	if !c.ZeroTrust && !running.Required {
		return "", false
	}
	for _, cand := range []string{strings.TrimSpace(c.AdminKeyFP), adminFPFromB64(c.AdminPublicKey), running.FP} {
		if pinRE.MatchString(cand) {
			return cand, true
		}
	}
	return "", false
}

func adminFPFromB64(b64 string) string {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil || len(raw) == 0 {
		return ""
	}
	h := sha256.Sum256(raw)
	return "sha256:" + base64.RawURLEncoding.EncodeToString(h[:])
}
