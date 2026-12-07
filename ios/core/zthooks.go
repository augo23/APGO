package overlaymobile

// zthooks.go supplies what the shared zero-trust files (ztcore.go, ztacl.go)
// need from this build that the desktop client defines elsewhere.

import "strings"

// ztTrustDir: the mobile core has no trust directory. The apps are sandboxed,
// so nothing else on the device can rewrite their state (zttrust.go explains
// why a desktop needs one).
func ztTrustDir() string { return "" }

// envTruthy reports whether an environment value means "on".
func envTruthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}
