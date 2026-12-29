//go:build darwin

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestTrustBaseScriptRuns(t *testing.T) {
	if !pinRE.MatchString("sha256:"+strings.Repeat("A", 43)) || pinRE.MatchString("sha256:x; rm -rf /") {
		t.Fatal("pin validation")
	}
	script := trustBaseScript()
	if out, err := exec.Command("/bin/sh", "-n", "-c", script).CombinedOutput(); err != nil {
		t.Fatalf("syntax: %v %s", err, out)
	}
	// Run it against a scratch dir (chown to root fails unprivileged). A link
	// somebody planted in its place is removed, not followed.
	dir := t.TempDir()
	target := filepath.Join(dir, "elsewhere")
	trust := filepath.Join(dir, "trust")
	if err := os.Mkdir(target, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, trust); err != nil {
		t.Fatal(err)
	}
	scratch := strings.ReplaceAll(strings.ReplaceAll(script, q(trustBasePath()), q(trust)), "chown root:wheel", "true")
	if out, err := exec.Command("/bin/sh", "-c", scratch).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	fi, err := os.Lstat(trust)
	if err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o755 {
		t.Fatalf("trust base: %v %v", fi, err)
	}
	if !strings.Contains(bootEnvPlist(), "<key>APGO_TRUST_BASE</key><string>"+trustBasePath()) {
		t.Fatal("the boot daemon does not know the trust base")
	}
}
