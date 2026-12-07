//go:build darwin

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestTrustDirScriptRuns(t *testing.T) {
	pin := "sha256:" + strings.Repeat("A", 43)
	if !pinRE.MatchString(pin) || pinRE.MatchString("sha256:x; rm -rf /") {
		t.Fatal("pin validation")
	}
	script := trustDirScript(pin)
	if out, err := exec.Command("/bin/sh", "-n", "-c", script).CombinedOutput(); err != nil {
		t.Fatalf("syntax: %v %s", err, out)
	}
	// Run it against a scratch dir (chown to root fails unprivileged; the
	// rest must still produce the pin file, and never overwrite one).
	dir := t.TempDir()
	scratch := strings.ReplaceAll(script, q(trustDirPath()), q(filepath.Join(dir, "trust")))
	scratch = strings.ReplaceAll(scratch, q(filepath.Join(trustDirPath(), "admin_key_fp")), q(filepath.Join(dir, "trust", "admin_key_fp")))
	scratch = strings.ReplaceAll(scratch, q(filepath.Join(trustDirPath(), "admin_key_fp.new")), q(filepath.Join(dir, "trust", "admin_key_fp.new")))
	scratch = strings.ReplaceAll(scratch, "chown root:wheel", "true")
	_ = exec.Command("/bin/sh", "-c", scratch).Run()
	b, err := os.ReadFile(filepath.Join(dir, "trust", "admin_key_fp"))
	if err != nil || strings.TrimSpace(string(b)) != pin {
		t.Fatalf("pin not written: %q %v", b, err)
	}
	other := strings.ReplaceAll(scratch, q(pin), q("sha256:"+strings.Repeat("B", 43)))
	_ = exec.Command("/bin/sh", "-c", other).Run()
	b, _ = os.ReadFile(filepath.Join(dir, "trust", "admin_key_fp"))
	if strings.TrimSpace(string(b)) != pin {
		t.Fatal("an existing pin was overwritten")
	}
}
