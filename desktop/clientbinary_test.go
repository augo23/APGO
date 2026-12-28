package main

import (
	"os"
	"path/filepath"
	"testing"
)

// The client that is installed and run as root/SYSTEM comes from next to this
// app only. Nothing in the environment that launched the app may choose it.
func TestClientBinaryIgnoresEnvironment(t *testing.T) {
	want := clientBinary()
	evil := t.TempDir()
	if err := os.WriteFile(filepath.Join(evil, clientExeName), []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OVERLAY_CLIENT_BIN", filepath.Join(evil, clientExeName))
	t.Setenv("PATH", evil)
	if got := clientBinary(); got != want || !filepath.IsAbs(got) {
		t.Fatalf("clientBinary() = %q, want %q", got, want)
	}
}
