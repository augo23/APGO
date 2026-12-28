package main

import (
	"path/filepath"
	"testing"
)

// useTestClient points the panel at a test client and a scratch key folder.
func useTestClient(t *testing.T, dir, sock string) {
	old := controlSocket
	controlSocket = sock
	t.Cleanup(func() { controlSocket = old })
	t.Setenv("ADMIN_KEY_FILE", filepath.Join(dir, "admin.key"))
}
