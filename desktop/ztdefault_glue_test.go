package main

import (
	"os"
	"path/filepath"
	"testing"
)

// useTestClient points the app at a test client and a scratch home folder.
func useTestClient(t *testing.T, dir, sock string) {
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
	if got := adminKeyPath(); filepath.Dir(filepath.Dir(got)) != dir {
		t.Fatalf("admin key path %s is outside the test folder", got)
	}
	if err := os.MkdirAll(filepath.Dir(adminKeyPath()), 0o700); err != nil {
		t.Fatal(err)
	}
	old := testControlSocket
	testControlSocket = sock
	t.Cleanup(func() { testControlSocket = old })
}
