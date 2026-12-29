//go:build darwin

package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// Uses a Keychain of its own, created for the test, not the login Keychain.
func TestKeychainStore(t *testing.T) {
	f := filepath.Join(t.TempDir(), "test.keychain-db")
	if out, err := exec.Command("/usr/bin/security", "create-keychain", "-p", "test", f).CombinedOutput(); err != nil {
		t.Skipf("cannot make a test keychain: %v %s", err, out)
	}
	defer exec.Command("/usr/bin/security", "delete-keychain", f).Run()
	s := keychainStore{file: f}
	if _, err := s.load(); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("empty keychain: %v", err)
	}
	for i := 0; i < 2; i++ { // store, then replace
		k := testSealKey(t)
		if err := s.save(k); err != nil {
			t.Fatal(err)
		}
		if got, err := s.load(); err != nil || !got.same(k) {
			t.Fatalf("round %d: %v", i, err)
		}
	}
}
