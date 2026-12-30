//go:build darwin || linux

package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestFileKeyStore(t *testing.T) {
	s := fileKeyStore{dir: filepath.Join(t.TempDir(), "APGO")}
	if _, err := s.load(); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("empty store: %v", err)
	}
	k := testSealKey(t)
	if err := s.save(k); err != nil {
		t.Fatal(err)
	}
	if got, err := s.load(); err != nil || !got.same(k) {
		t.Fatalf("load: %v", err)
	}
	if fi, _ := os.Stat(s.path()); fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode %v", fi.Mode())
	}
	if b, _ := os.ReadFile(s.path() + ".id"); string(b) != k.ID()+"\n" {
		t.Fatalf("id file %q", b)
	}
	// A key somebody else could have written is not used.
	if err := os.Chmod(s.path(), 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := s.load(); err == nil {
		t.Fatal("used a key file anyone can write")
	}
}
