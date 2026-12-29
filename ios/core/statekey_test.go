package overlaymobile

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestPhoneStateIsEncrypted(t *testing.T) {
	dir := t.TempDir()
	t.Cleanup(func() { stateSeal.Store(nil) })
	nk := filepath.Join(dir, "node.key")
	sub := filepath.Join(dir, "net-1")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	nc := filepath.Join(sub, "netconfig.json")

	// Written by a version before encryption.
	stateSeal.Store(nil)
	before, err := loadOrCreateKey(nk)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeFileNoFollow(nc, []byte(`{"psk":"SECRETISH"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	k := testSealKey(t)
	for i := 0; i < 2; i++ {
		if err := useStateKey(k.String(), dir); err != nil {
			t.Fatal(err)
		}
		after, err := loadOrCreateKey(nk)
		if err != nil || after != before {
			t.Fatalf("start %d: the phone's identity changed: %v", i, err)
		}
		if b, err := readStateFile(nc); err != nil || !bytes.Contains(b, []byte("SECRETISH")) {
			t.Fatalf("start %d: %q %v", i, b, err)
		}
		for _, p := range []string{nk, nc} {
			b, _ := os.ReadFile(p)
			if !isSealed(b) || bytes.Contains(b, []byte("SECRETISH")) || bytes.Contains(b, before.priv[:]) {
				t.Fatalf("%s is still readable on disk", p)
			}
		}
	}

	// An app that forgot to pass the key must not get a new identity.
	if err := useStateKey("", dir); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateKey(nk); !errors.Is(err, errSealed) {
		t.Fatalf("want errSealed, got %v", err)
	}

	// Restored from a backup on another phone: start over, and start at all.
	if err := useStateKey(testSealKey(t).String(), dir); err != nil {
		t.Fatal(err)
	}
	fresh, err := loadOrCreateKey(nk)
	if err != nil || fresh == before {
		t.Fatalf("restored phone: %v", err)
	}
	if _, err := os.Stat(nc + ".unreadable"); err != nil {
		t.Fatal("the old network's files were not set aside")
	}
	if err := useStateKey("nonsense", dir); err == nil {
		t.Fatal("a broken key was accepted")
	}
}
