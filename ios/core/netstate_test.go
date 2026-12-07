package overlaymobile

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNetworkStateDirSeparatesNetworks(t *testing.T) {
	base := t.TempDir()
	// Pre-upgrade layout: network A's admin key in the shared dir.
	if err := os.WriteFile(filepath.Join(base, "admin-pubkey"), []byte("A-KEY"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "node.key"), []byte("NODE"), 0o600); err != nil {
		t.Fatal(err)
	}

	a, err := networkStateDir(base, "home", "pskA")
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(a, "admin-pubkey")); string(b) != "A-KEY" {
		t.Fatalf("legacy admin key not migrated into the first network's dir: %q", b)
	}
	if _, err := os.Stat(filepath.Join(base, "admin-pubkey")); !os.IsNotExist(err) {
		t.Fatal("legacy admin key left in the shared dir")
	}
	if _, err := os.Stat(filepath.Join(base, "node.key")); err != nil {
		t.Fatal("node key must stay in the shared dir")
	}

	// Same name, different PSK: a different network with no inherited state.
	b, err := networkStateDir(base, "home", "pskB")
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatal("networks with the same name but different PSKs share a state dir")
	}
	if _, err := os.Stat(filepath.Join(b, "admin-pubkey")); !os.IsNotExist(err) {
		t.Fatal("second network inherited the first network's admin key")
	}

	// A legacy file reappearing later (old build) is not handed to anyone.
	_ = os.WriteFile(filepath.Join(base, "approvals.json"), []byte("{}"), 0o600)
	c, _ := networkStateDir(base, "work", "pskC")
	if _, err := os.Stat(filepath.Join(c, "approvals.json")); !os.IsNotExist(err) {
		t.Fatal("migration ran more than once")
	}

	// Wipe removes every network's admin state.
	maybeWipeState(base, "nonce-1")
	for _, d := range []string{a, b, c} {
		if _, err := os.Stat(d); !os.IsNotExist(err) {
			t.Fatalf("wipe left %s", d)
		}
	}
}
