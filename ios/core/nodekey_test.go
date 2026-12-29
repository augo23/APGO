package overlaymobile

import (
	"os"
	"path/filepath"
	"testing"
)

// A start that is cut short while the identity is created must not leave a node
// that can never start again.
func TestNodeKeyInterrupted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "node.key")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	first, err := loadOrCreateKey(path)
	if err != nil {
		t.Fatalf("an empty key file stops the node: %v", err)
	}
	again, err := loadOrCreateKey(path)
	if err != nil || again.pub != first.pub {
		t.Fatalf("the identity changed: %v", err)
	}
	if _, err := os.Stat(path + ".tmp"); !os.IsNotExist(err) {
		t.Fatal("a temporary key file was left behind")
	}
	// Anything that is not empty may be somebody's identity: never replaced.
	if err := os.WriteFile(path, []byte("half a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadOrCreateKey(path); err == nil {
		t.Fatal("a damaged key was replaced without a word")
	}
}
