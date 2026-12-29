package main

// statekey.go encrypts what the admin panel keeps (its login, the admin key
// files, its login throttle) with the key in APGO_STATE_KEY_FILE, the same
// variable and format as the client container. Without one the files stay as
// they were: the admin key in them is sealed with the admin password either way.

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sync"
)

var (
	panelKeyOnce sync.Once
	panelKeyVal  *sealKey
)

// panelKey ends the process on a key that was configured but cannot be used:
// going on would write secrets in the clear against the operator's wishes.
func panelKey() *sealKey {
	panelKeyOnce.Do(func() {
		p := os.Getenv("APGO_STATE_KEY_FILE")
		if p == "" {
			return
		}
		b, err := os.ReadFile(p)
		if err == nil {
			panelKeyVal, err = parseSealKey(b)
		}
		if err != nil {
			log.Fatalf("[seal] APGO_STATE_KEY_FILE: %v", err)
		}
	})
	return panelKeyVal
}

// readAppFile reads one of the panel's files; one written before encryption
// is encrypted on the way.
func readAppFile(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	k := panelKey()
	if isSealed(b) {
		if k == nil {
			return nil, fmt.Errorf("%s: %w; set APGO_STATE_KEY_FILE", path, errSealed)
		}
		return k.open(path, b)
	}
	if k != nil && len(b) > 0 {
		if err := writeAppFile(path, b, 0o600); err != nil {
			log.Printf("[seal] could not encrypt %s: %v", filepath.Base(path), err)
		}
	}
	return b, nil
}

// writeAppFile replaces one of the panel's files, but never an encrypted one
// this panel has no key for.
func writeAppFile(path string, data []byte, perm os.FileMode) error {
	k := panelKey()
	if old, err := os.ReadFile(path); err == nil && isSealed(old) && (k == nil || k.ID() != sealedWith(old)) {
		return fmt.Errorf("not overwriting %s: %w with a key this panel does not have", path, errSealed)
	}
	if k != nil {
		var err error
		if data, err = k.seal(path, data); err != nil {
			return err
		}
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
