package overlaymobile

// statekey.go encrypts the phone's state files (sealfile.go): the device key,
// the admin's records, the peers it knows. The key comes from the app with every
// start and is never written by this code: on iOS it lives in the Keychain, on
// Android it is wrapped by the Keystore.

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
)

var stateSeal atomic.Pointer[sealKey]

// useStateKey sets the key for this run. "" (an app that predates it) leaves
// the files as they are.
//
// Files under dir that need another key are set aside. That key is gone for
// good: it never leaves the phone it was made on, so this is a phone restored
// from a backup, which has to join its networks again anyway.
func useStateKey(b64, dir string) error {
	if b64 == "" {
		stateSeal.Store(nil)
		return nil
	}
	k, err := parseSealKey([]byte(b64))
	if err != nil {
		return err
	}
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() || strings.HasSuffix(p, ".unreadable") {
			return nil
		}
		if b, err := os.ReadFile(p); err == nil && isSealed(b) && sealedWith(b) != k.ID() {
			log.Printf("[seal] %s was encrypted on another phone; setting it aside", filepath.Base(p))
			_ = os.Rename(p, p+".unreadable")
		}
		return nil
	})
	stateSeal.Store(k)
	return nil
}

// readStateFile reads a state file, opening it if it is encrypted. One written
// before encryption is encrypted on the way.
func readStateFile(name string) ([]byte, error) {
	b, err := os.ReadFile(name)
	if err != nil {
		return nil, err
	}
	k := stateSeal.Load()
	if isSealed(b) {
		if k == nil {
			return nil, fmt.Errorf("%s: %w and the app gave no key", filepath.Base(name), errSealed)
		}
		plain, err := k.open(name, b)
		if err != nil {
			log.Printf("[seal] ignoring a file that cannot be trusted: %v", err)
		}
		return plain, err
	}
	if k != nil && len(b) > 0 {
		tmp := name + ".tmp"
		if err := writeFileNoFollow(tmp, b, 0o600); err == nil {
			err = os.Rename(tmp, name)
		}
		if err != nil {
			log.Printf("[seal] could not encrypt %s: %v", filepath.Base(name), err)
		}
	}
	return b, nil
}

// writeFileNoFollow writes a state file, encrypted when there is a key, and
// refuses to write THROUGH a symlink at that path.
func writeFileNoFollow(name string, data []byte, perm os.FileMode) error {
	if fi, err := os.Lstat(name); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return errors.New("refusing to write through a symlink: " + name)
	}
	if k := stateSeal.Load(); k != nil {
		var err error
		if data, err = k.seal(name, data); err != nil {
			return err
		}
	}
	return os.WriteFile(name, data, perm)
}
