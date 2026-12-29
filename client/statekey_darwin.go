//go:build darwin

package main

import (
	"os"
	"os/exec"
	"path/filepath"
)

// sysStateDir is root's own directory (desktop/sysdir_darwin.go). Changed in tests.
var sysStateDir = "/Library/Application Support/APGO"

// systemKeyStore is a file only root can read, in a directory only root can
// change. It has to work before anyone logs in, which rules out the login
// Keychain; the system Keychain is unlocked by a root-only file on the same
// disk and adds nothing to this. FileVault covers a stolen disk.
func systemKeyStore() keyStore {
	if os.Geteuid() != 0 {
		return nil
	}
	return fileKeyStore{dir: sysStateDir, afterSave: func(p string) {
		// A backup that holds the encrypted files must not hold their key.
		_ = exec.Command("/usr/bin/tmutil", "addexclusion", p).Run()
	}}
}

type fileKeyStore struct {
	dir       string
	afterSave func(path string)
}

func (s fileKeyStore) path() string { return filepath.Join(s.dir, "state.key") }

func (s fileKeyStore) load() (*sealKey, error) {
	if err := pathOwnedSecurely(s.dir); err != nil {
		return nil, err
	}
	if err := pathOwnedSecurely(s.path()); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(s.path())
	if err != nil {
		return nil, err
	}
	return parseSealKey(b)
}

func (s fileKeyStore) save(k *sealKey) error {
	if err := os.MkdirAll(s.dir, 0o755); err != nil {
		return err
	}
	if err := pathOwnedSecurely(s.dir); err != nil {
		return err
	}
	tmp := s.path() + ".new"
	if err := os.Remove(tmp); err != nil && !os.IsNotExist(err) {
		return err
	}
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.WriteString(k.String() + "\n")
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, s.path())
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if s.afterSave != nil {
		s.afterSave(s.path())
	}
	// The key's id, for the desktop app: it encrypts its own files only once it
	// can see that the client here can open them.
	return writePlainNoFollow(s.path()+".id", []byte(k.ID()+"\n"), 0o644)
}
