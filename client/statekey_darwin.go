//go:build darwin

package main

import (
	"os"
	"os/exec"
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
