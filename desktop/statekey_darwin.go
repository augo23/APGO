//go:build darwin

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// newUserKeyStore keeps the key in the login Keychain, which macOS encrypts
// with the login password: a copy or a backup of ~/.apgo is useless without it.
//
// /usr/bin/security does the work because this app has no developer signature
// for the Keychain to recognise it by; asking directly would prompt for the
// login password after every update. The key goes in on standard input, never
// on the command line, where other users could see it in the process list.
func newUserKeyStore() userKeyStore { return keychainStore{} }

// keychainStore uses the user's default keychain, or file in tests.
type keychainStore struct{ file string }

const (
	keychainService = "org.apgo.state-key"
	keychainAccount = "apgo"
	keychainNoItem  = 44 // errSecItemNotFound, as security exits with it
)

func (s keychainStore) load() (*sealKey, error) {
	args := []string{"find-generic-password", "-a", keychainAccount, "-s", keychainService, "-w"}
	if s.file != "" {
		args = append(args, s.file)
	}
	out, err := exec.Command("/usr/bin/security", args...).Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) && ee.ExitCode() == keychainNoItem {
			return nil, os.ErrNotExist
		}
		return nil, fmt.Errorf("the Keychain did not answer: %v", err)
	}
	return parseSealKey(out)
}

func (s keychainStore) save(k *sealKey) error {
	line := "add-generic-password -U -a " + keychainAccount + " -s " + keychainService +
		" -l \"APGO file encryption key\" -w " + k.String()
	if s.file != "" {
		line += " \"" + s.file + "\""
	}
	cmd := exec.Command("/usr/bin/security", "-i")
	cmd.Stdin = strings.NewReader(line + "\n")
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("the Keychain refused the key: %v", err)
	}
	return nil // keepAppKey reads it back
}
