package main

import "os"

// systemKeyStore: on a desktop, the APGO app starts the client and names a
// directory of root's for the key (desktop/system_linux.go). It protects copies of
// the user's files; full disk encryption covers a stolen disk.
//
// A server, container or router has no place of its own that a copy of its disk
// would not include. It gets its key from outside (statekey.go).
func systemKeyStore() keyStore {
	d := os.Getenv("APGO_KEY_DIR")
	if d == "" || os.Geteuid() != 0 {
		return nil
	}
	return fileKeyStore{dir: d}
}
