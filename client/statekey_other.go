//go:build !darwin && !windows && !linux

package main

// systemKeyStore: a router has no place of its own that a copy of its
// disk would not include. It gets its key from outside (statekey.go).
func systemKeyStore() keyStore { return nil }
