//go:build linux || freebsd

package main

import (
	"log"
	"os"
	"syscall"
)

// restartNode starts this program again in the same process. An exit would do too
// where something restarts the client, but in a container it takes the container
// down with it, and the `apgo join` that runs in there.
func restartNode() {
	exe, err := os.Executable()
	if err == nil {
		err = syscall.Exec(exe, os.Args, os.Environ()) // #nosec G204 -- this program itself
	}
	log.Printf("[setup] cannot restart in place, exiting instead: %v", err)
	os.Exit(0)
}
