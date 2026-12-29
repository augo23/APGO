//go:build !linux && !freebsd

package main

import "os"

// restartNode leaves it to launchd or the desktop app to start the client again;
// both watch for that.
func restartNode() { os.Exit(0) }
