package main

// Where the part of APGO that runs as root lives on Linux. Only root can change
// any of it; the package installs the programs, and system_linux.go creates the
// rest. ~/.apgo, which any program of the user can change, holds nothing that
// root runs, writes its log to or takes orders from.

import "path/filepath"

const (
	clientExeName = "overlay-client"
	unitName      = "apgo.service"
	appID         = "org.apgo.desktop" // the names of the menu entry and the icon
)

func sysDir() string               { return "/var/lib/apgo" }
func runDir() string               { return "/run/apgo" }
func defaultControlSocket() string { return filepath.Join(runDir(), "control.sock") }
func pidPath() string              { return filepath.Join(runDir(), "client.pid") }
func logPath() string              { return "/var/log/apgo/client.log" }

// clientEnvPath is the environment of the client, read by the service. It says
// whose ~/.apgo the client works with.
func clientEnvPath() string { return filepath.Join(sysDir(), "client.env") }
