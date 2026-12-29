//go:build !linux

package main

import (
	"net"
	"syscall"
)

// Only Linux marks the client's own sockets (vpnroutes_linux.go). macOS and
// Windows bind the ones that matter to the physical interface.

func markOwnUDP(*net.UDPConn) {}

func markOwnDial(string, string, syscall.RawConn) error { return nil }

func noteChildSteers(bool) {}

func prepareFullTunnel() {}
