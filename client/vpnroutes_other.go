//go:build !darwin && !windows && !linux

package main

import "net"

// Elsewhere (pfSense and OPNsense) the firewall's own routing decides, so the
// client leaves it alone. use_exit still forwards every internet-bound packet
// that reaches the overlay interface to the selected exit.

func steersInternet() bool { return false }

func enableFullTunnelRoutes() error { return nil }

func pinTransportToPhysicalInterface(*net.UDPConn) error { return nil }

func pinAuxUDPSocket(*net.UDPConn) {}

func disableFullTunnelRoutes() error { return nil }

func unpinTransport(*net.UDPConn) {}
