//go:build darwin

package main

import (
	"fmt"
	"net"
	"strings"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// exitNATIf is the interface the current NAT rule sends traffic out of.
var exitNATIf atomic.Value // string

// exitEgressInterface is the interface with this Mac's own internet
// connection. The routing table is read first: a route lookup would answer
// with the tunnel while Full VPN is on.
func exitEgressInterface() (string, error) {
	if _, name, err := physicalDefaultRoute("inet"); err == nil {
		if _, err := net.InterfaceByName(name); err == nil {
			return name, nil
		}
	}
	ifi, err := physicalDefaultInterface()
	if err != nil {
		return "", err
	}
	return ifi.Name, nil
}

// checkExitNAT reports why an active exit can no longer forward, or "". Being
// offline is not a reason: there is nothing to repair until a network is back.
func checkExitNAT() string {
	now, err := exitEgressInterface()
	if err != nil {
		return ""
	}
	if was, _ := exitNATIf.Load().(string); was != now {
		return fmt.Sprintf("the internet connection moved from %s to %s", was, now)
	}
	if v, err := unix.SysctlUint32("net.inet.ip.forwarding"); err == nil && v != 1 {
		return "macOS turned packet forwarding off"
	}
	if st, err := runCmd("pfctl", "-s", "info"); err == nil && !strings.Contains(st, "Status: Enabled") {
		return "the macOS firewall engine (pf) was turned off"
	}
	if rules, err := runCmd("pfctl", "-a", exitPFAnchor, "-s", "nat"); err == nil &&
		(overlayNet == nil || !strings.Contains(rules, overlayNet.String())) {
		return "the NAT rule is gone"
	}
	if !pfMainHasAppleNATAnchor() {
		return "the macOS firewall was reloaded without its standard anchors"
	}
	return ""
}
