package main

import "testing"

// A device on two networks must not reach the other devices of one network
// through the tunnel of the other: packets would be encrypted twice.
func TestOtherNetworksAreNotAPath(t *testing.T) {
	n := SecondaryNetwork{NetworkName: "guests"}
	if name := n.tunName(); !isVirtualInterface(name) {
		t.Fatalf("%s, the interface of another network, is used as a path", name)
	}
}
