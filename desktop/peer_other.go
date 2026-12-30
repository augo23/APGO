//go:build !linux

package main

import "net/http"

// knowsPeers: whether peerIsMe works here (peer_linux.go).
const knowsPeers = false

func peerIsMe(*http.Request) bool { return false }
