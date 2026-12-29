package main

import (
	"net"
	"net/http"
	"time"
)

// ownHTTP carries the client's own requests, to trackers for example. With full
// VPN on they must not depend on the exit node: finding it again is their job.
var ownHTTP = func() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DialContext = (&net.Dialer{Timeout: 10 * time.Second, Control: markOwnDial}).DialContext
	return t
}()
