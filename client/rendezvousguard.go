package main

// rendezvousguard.go limits what a rendezvous announce may connect to.
//
// The server URL comes from local config, a scanned join QR, or an
// admin-signed discovery record, never from a peer. A forged QR or a
// misbehaving public server could still aim the announce POST at something
// that is not a rendezvous server: the cloud metadata service on 169.254.x,
// a service bound to localhost, or an internal host reached through a
// redirect. So:
//
//   - the URL must be plain http(s): no credentials (the rendezvous credential
//     setting carries those), no query, no fragment;
//   - redirects are not followed, so a public server cannot bounce the request
//     elsewhere;
//   - the connection is refused, at dial time and therefore after DNS
//     resolution (so rebinding cannot get around it), to link-local,
//     multicast, unspecified and cloud-metadata addresses, and to loopback unless
//     rendezvousAllowLoopback is set. Loopback is allowed on servers, which
//     may run a rendezvous beside the client; a phone has no reason to talk to
//     itself.
//
// Private (RFC 1918) addresses stay allowed: a rendezvous server on the LAN
// is a normal self-hosted setup.
//
// The reply is read up to rendezvousMaxReply, and only as a list of peer
// endpoints that are validated one by one, so nothing a server returns is
// shown or passed on.

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"time"
)

const rendezvousMaxReply = 1 << 20

var errRendezvousTarget = errors.New("refused: rendezvous servers may not be on a loopback, link-local, multicast or unspecified address")

// rendezvousURL validates a configured server and returns its announce URL.
func rendezvousURL(server string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(server))
	if err != nil {
		return "", err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", errors.New("not an http(s) URL")
	}
	if u.Opaque != "" || u.Hostname() == "" {
		return "", errors.New("no host")
	}
	if u.User != nil {
		return "", errors.New("credentials in the URL are not allowed; use the rendezvous credential setting")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("query or fragment not allowed")
	}
	if ip := net.ParseIP(u.Hostname()); ip != nil && !rendezvousIPAllowed(ip) {
		return "", errRendezvousTarget
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/api/rendezvous"
	u.RawPath = ""
	return u.String(), nil
}

// rendezvousMetadataIPs are instance-metadata services outside the link-local
// ranges: AWS over IPv6, and Alibaba Cloud. They hand credentials to whoever
// asks and are never a rendezvous server.
var rendezvousMetadataIPs = []net.IP{
	net.ParseIP("fd00:ec2::254"),
	net.ParseIP("100.100.100.200"),
}

// rendezvousNAT64Prefix is 64:ff9b::/96 (RFC 6052): on a NAT64 network such an address
// reaches the IPv4 address in its last four bytes.
var rendezvousNAT64Prefix = net.ParseIP("64:ff9b::")[:12]

// rendezvousIPAllowed applies the address policy above.
func rendezvousIPAllowed(ip net.IP) bool {
	if len(ip) == net.IPv6len && bytes.HasPrefix(ip, rendezvousNAT64Prefix) {
		ip = ip[12:] // judge the IPv4 address it leads to
	}
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
	}
	for _, m := range rendezvousMetadataIPs {
		if ip.Equal(m) {
			return false
		}
	}
	switch {
	case ip.IsUnspecified(), ip.IsMulticast(), ip.IsLinkLocalUnicast(),
		ip.IsLinkLocalMulticast(), ip.IsInterfaceLocalMulticast():
		return false
	case ip.IsLoopback():
		return rendezvousAllowLoopback
	}
	return true
}

func rendezvousDialControl(network, address string, c syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil || !rendezvousIPAllowed(ip) {
		return fmt.Errorf("%s: %w", host, errRendezvousTarget)
	}
	return markOwnDial(network, address, c)
}

// rendezvousHTTP is the client every announce uses.
var rendezvousHTTP = &http.Client{
	Timeout: 8 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
	Transport: &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout: 8 * time.Second,
			Control: rendezvousDialControl,
		}).DialContext,
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: 8 * time.Second,
		MaxIdleConns:        4,
		IdleConnTimeout:     90 * time.Second,
	},
}
