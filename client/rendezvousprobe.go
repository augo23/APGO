package main

// rendezvousprobe.go backs the "Test" button beside the rendezvous fields in
// the admin panels. It answers one question for whoever is filling the form
// in: will a node with this address and this sign-in reach a working APGO
// rendezvous server, and if not, why not?
//
// The same file is in client/ (the web admin's test runs on its node, which
// also holds the saved credential) and desktop/ (whose Settings window must
// work while the client is stopped). Keep the two copies identical.
//
// The probe POSTs to /api/auth-check, which the server provides for exactly
// this: it needs the credential and announces nothing. A server from before
// that endpoint answers 404, so the probe then sends a query-only lookup for a
// random network to /api/rendezvous: that is answered like any lookup and
// leaves nothing behind on the server.
//
// It connects under the same rules as a node's announce (see
// rendezvousguard.go): a plain http(s) URL with no credentials, query or
// fragment; no redirects; and no link-local, multicast or unspecified
// destinations, checked at dial time. Nothing the server sends back is shown:
// the reply is reduced to one of the fixed messages below.

import (
	"bytes"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// rendezvousProbeResult is what a panel shows. Level is "ok" (working),
// "warn" (the server is there, but the test could not finish) or "error".
type rendezvousProbeResult struct {
	OK      bool   `json:"ok"`
	Level   string `json:"level"`
	Message string `json:"message"`
	Millis  int64  `json:"ms,omitempty"`
}

const rendezvousProbeTimeout = 10 * time.Second

var errRendezvousProbeTarget = errors.New("refused: rendezvous servers may not be on a link-local, multicast or unspecified address")

func probeOK(msg string, d time.Duration) rendezvousProbeResult {
	return rendezvousProbeResult{OK: true, Level: "ok", Message: msg, Millis: d.Milliseconds()}
}
func probeWarn(msg string) rendezvousProbeResult {
	return rendezvousProbeResult{Level: "warn", Message: msg}
}
func probeFail(msg string) rendezvousProbeResult {
	return rendezvousProbeResult{Level: "error", Message: msg}
}

// probeSignInError reports sign-in boxes that can't make a credential.
func probeSignInError(err error) rendezvousProbeResult {
	return probeFail("Can't test this sign-in: " + err.Error() + ".")
}

// rendezvousProbeBase validates a server address and returns it with no
// trailing slash, ready for "/api/...". Same rules as a node's announce.
func rendezvousProbeBase(server string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(server))
	if err != nil {
		return "", errors.New("it isn't a valid URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", errors.New("it must start with https:// (or http://)")
	}
	if u.Opaque != "" || u.Hostname() == "" {
		return "", errors.New("it has no host name")
	}
	if u.User != nil {
		return "", errors.New("it contains a username or password; put those in the sign-in boxes instead")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("it has a ?query or #fragment, which nodes don't send")
	}
	if ip := net.ParseIP(u.Hostname()); ip != nil && !rendezvousProbeIPAllowed(ip) {
		return "", errRendezvousProbeTarget
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = ""
	return u.String(), nil
}

// probeMetadataIPs are instance-metadata services outside the link-local
// ranges: AWS over IPv6, and Alibaba Cloud. They hand credentials to whoever
// asks and are never a rendezvous server.
var probeMetadataIPs = []net.IP{
	net.ParseIP("fd00:ec2::254"),
	net.ParseIP("100.100.100.200"),
}

// probeNAT64Prefix is 64:ff9b::/96 (RFC 6052): on a NAT64 network such an address
// reaches the IPv4 address in its last four bytes.
var probeNAT64Prefix = net.ParseIP("64:ff9b::")[:12]

// rendezvousProbeIPAllowed mirrors rendezvousIPAllowed with loopback allowed,
// as on servers and desktops (a rendezvous may run on the same host).
func rendezvousProbeIPAllowed(ip net.IP) bool {
	if len(ip) == net.IPv6len && bytes.HasPrefix(ip, probeNAT64Prefix) {
		ip = ip[12:] // judge the IPv4 address it leads to
	}
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
	}
	for _, m := range probeMetadataIPs {
		if ip.Equal(m) {
			return false
		}
	}
	return !(ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast())
}

var rendezvousProbeHTTP = &http.Client{
	Timeout: rendezvousProbeTimeout,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
	Transport: &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout: rendezvousProbeTimeout,
			Control: func(network, address string, c syscall.RawConn) error {
				host, _, err := net.SplitHostPort(address)
				if err != nil {
					return err
				}
				if ip := net.ParseIP(host); ip == nil || !rendezvousProbeIPAllowed(ip) {
					return fmt.Errorf("%s: %w", host, errRendezvousProbeTarget)
				}
				return markOwnDial(network, address, c)
			},
		}).DialContext,
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: rendezvousProbeTimeout,
		DisableKeepAlives:   true,
	},
}

type rendezvousProbeReply struct {
	code     int
	header   http.Header
	body     []byte
	duration time.Duration
}

// rendezvousProbePost sends one POST carrying cred the way a node does:
// "user:pass" as HTTP Basic, anything else as a Bearer token.
func rendezvousProbePost(target, cred string, body []byte) (rendezvousProbeReply, error) {
	req, err := http.NewRequest(http.MethodPost, target, strings.NewReader(string(body)))
	if err != nil {
		return rendezvousProbeReply{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	if cred = strings.TrimSpace(cred); cred != "" {
		if user, pass, basic := strings.Cut(cred, ":"); basic {
			req.SetBasicAuth(user, pass)
		} else {
			req.Header.Set("Authorization", "Bearer "+cred)
		}
	}
	start := time.Now()
	resp, err := rendezvousProbeHTTP.Do(req)
	if err != nil {
		return rendezvousProbeReply{}, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	return rendezvousProbeReply{code: resp.StatusCode, header: resp.Header, body: b, duration: time.Since(start)}, nil
}

// probeRendezvous tests one server with one credential ("" = none).
func probeRendezvous(server, cred string) rendezvousProbeResult {
	if strings.TrimSpace(server) == "" {
		return probeFail("Enter the server's address first, for example https://rv.example.com.")
	}
	base, err := rendezvousProbeBase(server)
	if err != nil {
		if errors.Is(err, errRendezvousProbeTarget) {
			return probeFail("Nodes won't contact that address: it is link-local, multicast or unspecified.")
		}
		return probeFail("That address can't be used: " + err.Error() + ".")
	}
	cred = strings.TrimSpace(cred)

	r, err := rendezvousProbePost(base+"/api/auth-check", cred, nil)
	if err != nil {
		return probeFail(describeRendezvousProbeError(err, base))
	}
	if r.code == http.StatusNotFound {
		// A server from before /api/auth-check: ask it a real (query-only)
		// lookup instead.
		return probeRendezvousLegacy(base, cred)
	}
	return classifyRendezvousProbe(r, cred, base, false)
}

func probeRendezvousLegacy(base, cred string) rendezvousProbeResult {
	id := make([]byte, 20)
	_, _ = rand.Read(id)
	// No endpoint: the server answers with the (empty) peer list of a random
	// network and records nothing.
	body, _ := json.Marshal(map[string]string{"network": hex.EncodeToString(id), "endpoint": "", "peer_id": ""})
	r, err := rendezvousProbePost(base+"/api/rendezvous", cred, body)
	if err != nil {
		return probeFail(describeRendezvousProbeError(err, base))
	}
	return classifyRendezvousProbe(r, cred, base, true)
}

// classifyRendezvousProbe turns a reply into a message. legacy = the reply
// came from /api/rendezvous on a server without /api/auth-check.
func classifyRendezvousProbe(r rendezvousProbeReply, cred, base string, legacy bool) rendezvousProbeResult {
	switch {
	case r.code == http.StatusOK:
		if legacy {
			var v struct {
				Peers *[]string `json:"peers"`
			}
			if json.Unmarshal(r.body, &v) != nil || v.Peers == nil {
				return probeFail(notARendezvousServer)
			}
			return probeOK("Working. The server answered a lookup"+signInNote(cred, nil)+
				". It is an older version: updating it is recommended.", r.duration)
		}
		var v struct {
			OK           bool  `json:"ok"`
			AuthRequired *bool `json:"auth_required"`
		}
		if json.Unmarshal(r.body, &v) != nil || !v.OK {
			return probeFail(notARendezvousServer)
		}
		return probeOK("Working. The server answered"+signInNote(cred, v.AuthRequired)+".", r.duration)

	case r.code == http.StatusUnauthorized:
		msg := "The server is up, but it rejected this sign-in. Check the username and password, or the token."
		if cred == "" {
			msg = "The server is up, but it requires a sign-in. Enter its username and password, or its token."
		}
		if !strings.Contains(strings.ToLower(r.header.Get("WWW-Authenticate")), "apgo-rendezvous") {
			msg += " (The refusal didn't come from an APGO rendezvous server: a proxy in front of it may want its own login, or the address may be wrong.)"
		}
		return probeFail(msg)

	case r.code == http.StatusNotFound:
		return probeFail("Nothing at this address answers as a rendezvous server (HTTP 404). Check the address; if the server sits behind a proxy under a path, include that path.")

	case r.code >= 300 && r.code < 400:
		msg := fmt.Sprintf("The server redirected the request (HTTP %d), and nodes don't follow redirects.", r.code)
		if loc, err := url.Parse(r.header.Get("Location")); err == nil && loc.Scheme == "https" && strings.HasPrefix(base, "http://") {
			msg += " It wants HTTPS: change the address to start with https://."
		} else {
			msg += " Use the address it redirects to (check http:// vs https:// and any trailing path)."
		}
		return probeFail(msg)

	case r.code == http.StatusTooManyRequests:
		return probeWarn("The server is up, but it is rate-limiting this machine right now. Wait a minute and test again.")

	case r.code == http.StatusBadGateway || r.code == http.StatusServiceUnavailable || r.code == http.StatusGatewayTimeout:
		return probeFail(fmt.Sprintf("A proxy answered for this address, but the rendezvous server behind it isn't responding (HTTP %d).", r.code))
	}
	return probeFail(fmt.Sprintf("Unexpected reply (HTTP %d). Is this the rendezvous server's address?", r.code))
}

const notARendezvousServer = "Something answered at this address, but it isn't an APGO rendezvous server. Check the address and its path."

// signInNote describes the sign-in part of a working result. authRequired is
// nil when the server did not say.
func signInNote(cred string, authRequired *bool) string {
	switch {
	case authRequired != nil && !*authRequired && cred != "":
		return " and needs no sign-in, so the one entered here isn't used"
	case authRequired != nil && !*authRequired:
		return "; it is open, with no sign-in"
	case cred != "":
		return " and accepted the sign-in"
	}
	return ""
}

// describeRendezvousProbeError explains a failure to get any HTTP reply.
func describeRendezvousProbeError(err error, base string) string {
	var dnsErr *net.DNSError
	var certErr *tls.CertificateVerificationError
	var hostErr x509.HostnameError
	var authErr x509.UnknownAuthorityError
	var invalidErr x509.CertificateInvalidError
	var recErr tls.RecordHeaderError
	var netErr net.Error
	switch {
	case errors.Is(err, errRendezvousProbeTarget):
		return "Nodes won't contact that address: its name resolves to a link-local, multicast or unspecified address."
	case errors.As(err, &dnsErr):
		return "Couldn't find the host " + dnsErr.Name + ". Check the spelling, and that its DNS record exists."
	case errors.As(err, &hostErr):
		return "The server's HTTPS certificate is for a different name than the one in the address."
	case errors.As(err, &authErr):
		return "The server's HTTPS certificate isn't from a trusted authority (self-signed?). Nodes will refuse it too."
	case errors.As(err, &invalidErr):
		return "The server's HTTPS certificate isn't valid (expired, or not yet valid). Nodes will refuse it too."
	case errors.As(err, &certErr):
		return "The server's HTTPS certificate couldn't be verified. Nodes will refuse it too."
	case errors.As(err, &recErr) || strings.Contains(err.Error(), "server gave HTTP response to HTTPS client"):
		return "The server didn't answer HTTPS on that port. If it serves plain HTTP, use http://; otherwise check the port."
	case errors.Is(err, syscall.ECONNREFUSED):
		return "Connection refused: the host is reachable, but nothing is listening on that port."
	case errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETUNREACH):
		return "No route to that host from this machine. Check the address and this machine's network."
	case errors.As(err, &netErr) && netErr.Timeout():
		return fmt.Sprintf("No answer within %d seconds. The server may be down, or a firewall may be dropping the connection.",
			int(rendezvousProbeTimeout/time.Second))
	}
	// Keep the detail, but not the full URL Go puts in front of it.
	msg := err.Error()
	var uerr *url.Error
	if errors.As(err, &uerr) {
		msg = uerr.Err.Error()
	}
	return "Couldn't connect to " + base + ": " + msg + "."
}

// rendezvousTestCredential reads a panel's sign-in boxes the way saving them
// would, so the test checks what will actually be used:
//
//   - kind "token": the token box (or, for an older form, the username box);
//   - kind "basic": "user:pass";
//   - kind "": the setup form's single box pair, a token alone in the
//     username box or username + password.
//
// With useSaved (a panel whose blank box means "keep the saved one"), blank
// boxes, or a username unchanged from the saved one with no password, test
// the saved credential.
func rendezvousTestCredential(kind, user, pass, token string, useSaved bool, saved string) (string, error) {
	user, pass, token = strings.TrimSpace(user), strings.TrimSpace(pass), strings.TrimSpace(token)
	saved = strings.TrimSpace(saved)
	savedUser, _, savedBasic := strings.Cut(saved, ":")

	switch kind {
	case "token":
		if token == "" {
			token = user
		}
		if token == "" && useSaved && saved != "" && !savedBasic {
			return saved, nil
		}
		if strings.Contains(token, ":") {
			return "", fmt.Errorf("a token can't contain \":\" (it would be read as username:password)")
		}
		return token, nil
	case "basic":
		if strings.Contains(user, ":") {
			return "", fmt.Errorf("a username can't contain \":\"")
		}
		switch {
		case user == "" && pass == "":
			if useSaved && savedBasic {
				return saved, nil
			}
			return "", nil
		case pass == "" && useSaved && savedBasic && user == savedUser:
			return saved, nil
		case user == "" || pass == "":
			return "", fmt.Errorf("enter both the username and the password, or choose Token")
		}
		return user + ":" + pass, nil
	}
	// Setup form: one username-or-token box and a password box.
	switch {
	case user == "" && pass == "":
		if useSaved {
			return saved, nil
		}
		return "", nil
	case user == "":
		return "", fmt.Errorf("a password needs a username (or put a token in the username box alone)")
	case strings.Contains(user, ":"):
		return "", fmt.Errorf("a username can't contain \":\"")
	case pass == "":
		if useSaved && savedBasic && user == savedUser {
			return saved, nil
		}
		return user, nil
	}
	return user + ":" + pass, nil
}
