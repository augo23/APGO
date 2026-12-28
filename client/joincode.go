package main

// joincode.go is the JOIN CODE: everything a device needs to join a network,
// in one string. It is the join QR's JSON in a form that survives copy and
// paste, so computers and containers, which have no camera, can join the same
// way phones do. Shared verbatim by client/, admin/ and desktop/.
//
// Its most important field is admin_key_fp, the fingerprint of the network
// admin key. A device that joins with it knows its admin before it talks to
// anyone. A device given only the network name and PSK does not, and must not
// take a peer's word for it (client/adminpin.go).
//
// A join code contains the PSK. Treat it like a password.

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"regexp"
	"strings"
)

// joinCodePrefix marks a text join code: the prefix, then the base64url of
// the JSON a join QR carries.
const joinCodePrefix = "apgo-join:"

// maxJoinCodeLen bounds what a paste box or the environment may hand us.
const maxJoinCodeLen = 32 << 10

// joinPayload carries the full crypto profile (cipher and post-quantum
// settings), not just the PSK: all of it must match on every node or
// handshakes fail silently. The mobile apps parse the same JSON.
type joinPayload struct {
	Kind              string   `json:"kind"` // "apgo-join"
	NetworkName       string   `json:"network_name"`
	PSK               string   `json:"psk"`
	OverlayCIDR       string   `json:"overlay_cidr,omitempty"`
	RendezvousServers []string `json:"rendezvous_servers,omitempty"`
	// RendezvousAuth is "user:pass" or a bare token. The credential travels
	// with the servers: one that needs it is useless without it.
	RendezvousAuth string   `json:"rendezvous_auth,omitempty"`
	Trackers       []string `json:"trackers,omitempty"` // this network's top trackers
	Cipher         string   `json:"cipher,omitempty"`   // "chacha" or "aesgcm"
	PostQuantum    *bool    `json:"post_quantum,omitempty"`
	PQAuth         *bool    `json:"pq_auth,omitempty"`
	// AdminKeyFP pins the network admin key ("sha256:..."): the device refuses
	// any other admin key a peer offers. Empty while the network has none.
	AdminKeyFP string `json:"admin_key_fp,omitempty"`
	// ZeroTrust: the device needs an admin-signed certificate to be admitted
	// and applies zero-trust rules from its first packet. Needs AdminKeyFP.
	ZeroTrust bool `json:"zero_trust,omitempty"`
}

var joinFPRE = regexp.MustCompile(`^sha256:[A-Za-z0-9_-]{43}$`)

// encodeJoinCode turns the QR's JSON into a text join code.
func encodeJoinCode(payload []byte) string {
	return joinCodePrefix + base64.RawURLEncoding.EncodeToString(payload)
}

// parseJoinCode reads a join code, or the raw JSON of a join QR. Whitespace is
// ignored, since mail and chat programs wrap long lines. Anything that would
// leave the device less protected than the code intended is an error: a
// damaged fingerprint must not turn into "no fingerprint".
func parseJoinCode(s string) (joinPayload, error) {
	var jp joinPayload
	s = strings.TrimSpace(s)
	if s == "" {
		return jp, errors.New("the join code is empty")
	}
	if len(s) > maxJoinCodeLen {
		return jp, errors.New("that is too long to be a join code")
	}
	raw := []byte(s)
	if !strings.HasPrefix(s, "{") {
		s = strings.Join(strings.Fields(s), "")
		if !strings.HasPrefix(s, joinCodePrefix) {
			return jp, errors.New("that is not an APGO join code (it starts with " + joinCodePrefix + ")")
		}
		b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(strings.TrimPrefix(s, joinCodePrefix), "="))
		if err != nil {
			return jp, errors.New("the join code is damaged or incomplete: copy it again")
		}
		raw = b
	}
	if err := json.Unmarshal(raw, &jp); err != nil {
		return joinPayload{}, errors.New("the join code is damaged or incomplete: copy it again")
	}
	if err := jp.check(); err != nil {
		return joinPayload{}, err
	}
	return jp, nil
}

func (jp joinPayload) check() error {
	if jp.Kind != "" && jp.Kind != "apgo-join" {
		return errors.New("that is not an APGO join code")
	}
	if strings.TrimSpace(jp.NetworkName) == "" || !strings.HasPrefix(jp.PSK, "base64:") {
		return errors.New("the join code has no network name or key")
	}
	if jp.OverlayCIDR != "" {
		if _, _, err := net.ParseCIDR(jp.OverlayCIDR); err != nil {
			return errors.New("the join code has an invalid overlay subnet")
		}
	}
	switch jp.Cipher {
	case "", "chacha", "aesgcm":
	default:
		return errors.New("the join code asks for a cipher this version does not have: update APGO")
	}
	if jp.AdminKeyFP != "" && !joinFPRE.MatchString(jp.AdminKeyFP) {
		return errors.New("the join code has an invalid admin key fingerprint")
	}
	if jp.ZeroTrust && jp.AdminKeyFP == "" {
		return errors.New("the join code is for a zero-trust network but names no admin key")
	}
	return nil
}
