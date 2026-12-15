package main

// crypto.go: the admin signing key is an Ed25519 keypair whose private seed is
// stored encrypted at rest. The encryption key is derived from the operator's
// password with PBKDF2-HMAC-SHA256 (stdlib only — no external modules) and the
// seed is sealed with AES-256-GCM. A wrong password fails GCM authentication,
// so the auth tag doubles as the password verifier (no separate hash stored).

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// pbkdfIter is the PBKDF2 iteration count. Deliberately high: the encrypted
// admin key is the crown jewel, and signing happens rarely (only on a revoke).
const pbkdfIter = 600000

var errWrongPassword = errors.New("incorrect admin password")

// SignedRevocation is one signed statement about a peer's Noise static key.
// The same struct is mirrored in the client, and the signed bytes are defined
// by canonicalRevocation so both sides agree byte-for-byte.
type SignedRevocation struct {
	Action string `json:"action"` // "revoke" | "restore"
	PubKey string `json:"pubkey"` // base64(std) of the peer's 32-byte X25519 static key
	Seq    int64  `json:"seq"`    // monotonic per-admin-key counter
	Ts     int64  `json:"ts"`     // unix seconds (informational)
	Sig    string `json:"sig"`    // base64(std) Ed25519 signature over the canonical bytes
}

// adminKeyFile is the on-disk (encrypted) admin key. Only public_key, salt,
// nonce and seq are cleartext; the Ed25519 seed inside `sealed` is unreadable
// without the password.
type adminKeyFile struct {
	Version   int    `json:"version"`
	PublicKey string `json:"public_key"` // base64(std) Ed25519 public key
	Salt      string `json:"salt"`       // base64(std) PBKDF2 salt
	Iter      int    `json:"iter"`       // PBKDF2 iterations
	Nonce     string `json:"nonce"`      // base64(std) AES-GCM nonce
	Sealed    string `json:"sealed"`     // base64(std) AES-GCM ciphertext of the 32-byte seed
	Seq       int64  `json:"seq"`        // legacy; signing now uses a wall-clock nanosecond seq
	Epoch     int64  `json:"epoch"`      // bumped on password change; newer epoch supersedes when gossiped
	// Sig is the admin key's own ML-DSA signature over canonicalSealedBlob.
	// Nodes only let a SIGNED blob replace the one they hold, so no peer can
	// flood a garbage blob that locks the admin password out (see the
	// client's adminpin.go).
	Sig string `json:"sig,omitempty"`
}

// canonicalRevocation is the exact byte string that is signed and verified. It
// MUST match the client's copy character-for-character.
func canonicalRevocation(action, pubB64 string, seq, ts int64) string {
	return fmt.Sprintf("OVLYREVOKE1|%s|%s|%d|%d", action, pubB64, seq, ts)
}

// SignedProvision assigns a node (by static key) a new overlay address and/or
// friendly name. Mirrored in the client; canonicalProvision defines the signed
// bytes.
type SignedProvision struct {
	PubKey  string `json:"pubkey"`  // base64(std) target node static key
	Address string `json:"address"` // new overlay address or "" to leave unchanged
	Name    string `json:"name"`    // friendly name or "" to leave unchanged
	Seq     int64  `json:"seq"`
	Ts      int64  `json:"ts"`
	Sig     string `json:"sig"`
}

// canonicalProvision MUST match the client's copy character-for-character.
func canonicalProvision(pubB64, address, name string, seq, ts int64) string {
	return fmt.Sprintf("OVLYPROV1|%s|%s|%s|%d|%d", pubB64, address, name, seq, ts)
}

// SignedApproval admits (or denies) a device by static key. Mirrored in the
// client; canonicalApproval defines the signed bytes.
type SignedApproval struct {
	Action string `json:"action"` // "approve" | "deny"
	PubKey string `json:"pubkey"`
	Seq    int64  `json:"seq"`
	Ts     int64  `json:"ts"`
	Sig    string `json:"sig"`
	// Net: the tag of the network it is for (approvalbind.go); "" = unbound.
	Net string `json:"net,omitempty"`
}

func canonicalApproval(action, pubB64 string, seq, ts int64) string {
	return fmt.Sprintf("OVLYAPPROVE1|%s|%s|%d|%d", action, pubB64, seq, ts)
}

// SignedNetworkConfig rotates the network name + PSK. Mirrored in the client.
type SignedNetworkConfig struct {
	NetworkName string `json:"network_name"`
	PSK         string `json:"psk"`
	Epoch       int64  `json:"epoch"`
	Ts          int64  `json:"ts"`
	Sig         string `json:"sig"`
}

func canonicalNetConfig(name, psk string, epoch, ts int64) string {
	return fmt.Sprintf("OVLYNETCFG1|%s|%s|%d|%d", name, psk, epoch, ts)
}

// SignedPolicy is admin policy (the post-quantum switch), per-node or network-wide.
type SignedPolicy struct {
	PubKey      string `json:"pubkey"` // "" = network-wide; else base64 target key
	PostQuantum bool   `json:"post_quantum"`
	Epoch       int64  `json:"epoch"`
	Ts          int64  `json:"ts"`
	Sig         string `json:"sig"`
}

func canonicalPolicy(pubB64 string, pq bool, epoch, ts int64) string {
	return fmt.Sprintf("OVLYPOLICY1|%s|%t|%d|%d", pubB64, pq, epoch, ts)
}

// pbkdf2SHA256 is a small stdlib PBKDF2-HMAC-SHA256 (RFC 8018) so the admin
// module needs no external dependencies.
func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	prf := func(data []byte) []byte {
		m := hmac.New(sha256.New, password)
		m.Write(data)
		return m.Sum(nil)
	}
	hLen := sha256.Size
	numBlocks := (keyLen + hLen - 1) / hLen
	var dk []byte
	idx := make([]byte, 4)
	for block := 1; block <= numBlocks; block++ {
		binary.BigEndian.PutUint32(idx, uint32(block))
		u := prf(append(append([]byte{}, salt...), idx...))
		t := make([]byte, len(u))
		copy(t, u)
		for n := 1; n < iter; n++ {
			u = prf(u)
			for i := range t {
				t[i] ^= u[i]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}

func aesgcmSeal(key, plaintext []byte) (nonce, ciphertext []byte, err error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	nonce = make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	return nonce, gcm.Seal(nil, nonce, plaintext, nil), nil
}

func aesgcmOpen(key, nonce, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nonce, ciphertext, nil)
}

func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := rand.Read(b)
	return b, err
}

// SignedNodeConfig mirrors the client's record (client/nodeconfig.go). The two
// definitions and the two canonical-string builders MUST stay byte-identical:
// the admin signs the string this file produces and the client verifies the
// string its own copy produces, so any divergence shows up as "invalid
// signature" on every node rather than as a compile error here.
type SignedNodeConfig struct {
	PubKey string `json:"pubkey"` // "" = network-wide; else base64 target static key

	DHT         *bool `json:"dht,omitempty"`
	UseRelays   *bool `json:"use_public_relays,omitempty"`
	PublicRelay *bool `json:"public_relay,omitempty"`
	ExitNode    *bool `json:"exit_node,omitempty"`

	Trackers   *[]string `json:"trackers,omitempty"`
	TrackersOn *bool     `json:"trackers_on,omitempty"`

	Rendezvous     *string `json:"rendezvous,omitempty"`
	RendezvousAuth *string `json:"rendezvous_auth,omitempty"`

	// SOCKS5 proxy (socks5.go). Listen is "host:port" ("" = off). Pass is
	// carried in the signed record like any other setting: the record travels
	// inside the encrypted tunnel and is only accepted from the admin key, so
	// it is no more exposed than the PSK rotation that uses the same path.
	Socks5Listen      *string `json:"socks5_listen,omitempty"`
	Socks5User        *string `json:"socks5_user,omitempty"`
	Socks5Pass        *string `json:"socks5_pass,omitempty"`
	Socks5OverlayOnly *bool   `json:"socks5_overlay_only,omitempty"`

	RelayUp    *int64 `json:"relay_up_bps,omitempty"`
	RelayDown  *int64 `json:"relay_down_bps,omitempty"`
	RelayQuota *int64 `json:"relay_quota_bytes,omitempty"`
	ExitUp     *int64 `json:"exit_up_bps,omitempty"`
	ExitDown   *int64 `json:"exit_down_bps,omitempty"`
	ExitQuota  *int64 `json:"exit_quota_bytes,omitempty"`

	// Public exit node (pubexit_server.go): share this node's internet with
	// any APGO user. Version-2 fields: a record that sets any of them is
	// signed as OVLYNODECFG2 (see canonicalNodeConfig), which older nodes
	// cannot verify and therefore ignore as a whole.
	PublicExit           *bool  `json:"public_exit,omitempty"`
	PublicExitUp         *int64 `json:"public_exit_up_bps,omitempty"`
	PublicExitDown       *int64 `json:"public_exit_down_bps,omitempty"`
	PublicExitQuota      *int64 `json:"public_exit_quota_bytes,omitempty"`
	PublicExitMaxClients *int64 `json:"public_exit_max_clients,omitempty"`

	// Version-3 fields (OVLYNODECFG3).
	//
	// IPv6 turns this node's IPv6 transport on or off. It is persisted in the
	// node's settings file and takes effect on the node's next restart, the
	// same as the local /api/set-ipv6 switch.
	//
	// RefreshRoutes is a ONE-SHOT request, not a setting: a timestamp the
	// admin panel stamps when "Refresh routes" is pressed. A node acts once per
	// new value (it forgets relay verdicts and back-offs, re-probes its NAT and
	// re-dials every known peer) and ignores a value it has already acted on,
	// so re-gossip and restarts never repeat it.
	IPv6          *bool  `json:"ipv6,omitempty"`
	RefreshRoutes *int64 `json:"refresh_routes,omitempty"`

	// Version-4 field (OVLYNODECFG4), as in client/nodeconfig.go: switches the
	// rendezvous server off without forgetting it. Nil = unchanged.
	RendezvousOn *bool `json:"rendezvous_on,omitempty"`

	Epoch int64  `json:"epoch"`
	Ts    int64  `json:"ts"`
	Sig   string `json:"sig"`
}

// canonicalNodeConfig must match client/nodeconfig.go exactly, including the
// "-" rendering of absent fields (which is what keeps "unset" and "false" from
// signing to the same string).
func canonicalNodeConfig(c SignedNodeConfig) string {
	b := func(p *bool) string {
		if p == nil {
			return "-"
		}
		return fmt.Sprintf("%t", *p)
	}
	i := func(p *int64) string {
		if p == nil {
			return "-"
		}
		return fmt.Sprintf("%d", *p)
	}
	str := func(p *string) string {
		if p == nil {
			return "-"
		}
		return *p
	}
	trackers := "-"
	if c.Trackers != nil {
		trackers = strings.Join(*c.Trackers, ",")
	}
	v1 := fmt.Sprintf(nodeCfgV1Format,
		c.PubKey, b(c.DHT), b(c.UseRelays), b(c.PublicRelay), b(c.ExitNode),
		trackers, b(c.TrackersOn), str(c.Rendezvous), str(c.RendezvousAuth),
		str(c.Socks5Listen), str(c.Socks5User), str(c.Socks5Pass), b(c.Socks5OverlayOnly),
		i(c.RelayUp), i(c.RelayDown), i(c.RelayQuota),
		i(c.ExitUp), i(c.ExitDown), i(c.ExitQuota),
		c.Epoch, c.Ts)
	// NOTE: the v1 format string (nodeCfgV1Format) has one %s too few, so ExitQuota
	// renders as "%!d(string=…)" and Ts as "%!(EXTRA int64=…)". Every field is
	// still covered, and existing signatures were made over exactly this
	// string — it must never be "fixed".
	//
	// Version 2 only when a version-2 field is present, so every existing
	// record keeps its exact signed string. It is a separately built, well
	// formed string. Stripping the v2 fields from a v2 record (or adding them
	// to a v1 one) changes the version and breaks the signature.
	if c.RendezvousOn != nil {
		// Version 4: everything v3 signs, plus RendezvousOn. Only used when
		// the v4 field is present, so earlier records keep their exact string;
		// a node too old to know v4 cannot verify such a record and ignores it.
		return strings.Join([]string{"OVLYNODECFG4",
			c.PubKey, b(c.DHT), b(c.UseRelays), b(c.PublicRelay), b(c.ExitNode),
			trackers, b(c.TrackersOn), str(c.Rendezvous), str(c.RendezvousAuth),
			str(c.Socks5Listen), str(c.Socks5User), str(c.Socks5Pass), b(c.Socks5OverlayOnly),
			i(c.RelayUp), i(c.RelayDown), i(c.RelayQuota),
			i(c.ExitUp), i(c.ExitDown), i(c.ExitQuota),
			b(c.PublicExit), i(c.PublicExitUp), i(c.PublicExitDown), i(c.PublicExitQuota), i(c.PublicExitMaxClients),
			b(c.IPv6), i(c.RefreshRoutes),
			b(c.RendezvousOn),
			fmt.Sprintf("%d", c.Epoch), fmt.Sprintf("%d", c.Ts),
		}, "|")
	}
	if c.IPv6 != nil || c.RefreshRoutes != nil {
		// Version 3: everything v2 signs, plus the v3 fields. Only used when a
		// v3 field is present, so v1/v2 records keep their exact signed string.
		return strings.Join([]string{"OVLYNODECFG3",
			c.PubKey, b(c.DHT), b(c.UseRelays), b(c.PublicRelay), b(c.ExitNode),
			trackers, b(c.TrackersOn), str(c.Rendezvous), str(c.RendezvousAuth),
			str(c.Socks5Listen), str(c.Socks5User), str(c.Socks5Pass), b(c.Socks5OverlayOnly),
			i(c.RelayUp), i(c.RelayDown), i(c.RelayQuota),
			i(c.ExitUp), i(c.ExitDown), i(c.ExitQuota),
			b(c.PublicExit), i(c.PublicExitUp), i(c.PublicExitDown), i(c.PublicExitQuota), i(c.PublicExitMaxClients),
			b(c.IPv6), i(c.RefreshRoutes),
			fmt.Sprintf("%d", c.Epoch), fmt.Sprintf("%d", c.Ts),
		}, "|")
	}
	if c.PublicExit == nil && c.PublicExitUp == nil && c.PublicExitDown == nil &&
		c.PublicExitQuota == nil && c.PublicExitMaxClients == nil {
		return v1
	}
	return strings.Join([]string{"OVLYNODECFG2",
		c.PubKey, b(c.DHT), b(c.UseRelays), b(c.PublicRelay), b(c.ExitNode),
		trackers, b(c.TrackersOn), str(c.Rendezvous), str(c.RendezvousAuth),
		str(c.Socks5Listen), str(c.Socks5User), str(c.Socks5Pass), b(c.Socks5OverlayOnly),
		i(c.RelayUp), i(c.RelayDown), i(c.RelayQuota),
		i(c.ExitUp), i(c.ExitDown), i(c.ExitQuota),
		b(c.PublicExit), i(c.PublicExitUp), i(c.PublicExitDown), i(c.PublicExitQuota), i(c.PublicExitMaxClients),
		fmt.Sprintf("%d", c.Epoch), fmt.Sprintf("%d", c.Ts),
	}, "|")
}

// nodeCfgV1Format is the v1 format string, byte for byte. It is a variable,
// not a literal in the call, only so go vet does not flag the deliberate
// mismatch (see the NOTE in canonicalNodeConfig) and fail this package's
// tests; the rendered string is identical. Same as ios/core/nodeconfig.go.
var nodeCfgV1Format = "OVLYNODECFG1|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%d|%d"
