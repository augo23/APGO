package main

// ztsign.go is the ZERO-TRUST signing side, shared verbatim by the container
// admin panel (admin/) and the desktop app (desktop/); each supplies the few
// hooks in its ztglue.go. The verifying side is client/ztcore.go, and the
// canonical strings below MUST match it byte for byte (zt_canonical_test.go
// pins them).
//
// What lives here:
//
//   - this device's DELEGATE KEY: an ML-DSA-65 admin key of its own, certified
//     by the network's root admin key. Day-to-day signing uses it, so the
//     root key (and its password) can stay offline. The container keeps its
//     key in a file only its owner can read, so it can renew certificates
//     unattended; the desktop encrypts its key with a passphrase chosen for
//     that device.
//   - signing of delegations, the zero-trust mode switch, access rules and
//     device certificates, and the routing of every OTHER admin signature
//     through adminSignB64, which prefers the delegate key.
//   - automatic certificate renewal (when the delegate key needs no passphrase).
//   - the /zero-trust page and its API.

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// --- records (mirror client/ztcore.go) ----------------------------------------

type SignedDelegation struct {
	Action      string `json:"action"`
	DelegatePub string `json:"delegate_pub"`
	Name        string `json:"name"`
	NotBefore   int64  `json:"not_before"`
	NotAfter    int64  `json:"not_after"`
	Serial      int64  `json:"serial"`
	Net         string `json:"net"` // network tag (netbind.go): valid only on that network
	Sig         string `json:"sig"`
}

type SignedDeviceCert struct {
	PubKey    string   `json:"pubkey"`
	OverlayIP string   `json:"overlay_ip"`
	Name      string   `json:"name"`
	Tags      []string `json:"tags"`
	Exit      bool     `json:"exit"`
	NotBefore int64    `json:"not_before"`
	NotAfter  int64    `json:"not_after"`
	Serial    int64    `json:"serial"`
	Net       string   `json:"net"` // network tag (netbind.go): valid only on that network
	Sig       string   `json:"sig"`
}

type SignedZTMode struct {
	Enabled      bool   `json:"enabled"`
	EnforceAfter int64  `json:"enforce_after"`
	CertLifetime int64  `json:"cert_lifetime"`
	Epoch        int64  `json:"epoch"`
	Ts           int64  `json:"ts"`
	Net          string `json:"net"` // network tag (netbind.go): valid only on that network
	Sig          string `json:"sig"`
}

type ACLRule struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Proto string `json:"proto"`
	Ports string `json:"ports"`
}

type SignedACL struct {
	Rules []ACLRule `json:"rules"`
	Epoch int64     `json:"epoch"`
	Ts    int64     `json:"ts"`
	Net   string    `json:"net"` // network tag (netbind.go): valid only on that network
	Sig   string    `json:"sig"`
}

var ztSigEnvelope = []byte("OVLYDLG1")

const ztDefaultCertLifetime = ztNewNetworkCertDays * 24 * time.Hour

func ztField(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "%", "%25"), "|", "%7C")
}

func canonicalDelegation(d SignedDelegation) string {
	return fmt.Sprintf("OVLYDELEG2|%s|%s|%s|%s|%d|%d|%d",
		d.Net, d.Action, d.DelegatePub, ztField(d.Name), d.NotBefore, d.NotAfter, d.Serial)
}

func canonicalDeviceCert(c SignedDeviceCert) string {
	exit := 0
	if c.Exit {
		exit = 1
	}
	return fmt.Sprintf("OVLYCERT2|%s|%s|%s|%s|%s|%d|%d|%d|%d",
		c.Net, c.PubKey, c.OverlayIP, ztField(c.Name), strings.Join(normalizeTags(c.Tags), ","),
		exit, c.NotBefore, c.NotAfter, c.Serial)
}

func canonicalZTMode(m SignedZTMode) string {
	return fmt.Sprintf("OVLYZTMODE2|%s|%t|%d|%d|%d|%d", m.Net, m.Enabled, m.EnforceAfter, m.CertLifetime, m.Epoch, m.Ts)
}

func canonicalACL(a SignedACL) string {
	parts := make([]string, 0, len(a.Rules))
	for _, r := range a.Rules {
		parts = append(parts, r.From+">"+r.To+">"+r.Proto+">"+r.Ports)
	}
	return fmt.Sprintf("OVLYACL2|%s|%d|%d|%s", a.Net, a.Epoch, a.Ts, strings.Join(parts, ";"))
}

func normalizeTags(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, t := range in {
		t = strings.ToLower(strings.TrimSpace(t))
		if !validTag(t) || seen[t] {
			continue
		}
		seen[t] = true
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

func validTag(t string) bool {
	if t == "" || len(t) > 32 {
		return false
	}
	for _, c := range t {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

func validACLRule(r ACLRule) error {
	sel := func(s string, allowInternet bool) bool {
		switch {
		case s == "*":
			return true
		case s == "internet":
			return allowInternet
		case strings.HasPrefix(s, "tag:"):
			return validTag(s[4:])
		case strings.HasPrefix(s, "ip:"):
			ip := net.ParseIP(s[3:])
			return ip != nil && ip.To4() != nil && ip.To4().String() == s[3:]
		}
		return false
	}
	if !sel(r.From, false) {
		return fmt.Errorf("bad 'from' %q (use *, tag:NAME or ip:A.B.C.D)", r.From)
	}
	if !sel(r.To, true) {
		return fmt.Errorf("bad 'to' %q (use *, tag:NAME, ip:A.B.C.D or internet)", r.To)
	}
	switch r.Proto {
	case "*", "tcp", "udp", "icmp":
	default:
		return fmt.Errorf("bad protocol %q (use *, tcp, udp or icmp)", r.Proto)
	}
	if r.Ports == "*" {
		return nil
	}
	if r.Ports == "" {
		return errors.New("empty port list (use * for any)")
	}
	for _, p := range strings.Split(r.Ports, ",") {
		lo, hi, isRange := strings.Cut(p, "-")
		a, err := strconv.ParseUint(lo, 10, 16)
		if err != nil || a == 0 {
			return fmt.Errorf("bad port %q", p)
		}
		if isRange {
			if b, err := strconv.ParseUint(hi, 10, 16); err != nil || b < a {
				return fmt.Errorf("bad port range %q", p)
			}
		}
	}
	return nil
}

// parseACLText parses one rule per line: "FROM -> TO PROTO PORTS", e.g.
//
//	tag:phone -> tag:server tcp 22,443
//	* -> * icmp *
//	tag:laptop -> internet * *
//
// Blank lines and lines starting with # are ignored.
func parseACLText(text string) ([]ACLRule, error) {
	var rules []ACLRule
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		from, rest, ok := strings.Cut(line, "->")
		f := strings.Fields(rest)
		if !ok || len(f) != 3 {
			return nil, fmt.Errorf("line %d: expected \"FROM -> TO PROTO PORTS\"", i+1)
		}
		r := ACLRule{From: strings.TrimSpace(from), To: f[0], Proto: strings.ToLower(f[1]), Ports: f[2]}
		if err := validACLRule(r); err != nil {
			return nil, fmt.Errorf("line %d: %v", i+1, err)
		}
		rules = append(rules, r)
	}
	return rules, nil
}

func aclText(rules []ACLRule) string {
	var b strings.Builder
	for _, r := range rules {
		fmt.Fprintf(&b, "%s -> %s %s %s\n", r.From, r.To, r.Proto, r.Ports)
	}
	return b.String()
}

// --- this device's delegate key ---------------------------------------------

// delegateKeyRecord is the on-disk delegate key. The public key is kept in
// clear so the panel can show it and check its certification without
// unlocking anything.
type delegateKeyRecord struct {
	Version   int    `json:"version"`
	PublicKey string `json:"public_key"`
	Name      string `json:"name"`
	Encrypted bool   `json:"encrypted"`
	Seed      string `json:"seed,omitempty"` // unencrypted (container)
	Salt      string `json:"salt,omitempty"`
	Iter      int    `json:"iter,omitempty"`
	Nonce     string `json:"nonce,omitempty"`
	Sealed    string `json:"sealed,omitempty"`
}

var delegateMu sync.Mutex

func loadDelegateRecord() (delegateKeyRecord, bool) {
	var d delegateKeyRecord
	b, err := readAppFile(delegateKeyFile())
	if err != nil || json.Unmarshal(b, &d) != nil || d.PublicKey == "" {
		return d, false
	}
	return d, true
}

func saveDelegateRecord(d delegateKeyRecord) error {
	b, err := json.MarshalIndent(d, "", "  ")
	if err != nil {
		return err
	}
	return writeAppFile(delegateKeyFile(), b, 0o600)
}

// createDelegateKey generates this device's delegate key. passphrase is
// required when the build encrypts it (desktop).
func createDelegateKey(name, passphrase string) (string, error) {
	delegateMu.Lock()
	defer delegateMu.Unlock()
	if _, ok := loadDelegateRecord(); ok {
		return "", errors.New("this device already has a delegate key")
	}
	seed := make([]byte, adminSig.SeedSize())
	if _, err := rand.Read(seed); err != nil {
		return "", err
	}
	defer zero(seed)
	raw, err := adminPubFromSeed(seed)
	if err != nil {
		return "", err
	}
	d := delegateKeyRecord{Version: 1, PublicKey: base64.StdEncoding.EncodeToString(raw), Name: name}
	if delegateKeyEncrypted {
		if len(passphrase) < minAdminPasswordLen {
			return "", fmt.Errorf("the device passphrase must be at least %d characters", minAdminPasswordLen)
		}
		salt := make([]byte, 16)
		if _, err := rand.Read(salt); err != nil {
			return "", err
		}
		dk := pbkdf2SHA256([]byte(passphrase), salt, pbkdfIter, 32)
		nonce, sealed, err := aesgcmSeal(dk, seed)
		zero(dk)
		if err != nil {
			return "", err
		}
		d.Encrypted, d.Iter = true, pbkdfIter
		d.Salt = base64.StdEncoding.EncodeToString(salt)
		d.Nonce = base64.StdEncoding.EncodeToString(nonce)
		d.Sealed = base64.StdEncoding.EncodeToString(sealed)
	} else {
		d.Seed = base64.StdEncoding.EncodeToString(seed)
	}
	if err := saveDelegateRecord(d); err != nil {
		return "", err
	}
	ztCertifiedCache.invalidate()
	return d.PublicKey, nil
}

var errWrongPassphrase = errors.New("incorrect device passphrase")

// unlockDelegate returns the delegate seed. The caller MUST zero it.
func unlockDelegate(passphrase string) ([]byte, delegateKeyRecord, error) {
	d, ok := loadDelegateRecord()
	if !ok {
		return nil, d, errors.New("this device has no delegate key")
	}
	if !d.Encrypted {
		seed, err := base64.StdEncoding.DecodeString(d.Seed)
		return seed, d, err
	}
	salt, _ := base64.StdEncoding.DecodeString(d.Salt)
	nonce, _ := base64.StdEncoding.DecodeString(d.Nonce)
	sealed, _ := base64.StdEncoding.DecodeString(d.Sealed)
	iter := d.Iter
	if iter <= 0 {
		iter = pbkdfIter
	}
	dk := pbkdf2SHA256([]byte(passphrase), salt, iter, 32)
	seed, err := aesgcmOpen(dk, nonce, sealed)
	zero(dk)
	if err != nil {
		return nil, d, errWrongPassphrase
	}
	return seed, d, nil
}

// --- the network's zero-trust state, as the local client sees it -------------

type ztRemoteCert struct {
	SignedDeviceCert
	KeyFP     string `json:"key_fp"`
	SignedBy  string `json:"signed_by"`
	Valid     bool   `json:"valid"`
	Revoked   bool   `json:"revoked"`
	ExpiresIn int64  `json:"expires_in"`
}

type ztRemoteDelegation struct {
	SignedDelegation
	FP    string `json:"fp"`
	Valid bool   `json:"valid"`
}

// ztNet is the network tag records signed here carry (the client's
// netbind.go): they are valid only on the network the local client is on.
func ztNet() string { return networkTagOn(mainCtlSocket()) }

type ztRemote struct {
	Active      bool                 `json:"active"`
	Required    bool                 `json:"required"`
	WarnOnly    bool                 `json:"warn_only"`
	TrustDir    bool                 `json:"trust_dir"`
	Mode        *SignedZTMode        `json:"mode"`
	ACL         *SignedACL           `json:"acl"`
	Certs       []ztRemoteCert       `json:"certs"`
	Delegations []ztRemoteDelegation `json:"delegations"`
	SelfPubKey  string               `json:"self_pubkey"`
	Drops       uint64               `json:"drops"`

	// LocalRequired: this node enforces zero trust on its own account.
	LocalRequired bool `json:"local_required"`
	// Trial lists what this node would have blocked so far (client/ztacl.go).
	Trial []struct {
		PubKey string `json:"pubkey"`
		Why    string `json:"why"`
		Last   int64  `json:"last"`
	} `json:"trial"`
	// ModeHolders are the devices known to hold the current mode.
	ModeHolders []string `json:"mode_holders"`
}

func fetchZT() (ztRemote, error) {
	var z ztRemote
	code, body, err := ztCtl("GET", "/api/zt", nil)
	if err != nil {
		return z, fmt.Errorf("could not reach the local client: %w", err)
	}
	if code != http.StatusOK {
		return z, fmt.Errorf("the local client does not support zero trust yet (HTTP %d) — update it", code)
	}
	return z, json.Unmarshal(body, &z)
}

func ztSubmit(kind string, rec any) error {
	b, err := json.Marshal(map[string]any{"kind": kind, "record": rec})
	if err != nil {
		return err
	}
	code, resp, err := ztCtl("POST", "/api/zt", b)
	if err != nil {
		return fmt.Errorf("could not reach the local client: %w", err)
	}
	if code != http.StatusOK {
		return fmt.Errorf("the client refused the %s: %s", kind, strings.TrimSpace(string(resp)))
	}
	ztCertifiedCache.invalidate()
	return nil
}

func delegateFPHex(pubB64 string) string {
	raw, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil {
		return ""
	}
	h := sha256.Sum256(raw)
	return fmt.Sprintf("%x", h[:])
}

// ztCertifiedCache remembers, briefly, whether this device's delegate key is
// certified — handlers ask on every request.
type certifiedCache struct {
	mu sync.Mutex
	at time.Time
	ok bool
}

var ztCertifiedCache certifiedCache

func (c *certifiedCache) invalidate() {
	c.mu.Lock()
	c.at = time.Time{}
	c.mu.Unlock()
}

// delegateCertified reports whether this device holds a delegate key that the
// network's root admin key currently certifies.
func delegateCertified() bool {
	ztCertifiedCache.mu.Lock()
	defer ztCertifiedCache.mu.Unlock()
	if time.Since(ztCertifiedCache.at) < 10*time.Second {
		return ztCertifiedCache.ok
	}
	ztCertifiedCache.at = time.Now()
	ztCertifiedCache.ok = false
	d, ok := loadDelegateRecord()
	if !ok {
		return false
	}
	z, err := fetchZT()
	if err != nil {
		return false
	}
	fp := delegateFPHex(d.PublicKey)
	for _, del := range z.Delegations {
		if del.FP == fp && del.Valid {
			ztCertifiedCache.ok = true
		}
	}
	return ztCertifiedCache.ok
}

// canSignAdmin reports whether this device can produce admin signatures at
// all: it holds the root key (sealed), or a certified delegate key.
func canSignAdmin() bool { return adminKeyAvailable() || delegateCertified() }

// --- signing ------------------------------------------------------------------

// rootSignB64 signs with the ROOT admin key, unsealed with the admin password.
// The caller holds adminKeyMu.
func rootSignB64(password string, msg []byte) (string, error) {
	akf, ok := currentAdminKeyFile()
	if !ok {
		return "", errors.New("the root admin key is not on this device")
	}
	seed, err := decryptSeed(akf, password)
	if err != nil {
		return "", errWrongPassword
	}
	sig := adminSignWithSeed(seed, msg)
	zero(seed)
	return base64.StdEncoding.EncodeToString(sig), nil
}

// delegateSignB64 signs with this device's delegate key, in the envelope every
// node verifies.
func delegateSignB64(passphrase string, msg []byte) (string, error) {
	seed, d, err := unlockDelegate(passphrase)
	if err != nil {
		return "", err
	}
	defer zero(seed)
	raw, err := base64.StdEncoding.DecodeString(d.PublicKey)
	if err != nil {
		return "", err
	}
	if derived, err := adminPubFromSeed(seed); err != nil || string(derived) != string(raw) {
		return "", errors.New("the delegate key file is corrupt")
	}
	fp := sha256.Sum256(raw)
	env := append(append(append([]byte(nil), ztSigEnvelope...), fp[:]...), adminSignWithSeed(seed, msg)...)
	return base64.StdEncoding.EncodeToString(env), nil
}

// adminSignB64 is how every admin signature is made. Unless the record is
// root-only, a certified delegate key signs (password = its passphrase, or
// nothing for an unencrypted one); otherwise — or if that passphrase does not
// open it — the root key, unsealed by password. The caller holds adminKeyMu.
func adminSignB64(password string, msg []byte, rootOnly bool) (string, error) {
	if !rootOnly && delegateCertified() {
		sig, err := delegateSignB64(password, msg)
		if err == nil {
			ztRenewSoon(password)
			return sig, nil
		}
		if err != errWrongPassphrase || !adminKeyAvailable() {
			if err == errWrongPassphrase {
				return "", errWrongPassword
			}
			return "", err
		}
	}
	if !adminKeyAvailable() {
		if rootOnly {
			return "", errors.New("this needs the ROOT admin key, which is not on this device")
		}
		return "", errors.New("no admin key available on this device")
	}
	sig, err := rootSignB64(password, msg)
	if err == nil {
		ztRenewSoon(password)
	}
	return sig, err
}

// passwordNeeded reports whether a request with no password can still sign:
// only with an unencrypted, certified delegate key.
func passwordNeeded(rootOnly bool) bool {
	if rootOnly {
		return true
	}
	if d, ok := loadDelegateRecord(); ok && !d.Encrypted && delegateCertified() {
		return false
	}
	return true
}

func ztLifetime(z ztRemote) time.Duration {
	if z.Mode != nil && z.Mode.CertLifetime > 0 {
		return time.Duration(z.Mode.CertLifetime) * time.Second
	}
	return ztDefaultCertLifetime
}

// signDeviceCert signs a certificate. The caller holds adminKeyMu.
func signDeviceCert(password, pubB64, ip, name string, tags []string, exit bool, lifetime time.Duration) (SignedDeviceCert, error) {
	raw, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil || len(raw) != 32 {
		return SignedDeviceCert{}, errors.New("bad device key")
	}
	if p := net.ParseIP(ip); p == nil || p.To4() == nil {
		return SignedDeviceCert{}, fmt.Errorf("bad overlay address %q", ip)
	}
	now := time.Now()
	c := SignedDeviceCert{Net: ztNet(), PubKey: pubB64, OverlayIP: net.ParseIP(ip).To4().String(), Name: name,
		Tags: normalizeTags(tags), Exit: exit, NotBefore: now.Add(-5 * time.Minute).Unix(),
		NotAfter: now.Add(lifetime).Unix(), Serial: now.UnixNano()}
	c.Sig, err = adminSignB64(password, []byte(canonicalDeviceCert(c)), false)
	return c, err
}

// ztDevice is a device the panel can certify.
type ztDevice struct {
	PubKey    string `json:"pubkey"`
	OverlayIP string `json:"overlay_ip"`
	Name      string `json:"name"`
	Approved  bool   `json:"approved"`
	Self      bool   `json:"self"`
	Code      string `json:"code"` // the device code, to compare with what the device shows
	Exit      bool   `json:"exit"` // acts as an exit now
	Relayed   bool   `json:"relayed"`
	// ApprovedAt is when an admin approved it. Under zero trust Approved means
	// that it has a valid certificate.
	ApprovedAt int64 `json:"approved_at"`
	// Claimed is the name a device that is not approved gave itself.
	Claimed string `json:"claimed_name"`
}

// listDevices returns this node and every peer it has a session with.
func listDevices() []ztDevice {
	out := map[string]ztDevice{}
	if code, body, err := ztCtl("GET", "/api/info", nil); err == nil && code == 200 {
		var m struct {
			PubKey    string `json:"public_key"`
			OverlayIP string `json:"overlay_ip"`
			Name      string `json:"friendly_name"`
			Code      string `json:"device_code"`
			Exit      bool   `json:"exit_node"`
		}
		if json.Unmarshal(body, &m) == nil && m.PubKey != "" {
			out[m.PubKey] = ztDevice{PubKey: m.PubKey, OverlayIP: m.OverlayIP, Name: m.Name, Approved: true, Self: true,
				Code: m.Code, Exit: m.Exit}
		}
	}
	if code, body, err := ztCtl("GET", "/api/sessions", nil); err == nil && code == 200 {
		var ss []ztDevice
		if json.Unmarshal(body, &ss) == nil {
			for _, s := range ss {
				if s.PubKey == "" {
					continue
				}
				if _, have := out[s.PubKey]; !have {
					s.Self = false
					out[s.PubKey] = s
				}
			}
		}
	}
	list := make([]ztDevice, 0, len(out))
	for _, d := range out {
		list = append(list, d)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].OverlayIP < list[j].OverlayIP })
	return list
}

// renewCerts re-issues every certificate past half its life (and not revoked
// or long expired), keeping its address, name, tags and exit right.
func renewCerts(password string) (int, error) {
	z, err := fetchZT()
	if err != nil {
		return 0, err
	}
	life := ztLifetime(z)
	now := time.Now().Unix()
	n := 0
	adminKeyMu.Lock()
	defer adminKeyMu.Unlock()
	for _, c := range z.Certs {
		remaining := time.Duration(c.ExpiresIn) * time.Second
		if c.Revoked || remaining > life/2 {
			continue
		}
		// A device offline for more than a whole lifetime is re-approved by
		// a person, not renewed by a timer.
		if now-c.NotAfter > int64(life/time.Second) {
			continue
		}
		nc, err := signDeviceCert(password, c.PubKey, c.OverlayIP, c.Name, c.Tags, c.Exit, life)
		if err != nil {
			return n, err
		}
		if err := ztSubmit("cert", nc); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// startZTRenewer renews certificates every 10 minutes, but only where that
// needs no person: a certified delegate key stored unencrypted (the container).
func startZTRenewer() {
	startZTCertifier()
	go func() {
		t := time.NewTicker(10 * time.Minute)
		defer t.Stop()
		for range t.C {
			ztWarnExpiry()
			d, ok := loadDelegateRecord()
			if !ok || d.Encrypted || !delegateCertified() {
				continue
			}
			z, err := fetchZT()
			if err != nil || !z.Required {
				continue
			}
			if n, err := renewCerts(""); err != nil {
				log.Printf("[zt] certificate renewal failed after %d: %v", n, err)
			} else if n > 0 {
				log.Printf("[zt] renewed %d device certificate(s)", n)
			}
		}
	}()
}

// --- HTTP -----------------------------------------------------------------------

func ztJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// handleZTStatus serves GET /api/zt-admin: the network's state plus this
// device's signing ability and the devices it can certify.
func handleZTStatus(w http.ResponseWriter, r *http.Request) {
	z, err := fetchZT()
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	d, haveD := loadDelegateRecord()
	acl := ""
	if z.ACL != nil {
		acl = aclText(z.ACL.Rules)
	}
	devs := listDevices()
	ztJSON(w, http.StatusOK, map[string]any{
		"zt":                 z,
		"acl_text":           acl,
		"devices":            devs,
		"summary":            summarizeZT(z, devs, networkTrustedAdminFP() != "" || adminKeyAvailable()),
		"root_here":          adminKeyAvailable(),
		"delegate":           haveD,
		"delegate_pub":       d.PublicKey,
		"delegate_fp":        delegateFPHex(d.PublicKey),
		"delegate_name":      d.Name,
		"delegate_encrypted": d.Encrypted,
		"delegate_certified": haveD && delegateCertified(),
		"encrypts_delegate":  delegateKeyEncrypted,
		"default_lifetime_d": int(ztLifetime(z) / (24 * time.Hour)),
	})
}

// handleZTAction serves POST /api/zt-admin: {"action": ..., ...}.
func handleZTAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	if r.Header.Get("X-Requested-With") == "" {
		http.Error(w, "missing X-Requested-With header", http.StatusBadRequest)
		return
	}
	var req struct {
		Action      string   `json:"action"`
		Password    string   `json:"password"`   // root password or device passphrase
		Passphrase  string   `json:"passphrase"` // new device passphrase (create-delegate)
		Name        string   `json:"name"`
		DelegatePub string   `json:"delegate_pub"`
		Days        int      `json:"days"`
		PubKey      string   `json:"pubkey"`
		IP          string   `json:"ip"`
		Tags        []string `json:"tags"`
		Exit        bool     `json:"exit"`
		Rules       string   `json:"rules"`
		Enabled     bool     `json:"enabled"`
		DelayMin    int      `json:"delay_minutes"`
		LifetimeD   int      `json:"lifetime_days"`
		GraceHours  int      `json:"grace_hours"`
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if json.Unmarshal(body, &req) != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	fail := func(err error) {
		code := http.StatusBadRequest
		if err == errWrongPassword || err == errWrongPassphrase {
			code = http.StatusUnauthorized
		}
		http.Error(w, err.Error(), code)
	}
	ok := func(msg string) { ztJSON(w, http.StatusOK, map[string]any{"ok": true, "message": msg}) }

	switch req.Action {
	case "create-delegate":
		// Make THIS device an admin device: generate its key and have the
		// root key (password) certify it in one step when the root is here.
		name := strings.TrimSpace(req.Name)
		if name == "" {
			name, _ = os.Hostname()
		}
		pub, err := createDelegateKey(name, req.Passphrase)
		if err != nil {
			fail(err)
			return
		}
		if !adminKeyAvailable() || req.Password == "" {
			ok("Delegate key created. Certify it from a device that holds the root admin key: " + pub)
			return
		}
		if err := grantDelegation(req.Password, pub, name, req.Days); err != nil {
			fail(err)
			return
		}
		ok("This device is now a certified admin device.")
	case "grant":
		if err := grantDelegation(req.Password, strings.TrimSpace(req.DelegatePub), req.Name, req.Days); err != nil {
			fail(err)
			return
		}
		ok("Admin device certified.")
	case "revoke-delegate":
		adminKeyMu.Lock()
		now := time.Now()
		d := SignedDelegation{Net: ztNet(), Action: "revoke", DelegatePub: strings.TrimSpace(req.DelegatePub), Name: req.Name,
			NotBefore: now.Unix(), NotAfter: now.Unix(), Serial: now.UnixNano()}
		sig, err := adminSignB64(req.Password, []byte(canonicalDelegation(d)), true)
		adminKeyMu.Unlock()
		if err != nil {
			fail(err)
			return
		}
		d.Sig = sig
		if err := ztSubmit("delegation", d); err != nil {
			fail(err)
			return
		}
		ok("Admin device revoked. Everything it signed stops counting.")
	case "issue":
		z, err := fetchZT()
		if err != nil {
			fail(err)
			return
		}
		if owner, taken := ztAddressTaken(z, addressIP(req.IP), req.PubKey); taken {
			fail(fmt.Errorf("%s belongs to %s: two devices with one address would both be cut off", owner.OverlayIP, certLabel(owner)))
			return
		}
		adminKeyMu.Lock()
		c, err := signDeviceCert(req.Password, req.PubKey, req.IP, req.Name, req.Tags, req.Exit, ztLifetime(z))
		adminKeyMu.Unlock()
		if err != nil {
			fail(err)
			return
		}
		if err := ztSubmit("cert", c); err != nil {
			fail(err)
			return
		}
		ok("Certificate issued, valid until " + time.Unix(c.NotAfter, 0).Format("2006-01-02 15:04") + ".")
	case "certify-all":
		// Certify this node and every APPROVED peer that has no valid
		// certificate yet, as it works now (ztCertWork).
		z, err := fetchZT()
		if err != nil {
			fail(err)
			return
		}
		jobs, skipped := ztCertWork(z, listDevices())
		n, err := ztSignJobs(req.Password, jobs, req.Tags, ztLifetime(z))
		if err != nil {
			fail(err)
			return
		}
		ok(fmt.Sprintf("Issued %d certificate(s); skipped %d device(s).", n, len(skipped)))
	case "upgrade":
		msg, err := upgradeNetwork(req.Password, time.Duration(req.GraceHours)*time.Hour)
		if err != nil {
			fail(err)
			return
		}
		ok(msg)
	case "certify-waiting":
		n, err := certifyWaiting(req.Password)
		if err != nil {
			fail(err)
			return
		}
		ok(fmt.Sprintf("Certified %d device(s).", n))
	case "enforce-now", "extend":
		in := time.Duration(0)
		if req.Action == "extend" {
			if in = time.Duration(req.GraceHours) * time.Hour; in <= 0 {
				in = ztUpgradeGrace
			}
		}
		msg, err := setEnforceAfter(req.Password, in)
		if err != nil {
			fail(err)
			return
		}
		ok(msg)
	case "auto-renew":
		if delegateKeyEncrypted {
			fail(errors.New("a desktop does not renew by itself: its admin key stays behind a password"))
			return
		}
		if err := ztPrepareSigner(req.Password); err != nil {
			fail(err)
			return
		}
		ok("This panel now renews certificates by itself.")
	case "renew":
		n, err := renewCerts(req.Password)
		if err != nil {
			fail(err)
			return
		}
		ok(fmt.Sprintf("Renewed %d certificate(s).", n))
	case "acl":
		rules, err := parseACLText(req.Rules)
		if err != nil {
			fail(err)
			return
		}
		now := time.Now()
		a := SignedACL{Net: ztNet(), Rules: rules, Epoch: now.UnixNano(), Ts: now.Unix()}
		adminKeyMu.Lock()
		a.Sig, err = adminSignB64(req.Password, []byte(canonicalACL(a)), false)
		adminKeyMu.Unlock()
		if err != nil {
			fail(err)
			return
		}
		if err := ztSubmit("acl", a); err != nil {
			fail(err)
			return
		}
		if len(rules) == 0 {
			ok("Access rules published: EMPTY — with zero trust on, devices can no longer reach each other except to reply.")
			return
		}
		ok(fmt.Sprintf("Published %d access rule(s).", len(rules)))
	case "mode":
		life := req.LifetimeD
		if life <= 0 {
			life = ztNewNetworkCertDays
		}
		if req.DelayMin < 0 {
			req.DelayMin = 0
		}
		m, err := publishZTMode(req.Password, req.Enabled, time.Duration(req.DelayMin)*time.Minute, life)
		if err != nil {
			fail(err)
			return
		}
		if !m.Enabled {
			ok("Zero-trust mode switched off.")
			return
		}
		ok("Zero-trust mode on; enforced from " + time.Unix(m.EnforceAfter, 0).Format("2006-01-02 15:04") + ".")
	default:
		http.Error(w, "unknown action", http.StatusBadRequest)
	}
}

// publishZTMode signs the network-wide mode with the root key and publishes it.
func publishZTMode(password string, enabled bool, delay time.Duration, lifetimeDays int) (SignedZTMode, error) {
	now := time.Now()
	m := SignedZTMode{Net: ztNet(), Enabled: enabled, EnforceAfter: now.Add(delay).Unix(),
		CertLifetime: int64(lifetimeDays) * 86400, Epoch: now.UnixNano(), Ts: now.Unix()}
	adminKeyMu.Lock()
	sig, err := adminSignB64(password, []byte(canonicalZTMode(m)), true)
	adminKeyMu.Unlock()
	if err != nil {
		return m, err
	}
	m.Sig = sig
	return m, ztSubmit("mode", m)
}

// grantDelegation certifies a delegate key with the root key.
func grantDelegation(password, pubB64, name string, days int) error {
	raw, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil || len(raw) != adminSig.PublicKeySize() {
		return errors.New("that is not an admin device key (paste the whole key shown on the device)")
	}
	if days <= 0 {
		days = 365
	}
	if strings.TrimSpace(name) == "" {
		name = "admin device"
	}
	now := time.Now()
	d := SignedDelegation{Net: ztNet(), Action: "grant", DelegatePub: pubB64, Name: strings.TrimSpace(name),
		NotBefore: now.Add(-5 * time.Minute).Unix(), NotAfter: now.Add(time.Duration(days) * 24 * time.Hour).Unix(),
		Serial: now.UnixNano()}
	adminKeyMu.Lock()
	sig, err := adminSignB64(password, []byte(canonicalDelegation(d)), true)
	adminKeyMu.Unlock()
	if err != nil {
		return err
	}
	d.Sig = sig
	return ztSubmit("delegation", d)
}

// handleZTPage serves the /zero-trust page.
func handleZTPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = io.WriteString(w, strings.NewReplacer("{{BACK}}", html.EscapeString(ztBackLink()),
		"{{KEYPAGE}}", html.EscapeString(ztKeyLink())).Replace(ztPageHTML))
}

const ztPageHTML = `<!DOCTYPE html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Zero trust</title>
<style>
:root{--bg:#0f1115;--card:#171a21;--fg:#e6e8ec;--mut:#9aa3b2;--line:#2a2f3a;--acc:#4f8cff;--bad:#ff6b6b;--ok:#3ecf8e;--warn:#f5b041}
@media (prefers-color-scheme: light){:root{--bg:#f6f7f9;--card:#fff;--fg:#1c2230;--mut:#5d6677;--line:#dde1e8}}
body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 -apple-system,system-ui,Segoe UI,sans-serif}
main{max-width:980px;margin:0 auto;padding:24px}
h1{font-size:22px;margin:0 0 4px} h2{font-size:16px;margin:0 0 10px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px 18px;margin:14px 0}
.sub{color:var(--mut)} .mono{font-family:ui-monospace,Menlo,monospace;font-size:12px;word-break:break-all}
input,textarea,select{background:var(--bg);color:var(--fg);border:1px solid var(--line);border-radius:8px;padding:7px 9px;font:inherit}
textarea{width:100%;box-sizing:border-box;font-family:ui-monospace,Menlo,monospace;font-size:12px}
button{background:var(--acc);color:#fff;border:0;border-radius:8px;padding:8px 12px;font:inherit;cursor:pointer}
button.sec{background:transparent;color:var(--fg);border:1px solid var(--line)} button.bad{background:var(--bad)}
table{width:100%;border-collapse:collapse;font-size:13px} td,th{text-align:left;padding:6px 6px;border-bottom:1px solid var(--line);vertical-align:top}
.pill{display:inline-block;padding:1px 8px;border-radius:999px;font-size:12px;border:1px solid var(--line)}
.on{color:var(--ok);border-color:var(--ok)} .off{color:var(--mut)} .warn{color:var(--warn);border-color:var(--warn)} .badc{color:var(--bad);border-color:var(--bad)}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:8px 0}
summary{cursor:pointer;color:var(--mut);margin:18px 0 6px} ul{margin:6px 0 12px;padding-left:20px} li{margin:3px 0}
.big{font-size:17px;font-weight:600;margin:0 0 6px}
#msg{position:sticky;top:0;padding:10px 14px;border-radius:8px;display:none;margin-bottom:8px}
</style></head><body><main>
<p class="sub"><a href="{{BACK}}" style="color:var(--acc)">← Back</a></p>
<h1>Zero trust</h1>
<p class="sub">With zero trust, knowing the network key is not enough: a device gets in only with a certificate, and it gets one when an admin approves it.</p>
<div id="msg"></div>

<div class="card"><div id="guide">Loading…</div>
<div class="row" id="pwrow"><input id="pw" type="password" placeholder="network admin password" style="flex:1" autocomplete="off">
<span class="sub" id="pwhint"></span></div>
<div class="row" id="guidebtns"></div></div>

<details id="adv"><summary>Advanced: admin devices, certificates one by one, access rules</summary>
<p class="sub">These use the password typed above. Admin devices sign with keys of their own, so the main (root) admin key can stay offline.</p>
<div class="card"><h2>Status</h2><div id="status">Loading…</div></div>

<div class="card"><h2>1. Admin devices</h2>
<div id="selfdel"></div>
<p class="sub" style="margin-top:14px">Certify another admin device (a phone or another computer): paste the key it shows. Needs the root admin password.</p>
<div class="row"><input id="dname" placeholder="name, e.g. Alex's phone"><input id="ddays" type="number" value="365" style="width:90px"> days</div>
<textarea id="dpub" rows="3" placeholder="admin device key (base64)"></textarea>
<div class="row"><button onclick="act({action:'grant',delegate_pub:v('dpub'),name:v('dname'),days:+v('ddays')})">Certify admin device</button></div>
<table id="dels"></table></div>

<div class="card"><h2>2. Device certificates</h2>
<p class="sub">Certify every approved device at the address it uses now, then adjust tags and exit rights per device. Certificates renew automatically on an always-on admin node; elsewhere use Renew.</p>
<div class="row"><input id="alltags" placeholder="tags for all, e.g. member"><button onclick="act({action:'certify-all',tags:tags(v('alltags'))})">Certify all approved devices</button>
<button class="sec" onclick="act({action:'renew'})">Renew certificates</button></div>
<table id="devs"></table></div>

<div class="card"><h2>3. Access rules</h2>
<p class="sub">One rule per line: <span class="mono">FROM -> TO PROTO PORTS</span>. FROM/TO: <span class="mono">*</span>, <span class="mono">tag:NAME</span>, <span class="mono">ip:A.B.C.D</span>; TO may also be <span class="mono">internet</span> (exit use). PROTO: * tcp udp icmp. PORTS: * or 22,443,8000-8100. With no rules published every certified device may reach every other; once published, anything not allowed is dropped (replies to a device's own connections always pass).</p>
<textarea id="acl" rows="8" placeholder="tag:phone -> tag:server tcp 22,443&#10;* -> * icmp *&#10;tag:laptop -> internet * *"></textarea>
<div class="row"><button onclick="act({action:'acl',rules:v('acl')})">Publish access rules</button></div></div>

<div class="card"><h2>4. Switch zero trust on</h2>
<p class="sub">Needs the ROOT admin password. Until the enforce time, nodes only log what they would drop — watch for devices without certificates first. Nodes then stop trusting peer-offered admin keys and stop sharing the sealed admin key.</p>
<div class="row">Enforce in <input id="delay" type="number" value="60" style="width:80px"> minutes, certificates last <input id="life" type="number" value="30" style="width:70px"> days
<button onclick="act({action:'mode',enabled:true,delay_minutes:+v('delay'),lifetime_days:+v('life')})">Switch on</button>
<button class="bad" onclick="if(confirm('Switch zero trust OFF for the whole network?'))act({action:'mode',enabled:false})">Switch off</button></div></div>
</details>

<script>
const v=id=>document.getElementById(id).value;
const tags=s=>s.split(/[ ,]+/).filter(Boolean);
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function say(t,bad){const m=document.getElementById('msg');m.textContent=t;m.style.display='block';m.style.background=bad?'var(--bad)':'var(--ok)';m.style.color='#fff';scrollTo(0,0)}
async function act(body){body.password=v('pw');
  const r=await fetch('/api/zt-admin',{method:'POST',headers:{'Content-Type':'application/json','X-Requested-With':'overlay-admin'},body:JSON.stringify(body)});
  const t=await r.text();let j={};try{j=JSON.parse(t)}catch(e){}
  if(!r.ok){say(t.trim()||('HTTP '+r.status),true);return}say(j.message||'Done');load()}
function when(s){return s?new Date(s*1000).toLocaleString():''}
function left(sec){if(sec<0)return '<span class="pill badc">expired</span>';const d=Math.floor(sec/86400),h=Math.floor(sec%86400/3600);return d?d+'d '+h+'h':h+'h'}
const list=(a,f)=>a.length?'<ul>'+a.map(x=>'<li>'+f(x)+'</li>').join('')+'</ul>':'';
const names=a=>a.map(esc).join(', ');
// The card on top: where this network stands, and the one or two things to do
// next. Names come from other devices, so everything goes through esc().
function guide(s){
  const g=s.summary,pill=(c,t)=>'<span class="pill '+c+'">'+t+'</span>';let h='',b='',pw=g.root_here;
  const problems=(t)=>g.problems.length?'<p><b>'+t+'</b></p>'+list(g.problems,p=>'<b>'+esc(p.name)+'</b>: '+esc(p.why)):'';
  const renew=g.can_renew&&!g.renews_itself?'<p>'+pill('warn','needs a person')+' Certificates run out after '+(s.default_lifetime_d||30)+' days, and nothing renews them by itself yet.</p>':
    (g.renews_itself?'<p class="sub">This panel renews the certificates by itself.</p>':'<p class="sub">Certificates last '+(s.default_lifetime_d||90)+' days. They are renewed whenever you use your admin password here, and you get a warning before one runs out. An always-on APGO server can renew them without you: open its admin panel, go to Zero trust, and click <b>Let this panel renew certificates</b>.</p>');
  const certBtn=g.waiting.length&&!g.renews_itself?'<button onclick="act({action:\'certify-waiting\'})">Certify '+g.waiting.length+' device(s)</button>':'';
  const renewBtn=g.can_renew&&!g.renews_itself?'<button class="sec" onclick="act({action:\'auto-renew\'})">Let this panel renew certificates</button>':'';
  if(g.state==='nokey'){
    h='<p class="big">'+pill('badc','open')+' Any device with the network key gets in</p><p>This network has no admin yet, so nobody can approve or refuse a device. Create the network admin password first; zero trust is switched on in the same step.</p>';
    b='<a href="{{KEYPAGE}}"><button>Create the admin password</button></a>';
  }else if(g.state==='off'||g.state==='unfinished'){
    const fin=g.state==='unfinished';
    h=fin?'<p class="big">'+pill('warn','one step left')+' Finish setting up this network</p><p>This device already blocks everyone, because no certificates have been signed yet. Enter the admin password to sign them.</p>':
      '<p class="big">'+pill('off','off')+' Upgrade this network to zero trust</p><p>Today a device that has the network key is hard to keep out. After the upgrade it also needs a certificate that only you can give it.</p><p>Nothing is cut off when you click. The '+Math.max(g.devices-g.problems.length,1)+' approved device(s) connected now get a certificate for the address they use today, and stay exit nodes if they are one. For the next <select id="grace"><option value="24">24 hours</option><option value="72">3 days</option><option value="168">7 days</option></select> nothing is blocked, and this page lists what would be. A device that is switched off now gets its certificate when it connects in that time'+(g.can_renew?'':', once you click <b>Certify</b> here')+'.</p>';
    h+=problems('Look at these first. They will not get a certificate:');
    if(!g.root_here){h+='<p>'+pill('warn','not from here')+' This needs the main admin key, which is not on this device. Open the admin panel of the device where the network was created.</p>'}
    else b='<button onclick="act({action:\'upgrade\',grace_hours:+((document.getElementById(\'grace\')||{}).value||24)})">'+(fin?'Finish setup':'Upgrade this network')+'</button>';
  }else if(g.state==='trial'){
    h='<p class="big">'+pill('warn','trial')+' Nothing is blocked until '+when(g.enforce_after)+'</p><p>'+g.certified+' of '+g.devices+' connected device(s) have a certificate.</p>';
    h+=problems('These would be cut off:');
    if(g.waiting.length)h+='<p>Approved, but still without a certificate: '+names(g.waiting)+(g.renews_itself?'. This panel signs them within a minute.':'.')+'</p>';
    if(g.unconfirmed.length)h+='<p>'+pill('warn','not confirmed')+' '+names(g.unconfirmed)+' did not confirm the new rule yet. It keeps working, but would not block anyone itself. If it stays like this, update APGO there.</p>';
    if(!g.problems.length&&!g.waiting.length)h+='<p>'+pill('on','ready')+' Every connected device keeps working when blocking starts.</p>';
    h+=renew;
    b=certBtn+renewBtn+
      (g.root_here?'<button class="sec" onclick="if(confirm(\'Block every device without a certificate from now on?\'))act({action:\'enforce-now\'})">Start blocking now</button><button class="sec" onclick="act({action:\'extend\',grace_hours:72})">3 more days</button><button class="sec" onclick="if(confirm(\'Switch zero trust off again?\'))act({action:\'mode\',enabled:false})">Switch off</button>':'');
  }else{
    h='<p class="big">'+pill('on','on')+' Only devices with a certificate get in</p><p>'+g.certified+' of '+g.devices+' connected device(s) have a certificate. To let a new device in, show it the join QR and approve it on the dashboard.</p>';
    h+=problems('Not let in:');
    if(g.waiting.length)h+='<p>Approved, waiting for a certificate: '+names(g.waiting)+'.</p>';
    h+=renew;
    b=certBtn+renewBtn;pw=!!b;
  }
  const keep=(document.getElementById('grace')||{}).value;
  document.getElementById('guide').innerHTML=h;document.getElementById('guidebtns').innerHTML=b;
  if(keep&&document.getElementById('grace'))document.getElementById('grace').value=keep;
  if(certBtn&&(s.delegate_encrypted||!s.delegate_certified))pw=true;
  document.getElementById('pwrow').style.display=pw&&b||document.getElementById('adv').open?'':'none';
}
async function load(){
  const r=await fetch('/api/zt-admin');if(!r.ok){document.getElementById('guide').textContent=await r.text();return}
  const s=await r.json(),z=s.zt;guide(s);
  let st=z.active?'<span class="pill on">enforced</span>':z.warn_only?'<span class="pill warn">on — warn only until '+when(z.mode.enforce_after)+'</span>':z.required?'<span class="pill warn">required locally</span>':'<span class="pill off">off</span>';
  st+=' &nbsp; '+z.certs.filter(c=>c.valid).length+' valid certificate(s), '+z.delegations.filter(d=>d.valid).length+' admin device(s)';
  st+=z.acl?' &nbsp; '+z.acl.rules.length+' access rule(s)':' &nbsp; no access rules (certified devices may talk freely)';
  if(z.active)st+=' &nbsp; '+z.drops+' packet(s) dropped here';
  if(z.trust_dir)st+='<br><span class="sub">Trust anchors are read from the root-owned trust directory.</span>';
  document.getElementById('status').innerHTML=st;
  document.getElementById('pwhint').textContent=s.root_here?'':s.delegate_encrypted?'the passphrase of this device\'s admin key':'';
  let sd='';
  if(!s.delegate){sd='<p>This device has no admin key of its own.</p><div class="row">'+(s.encrypts_delegate?'<input id="pp" type="password" placeholder="new device passphrase (12+ chars)">':'')+'<input id="selfname" placeholder="name for this device"><button onclick="act({action:\'create-delegate\',passphrase:(document.getElementById(\'pp\')||{}).value||\'\',name:v(\'selfname\'),days:365})">Make this an admin device</button></div><p class="sub">'+(s.root_here?'The root password above certifies it at once.':'Then certify the key it shows from a device that holds the root admin key.')+'</p>'}
  else sd='<p>This device\'s admin key: '+(s.delegate_certified?'<span class="pill on">certified</span>':'<span class="pill warn">not certified</span>')+' '+esc(s.delegate_name)+'</p><textarea readonly rows="3" onclick="this.select()">'+esc(s.delegate_pub)+'</textarea>';
  document.getElementById('selfdel').innerHTML=sd;
  // Device names and delegation names come from other devices: they are only
  // ever inserted as escaped TEXT. Buttons carry an index into these arrays,
  // never a value, so nothing a peer controls reaches a script context.
  window.zDels=z.delegations;
  document.getElementById('dels').innerHTML='<tr><th>Admin device</th><th>Valid until</th><th></th></tr>'+z.delegations.map((d,i)=>'<tr><td>'+esc(d.name)+' <span class="mono">'+esc(d.fp.slice(0,12))+'</span></td><td>'+(d.valid?when(d.not_after):'<span class="pill badc">'+(d.action==='revoke'?'revoked':'expired')+'</span>')+'</td><td>'+(d.valid?'<button class="bad" onclick="revokeDel('+i+')">Revoke</button>':'')+'</td></tr>').join('');
  const certs={};z.certs.forEach(c=>certs[c.pubkey]=c);
  const keys=[...new Set([...s.devices.map(d=>d.pubkey),...z.certs.map(c=>c.pubkey)])];
  window.zRows=[];
  let rows='<tr><th>Device</th><th>Address</th><th>Tags</th><th>Exit</th><th>Certificate</th><th></th></tr>';
  keys.forEach((k,i)=>{const d=s.devices.find(x=>x.pubkey===k)||{},c=certs[k];
    const name=(c&&c.name)||d.name||'',ip=(c&&c.overlay_ip)||d.overlay_ip||'',tg=c?(c.tags||[]).join(','):'';
    window.zRows.push({pubkey:k,name:name});
    const cs=c?(c.revoked?'<span class="pill badc">revoked</span>':c.valid?'<span class="pill on">valid</span> '+left(c.expires_in):'<span class="pill badc">invalid</span>')+'<br><span class="sub">by '+esc(c.signed_by)+'</span>':(d.approved?'<span class="pill warn">none</span>':'<span class="pill off">not approved</span>');
    rows+='<tr><td>'+esc(name)+(d.self?' <span class="pill">this node</span>':'')+'<br><span class="mono">'+esc(d.code||k.slice(0,16)+'…')+'</span></td><td><input id="ip'+i+'" value="'+esc(ip)+'" style="width:110px"></td><td><input id="tg'+i+'" value="'+esc(tg)+'" style="width:130px"></td><td><input id="ex'+i+'" type="checkbox" '+(c&&c.exit?'checked':'')+'></td><td>'+cs+'</td><td><button onclick="issue('+i+')">'+(c?'Reissue':'Issue')+'</button></td></tr>'});
  document.getElementById('devs').innerHTML=rows;
  if(!document.getElementById('acl').dataset.touched)document.getElementById('acl').value=s.acl_text;
  document.getElementById('life').value=s.default_lifetime_d||30;
}
function issue(i){const r=window.zRows[i];act({action:'issue',pubkey:r.pubkey,name:r.name,ip:v('ip'+i),tags:tags(v('tg'+i)),exit:document.getElementById('ex'+i).checked})}
function revokeDel(i){const d=window.zDels[i];if(confirm('Revoke this admin device? Everything it signed stops counting.'))act({action:'revoke-delegate',delegate_pub:d.delegate_pub,name:d.name})}
document.getElementById('acl').addEventListener('input',e=>e.target.dataset.touched=1);
document.getElementById('adv').addEventListener('toggle',e=>{if(e.target.open)document.getElementById('pwrow').style.display='';else load()});
load();setInterval(()=>{if(!document.getElementById('adv').open)load()},15000);
</script></main></body></html>`
