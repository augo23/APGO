package overlaymobile

// ztmobile.go lets a phone act as a zero-trust ADMIN DEVICE.
//
// Under zero trust the password-sealed admin key no longer travels the mesh,
// so a phone cannot sign with the admin password the way adminsign.go does.
// Instead the phone generates its own ML-DSA-65 key (a DELEGATE key), shows
// its public half, and an admin holding the root key certifies it
// (a delegation, ztcore.go). From then on the phone signs approvals and
// device certificates with that key — no password, no shared secret.
//
// The delegate key never leaves the device. It is kept in this network's
// private state directory (netstate.go), inside the app sandbox, so another
// network's profile never sees it; revoking the delegation (from any admin
// panel holding the root key) makes everything it signs stop counting.

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"time"

	"github.com/cloudflare/circl/sign"
)

// delegateKeyPath is where this network's delegate seed lives ("" = none).
func delegateKeyPath() string { return os.Getenv("ZT_DELEGATE_KEY_FILE") }

// loadDelegateKey returns this device's delegate keypair, creating it when
// create is true and none exists yet.
func loadDelegateKey(create bool) (sign.PrivateKey, []byte, error) {
	p := delegateKeyPath()
	if p == "" {
		return nil, nil, errors.New("no state directory for the delegate key")
	}
	seed, err := readStateFile(p)
	if err != nil || len(seed) != adminSig.SeedSize() {
		if !create {
			return nil, nil, errors.New("this device has no admin delegate key")
		}
		seed = make([]byte, adminSig.SeedSize())
		if _, err := rand.Read(seed); err != nil {
			return nil, nil, err
		}
		if err := writeFileNoFollow(p, seed, 0o600); err != nil {
			return nil, nil, err
		}
	}
	pub, priv := adminSig.DeriveKey(seed)
	zero(seed)
	raw, err := pub.MarshalBinary()
	if err != nil {
		return nil, nil, err
	}
	return priv, raw, nil
}

// delegateActive reports whether this device holds a delegate key that the
// root admin key currently certifies.
func delegateActive() bool {
	_, raw, err := loadDelegateKey(false)
	if err != nil {
		return false
	}
	zt.mu.RLock()
	d, ok := zt.delegations[ztDelegateFP(raw)]
	zt.mu.RUnlock()
	return ok && d.validAt(time.Now())
}

// delegateSign signs msg with this device's delegate key, in the envelope
// every node verifies (ztcore.go).
func delegateSign(msg []byte) (string, error) {
	priv, raw, err := loadDelegateKey(false)
	if err != nil {
		return "", err
	}
	fp := ztDelegateFP(raw)
	env := append(append(append([]byte(nil), ztSigEnvelope...), fp[:]...), adminSig.Sign(priv, msg, nil)...)
	return base64.StdEncoding.EncodeToString(env), nil
}

// adminSignAny signs msg with the delegate key if it is certified, else with
// the root key unsealed by password (networks not yet in zero trust).
func adminSignAny(password string, msg []byte) (string, error) {
	if delegateActive() {
		return delegateSign(msg)
	}
	if password == "" {
		return "", errors.New("network admin password required (this device is not a certified admin device)")
	}
	akf, ok := currentAdminKeyFile()
	if !ok {
		return "", errors.New("this device does not hold the network admin key")
	}
	seed, err := decryptSeed(akf, password)
	if err != nil {
		return "", errWrongPassword
	}
	sig := adminSignWithSeed(seed, msg)
	zero(seed)
	return base64.StdEncoding.EncodeToString(sig), nil
}

// ztCertLifetime is how long new certificates last: the network's mode record
// says, else the default.
func ztCertLifetime() time.Duration {
	zt.mu.RLock()
	m := zt.mode
	zt.mu.RUnlock()
	if m != nil && m.CertLifetime > 0 {
		return time.Duration(m.CertLifetime) * time.Second
	}
	return ztDefaultCertLifetime
}

// issueDeviceCert signs and floods a certificate for a device. An empty ip
// means the device's assigned (or key-derived) address; tags is
// comma-separated; an existing certificate's tags and exit right are kept
// when tags is "" and the device is being renewed.
func issueDeviceCert(password, pubB64, ip, name, tags string, exit bool) error {
	raw, err := base64.StdEncoding.DecodeString(pubB64)
	if err != nil || len(raw) != 32 {
		return errors.New("bad device key")
	}
	var pub [32]byte
	copy(pub[:], raw)
	if ip == "" {
		ip = ztDeviceAddress(pub)
	}
	if ip == "" {
		return errors.New("the device has no overlay address to certify")
	}
	if name == "" {
		name = peerNameByPub(pub)
	}
	now := time.Now()
	c := SignedDeviceCert{
		Net:    currentNetworkTag(),
		PubKey: pubB64, OverlayIP: ip, Name: name, Tags: normalizeTags(strings.Split(tags, ",")),
		Exit: exit, NotBefore: now.Add(-ztClockSkew).Unix(), NotAfter: now.Add(ztCertLifetime()).Unix(),
		Serial: now.UnixNano(),
	}
	if c.Sig, err = adminSignAny(password, []byte(canonicalDeviceCert(c))); err != nil {
		return err
	}
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return submitZTRecord(ztKindCert, b)
}
