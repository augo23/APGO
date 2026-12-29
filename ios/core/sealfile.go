package overlaymobile

// sealfile.go encrypts what this program keeps on disk. IDENTICAL in client/,
// desktop/, admin/ and ios/core/ (each is its own module); change all four.
//
// Every file is sealed with AES-256-GCM under the device's state key:
//
//	magic | key id (8) | salt (32) | ciphertext + tag
//
// The salt gives every write its own key, derived with HMAC-SHA256 from the
// state key, so the nonce can be constant. The file's name is part of what is
// authenticated: a sealed file only opens under the name it was written as, so
// one cannot be swapped for another.
//
// Where the state key itself lives is the platform's business, and never next
// to the files: the macOS login Keychain plus a root-only file, Windows DPAPI,
// the iOS Keychain, the Android Keystore, or a secret mounted into a container.

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

const (
	sealMagic   = "APGOSEAL1\n"
	sealIDLen   = 8
	sealSaltLen = 32
	sealHeadLen = len(sealMagic) + sealIDLen + sealSaltLen
)

// errSealed is wrapped by every "this file is encrypted and I cannot open it".
// Callers must not treat it as "no such file": the data is still there.
var errSealed = errors.New("the file is encrypted")

type sealKey struct {
	raw [32]byte
	id  [sealIDLen]byte
}

func newSealKey(raw []byte) (*sealKey, error) {
	if len(raw) != 32 {
		return nil, fmt.Errorf("a state key is 32 bytes, got %d", len(raw))
	}
	k := &sealKey{}
	copy(k.raw[:], raw)
	h := sha256.Sum256(append([]byte("apgo state key id v1\x00"), raw...))
	copy(k.id[:], h[:])
	return k, nil
}

func generateSealKey() (*sealKey, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	return newSealKey(raw)
}

// parseSealKey reads a key as a person or a secret store writes it: base64 or
// hex text, or 32 raw bytes.
func parseSealKey(b []byte) (*sealKey, error) {
	if len(b) == 32 {
		return newSealKey(b)
	}
	s := strings.TrimSpace(string(b))
	if len(s) == 64 {
		if raw, err := hex.DecodeString(s); err == nil {
			return newSealKey(raw)
		}
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if raw, err := enc.DecodeString(s); err == nil && len(raw) == 32 {
			return newSealKey(raw)
		}
	}
	return nil, errors.New("not a state key (want 32 bytes as base64 or hex; make one with: openssl rand -base64 32)")
}

func (k *sealKey) String() string { return base64.StdEncoding.EncodeToString(k.raw[:]) }

// ID names the key without revealing it.
func (k *sealKey) ID() string { return hex.EncodeToString(k.id[:]) }

func (k *sealKey) same(o *sealKey) bool { return k != nil && o != nil && k.id == o.id }

// sealName is the name a file is bound to: its base name, without the ".tmp"
// an atomic write uses until the rename.
func sealName(path string) string { return strings.TrimSuffix(filepath.Base(path), ".tmp") }

func (k *sealKey) aead(salt []byte, name string) (cipher.AEAD, error) {
	m := hmac.New(sha256.New, k.raw[:])
	m.Write([]byte("apgo sealed file v1\x00"))
	m.Write(salt)
	m.Write([]byte(name))
	b, err := aes.NewCipher(m.Sum(nil))
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func (k *sealKey) seal(path string, plain []byte) ([]byte, error) {
	out := make([]byte, sealHeadLen, sealHeadLen+len(plain)+16)
	n := copy(out, sealMagic)
	n += copy(out[n:], k.id[:])
	if _, err := rand.Read(out[n:]); err != nil {
		return nil, err
	}
	name := sealName(path)
	a, err := k.aead(out[n:], name)
	if err != nil {
		return nil, err
	}
	aad := append(append([]byte(nil), out...), name...)
	return a.Seal(out, make([]byte, a.NonceSize()), plain, aad), nil
}

func (k *sealKey) open(path string, data []byte) ([]byte, error) {
	if !isSealed(data) || len(data) < sealHeadLen+16 {
		return nil, fmt.Errorf("%s: %w, but damaged (it is cut short)", path, errSealed)
	}
	if id := sealedWith(data); id != k.ID() {
		return nil, fmt.Errorf("%s: %w with another key (%s, this device has %s)", path, errSealed, id, k.ID())
	}
	name := sealName(path)
	a, err := k.aead(data[len(sealMagic)+sealIDLen:sealHeadLen], name)
	if err != nil {
		return nil, err
	}
	aad := append(append([]byte(nil), data[:sealHeadLen]...), name...)
	plain, err := a.Open(nil, make([]byte, a.NonceSize()), data[sealHeadLen:], aad)
	if err != nil {
		return nil, fmt.Errorf("%s: %w, but was changed or renamed since it was written", path, errSealed)
	}
	return plain, nil
}

func isSealed(data []byte) bool { return bytes.HasPrefix(data, []byte(sealMagic)) }

// sealedWith is the id of the key a sealed file needs, or "".
func sealedWith(data []byte) string {
	if !isSealed(data) || len(data) < len(sealMagic)+sealIDLen {
		return ""
	}
	return hex.EncodeToString(data[len(sealMagic) : len(sealMagic)+sealIDLen])
}
