package overlaymobile

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func testSealKey(t *testing.T) *sealKey {
	t.Helper()
	k, err := generateSealKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestSealedFileRoundTrip(t *testing.T) {
	k := testSealKey(t)
	secret := []byte("psk: base64:c2VjcmV0")
	a, err := k.seal("/x/client.yaml.tmp", secret)
	if err != nil {
		t.Fatal(err)
	}
	if !isSealed(a) || bytes.Contains(a, []byte("c2VjcmV0")) || bytes.Contains(a, []byte("psk")) {
		t.Fatal("the sealed file shows its contents")
	}
	if got, err := k.open("/y/client.yaml", a); err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("open after the rename: %q %v", got, err)
	}
	b, _ := k.seal("/x/client.yaml", secret)
	if bytes.Equal(a[sealHeadLen:], b[sealHeadLen:]) {
		t.Fatal("two writes of the same file must not look alike")
	}
	if got, err := k.open("/x/empty", mustSeal(t, k, "/x/empty", nil)); err != nil || len(got) != 0 {
		t.Fatalf("empty file: %q %v", got, err)
	}
}

func mustSeal(t *testing.T, k *sealKey, path string, b []byte) []byte {
	t.Helper()
	out, err := k.seal(path, b)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestSealedFileRefusesEverythingElse(t *testing.T) {
	k := testSealKey(t)
	a := mustSeal(t, k, "/x/node.key", bytes.Repeat([]byte{7}, 32))
	fails := func(what string, k *sealKey, path string, data []byte) {
		t.Helper()
		if p, err := k.open(path, data); err == nil || !errors.Is(err, errSealed) || p != nil {
			t.Fatalf("%s: got %q, %v", what, p, err)
		}
	}
	fails("another key", testSealKey(t), "/x/node.key", a)
	fails("another file's name", k, "/x/client.yaml", a)
	for i := range a {
		if i < len(sealMagic) {
			continue // no longer sealed at all: the caller sees plain text
		}
		bad := append([]byte(nil), a...)
		bad[i] ^= 1
		fails("one changed bit", k, "/x/node.key", bad)
	}
	for n := len(sealMagic); n < len(a); n++ {
		fails("cut short", k, "/x/node.key", a[:n])
	}
}

func TestParseSealKey(t *testing.T) {
	k := testSealKey(t)
	for _, s := range []string{k.String(), k.String() + "\n", strings.TrimRight(k.String(), "="), string(k.raw[:])} {
		if got, err := parseSealKey([]byte(s)); err != nil || !got.same(k) {
			t.Fatalf("%d characters: %v", len(s), err)
		}
	}
	for _, s := range []string{"", "short", strings.Repeat("z", 64)} {
		if _, err := parseSealKey([]byte(s)); err == nil {
			t.Fatalf("%q accepted", s)
		}
	}
	if strings.Contains(k.ID(), k.String()[:8]) {
		t.Fatal("the id must not show the key")
	}
}
