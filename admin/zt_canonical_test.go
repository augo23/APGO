package main

import (
	"crypto/sha256"
	"encoding/base64"
	"path/filepath"
	"testing"
)

// The same vectors as client/zt_test.go TestZTCanonicalVectors: a signer and
// a verifier that disagree on one byte reject every record silently.
func TestZTCanonicalMatchesClient(t *testing.T) {
	c := SignedDeviceCert{Net: "NT", PubKey: "PK", OverlayIP: "10.0.0.1", Name: "a|b%", Tags: []string{"b", "A", "a"},
		Exit: true, NotBefore: 1, NotAfter: 2, Serial: 3}
	if got, want := canonicalDeviceCert(c), "OVLYCERT2|NT|PK|10.0.0.1|a%7Cb%25|a,b|1|1|2|3"; got != want {
		t.Fatalf("cert canonical %q, want %q", got, want)
	}
	d := SignedDelegation{Net: "NT", Action: "grant", DelegatePub: "DP", Name: "n", NotBefore: 1, NotAfter: 2, Serial: 3}
	if got, want := canonicalDelegation(d), "OVLYDELEG2|NT|grant|DP|n|1|2|3"; got != want {
		t.Fatalf("delegation canonical %q, want %q", got, want)
	}
	m := SignedZTMode{Net: "NT", Enabled: true, EnforceAfter: 5, CertLifetime: 6, Epoch: 7, Ts: 8}
	if got, want := canonicalZTMode(m), "OVLYZTMODE2|NT|true|5|6|7|8"; got != want {
		t.Fatalf("mode canonical %q, want %q", got, want)
	}
	a := SignedACL{Net: "NT", Rules: []ACLRule{{From: "tag:p", To: "*", Proto: "tcp", Ports: "22"}}, Epoch: 1, Ts: 2}
	if got, want := canonicalACL(a), "OVLYACL2|NT|1|2|tag:p>*>tcp>22"; got != want {
		t.Fatalf("acl canonical %q, want %q", got, want)
	}
}

func TestACLTextParsing(t *testing.T) {
	rules, err := parseACLText("# comment\ntag:phone -> tag:server tcp 22,443\n\n* -> internet * *\n")
	if err != nil || len(rules) != 2 || rules[0].Ports != "22,443" || rules[1].To != "internet" {
		t.Fatalf("parse: %v %+v", err, rules)
	}
	for _, bad := range []string{"tag:a -> tag:b tcp", "internet -> * tcp *", "tag:A! -> * tcp *", "* -> * tcp 0", "* -> * gre *", "* -> * tcp 9-1"} {
		if _, err := parseACLText(bad); err == nil {
			t.Fatalf("accepted bad rule %q", bad)
		}
	}
	if aclText(rules) != "tag:phone -> tag:server tcp 22,443\n* -> internet * *\n" {
		t.Fatalf("round trip: %q", aclText(rules))
	}
}

func TestDelegateKeyEnvelope(t *testing.T) {
	dir := t.TempDir()
	testDelegateKeyFile = filepath.Join(dir, "delegate-key.json")
	t.Cleanup(func() { testDelegateKeyFile = "" })
	pass := "correct horse battery"
	pubB64, err := createDelegateKey("test", pass)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := createDelegateKey("again", pass); err == nil {
		t.Fatal("a second delegate key replaced the first")
	}
	msg := []byte("OVLYCERT1|x")
	sigB64, err := delegateSignB64(pass, msg)
	if delegateKeyEncrypted {
		if _, err := delegateSignB64("wrong passphrase!", msg); err != errWrongPassphrase {
			t.Fatalf("wrong passphrase: %v", err)
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	sig, _ := base64.StdEncoding.DecodeString(sigB64)
	raw, _ := base64.StdEncoding.DecodeString(pubB64)
	fp := sha256.Sum256(raw)
	if string(sig[:8]) != "OVLYDLG1" || string(sig[8:40]) != string(fp[:]) {
		t.Fatal("envelope layout differs from client/ztcore.go")
	}
	pk, err := adminSig.UnmarshalBinaryPublicKey(raw)
	if err != nil || !adminSig.Verify(pk, msg, sig[40:], nil) {
		t.Fatal("delegate signature does not verify")
	}
}
