package main

import (
	"bytes"
	"encoding/base64"
	"testing"
	"time"
)

// What a device that knows the network key, but was not admitted, is told.
func TestZTWithholdsFromStrangers(t *testing.T) {
	e := newZTTestEnv(t)
	member, stranger := [32]byte{5}, [32]byte{6}
	frame := func(kind byte, body string) []byte {
		return append(append(append([]byte(nil), ctlMagic...), kind), body...)
	}
	about := `{"pubkey":"` + base64.StdEncoding.EncodeToString(stranger[:]) + `"}`

	for _, k := range []byte("NVYDFSTEIO") {
		if !ztMayTell(frame(k, "x"), stranger) {
			t.Fatalf("%c withheld on a network without zero trust", k)
		}
	}
	e.cert(gKP.pub, "10.99.0.1", false)
	e.cert(member, "10.99.0.5", false)
	if err := e.submit(ztKindMode, e.mode(true, time.Now().Add(-time.Second))); err != nil {
		t.Fatal(err)
	}
	for _, k := range []byte("NVYDFSTEIO") {
		if !ztMayTell(frame(k, "x"), member) {
			t.Errorf("%c withheld from a member", k)
		}
		if ztMayTell(frame(k, "x"), stranger) {
			t.Errorf("%c sent to a stranger", k)
		}
	}
	for _, k := range []byte("VYDF") {
		if !ztMayTell(frame(k, about), stranger) {
			t.Errorf("%c about the device itself was withheld from it", k)
		}
	}
	for _, k := range []byte{ztFrame, 'P', 'A', 'C', 'X', 'M', 'm', pqResetFrame} {
		if !ztMayTell(frame(k, "x"), stranger) {
			t.Errorf("%c is needed to connect and be admitted", k)
		}
	}

	// Its name is a claim until it is admitted.
	ztNotePeerName(stranger, "mum's phone")
	if resolvePeerName(stranger) != "" || ztClaimedName(stranger) != "mum's phone" {
		t.Fatalf("name %q, claimed %q", resolvePeerName(stranger), ztClaimedName(stranger))
	}
	ztNotePeerName(member, "nas")
	if resolvePeerName(member) != "nas" || ztClaimedName(member) != "" {
		t.Fatal("a member's name is not used")
	}

	// A device that waits for its own approval says who it is.
	zt.mu.Lock()
	delete(zt.certs, gKP.pub)
	zt.mu.Unlock()
	if !ztMayTell(frame('N', "me"), stranger) {
		t.Fatal("a waiting device does not say who it is")
	}
}

func (e *ztTestEnv) cert(pub [32]byte, ip string, exit bool) {
	e.t.Helper()
	c := certFor(pub, ip, nil, exit)
	c.Sig = e.rootSign(canonicalDeviceCert(c))
	if err := e.submit(ztKindCert, c); err != nil {
		e.t.Fatal(err)
	}
}

func (e *ztTestEnv) mode(enabled bool, enforceAfter time.Time) SignedZTMode {
	now := time.Now()
	m := SignedZTMode{Net: currentNetworkTag(), Enabled: enabled, EnforceAfter: enforceAfter.Unix(),
		CertLifetime: 86400, Epoch: now.UnixNano(), Ts: now.Unix()}
	m.Sig = e.rootSign(canonicalZTMode(m))
	return m
}

// A device that gets its certificate in the move period gets the others' at
// once too. It would cut them off otherwise when it starts to block.
func TestWelcomeInTheMovePeriod(t *testing.T) {
	_, ss, got := quietNet(t, 1)
	self := gKP
	e := newZTTestEnv(t)
	gKP = self
	peer := ss[0].peerStatic
	third := [32]byte{7, 7}
	e.cert(third, "10.99.0.7", false)
	got(0)
	e.cert(peer, "10.99.0.8", false)
	time.Sleep(50 * time.Millisecond)
	recordJobs.Wait()
	want := base64.StdEncoding.EncodeToString(third[:])
	for _, f := range got(0) {
		if bytes.Contains(f, []byte(want)) {
			return
		}
	}
	t.Fatal("the certificate of the other device was not sent")
}
