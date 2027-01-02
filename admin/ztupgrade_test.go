package main

import (
	"strings"
	"testing"
	"time"
)

func (f *ztFakeClient) certOf(pub string) *SignedDeviceCert {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := len(f.certs) - 1; i >= 0; i-- {
		if f.certs[i].PubKey == pub {
			c := f.certs[i]
			return &c
		}
	}
	return nil
}

func (f *ztFakeClient) set(change func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change()
}

func peerRow(b byte, ip, name string, approved, exit bool) map[string]any {
	return map[string]any{"pubkey": testKeyB64(b), "overlay_ip": ip, "name": name, "approved": approved, "exit": exit}
}

// upgradeFixture is a network from before zero trust that has an admin key.
func upgradeFixture(t *testing.T) *ztFakeClient {
	t.Helper()
	f := newZTFake(t)
	f.older = true
	if _, err := genAdminKey(ztTestPassword); err != nil {
		t.Fatal(err)
	}
	f.set(func() {
		f.selfExit = true
		f.peers = []map[string]any{
			peerRow(2, "10.9.0.2", "nas", true, true),
			peerRow(3, "10.9.0.3", "phone", true, false),
			peerRow(4, "10.9.0.4", "stranger", false, true),
			peerRow(5, "10.9.0.5", "twin-a", true, false),
			peerRow(6, "10.9.0.5", "twin-b", true, false),
		}
	})
	return f
}

// The move copies the network as it works today: addresses and exit duty.
func TestUpgradeKeepsTheNetworkWorking(t *testing.T) {
	f := upgradeFixture(t)
	msg, err := upgradeNetwork(ztMain(), ztTestPassword, 0)
	if err != nil {
		t.Fatal(err)
	}
	if f.mode == nil || !f.mode.Enabled {
		t.Fatal("no mode was published")
	}
	if wait := time.Until(time.Unix(f.mode.EnforceAfter, 0)); wait < 23*time.Hour || wait > 25*time.Hour {
		t.Fatalf("enforced after %v, want a day", wait)
	}
	if f.order[len(f.order)-1] != "mode" {
		t.Fatalf("published in order %v; the mode must come last", f.order)
	}
	for _, c := range []struct {
		key  byte
		ip   string
		exit bool
	}{{1, "10.9.0.1", true}, {2, "10.9.0.2", true}, {3, "10.9.0.3", false}} {
		got := f.certOf(testKeyB64(c.key))
		if got == nil || got.OverlayIP != c.ip || got.Exit != c.exit {
			t.Fatalf("device %d: certificate %+v, want %s exit=%v", c.key, got, c.ip, c.exit)
		}
	}
	for _, k := range []byte{4, 5, 6} {
		if f.certOf(testKeyB64(k)) != nil {
			t.Fatalf("device %d got a certificate: a stranger, or two devices on one address", k)
		}
	}
	if !strings.Contains(msg, "2 other device(s)") || !strings.Contains(msg, "3 device(s) need a look") {
		t.Fatalf("message %q", msg)
	}
	if delegateKeyEncrypted == (len(f.dels) == 1) {
		t.Fatalf("%d admin device keys: only a panel that runs unattended makes its own", len(f.dels))
	}
	if _, err := upgradeNetwork(ztMain(), ztTestPassword, 0); err == nil {
		t.Fatal("a second upgrade would have started the trial again")
	}
}

func TestUpgradeChangesNothingOnFailure(t *testing.T) {
	f := upgradeFixture(t)
	if _, err := upgradeNetwork(ztMain(), "not the password", 0); err != errWrongPassword {
		t.Fatalf("err = %v", err)
	}
	if len(f.dels)+len(f.certs) != 0 || f.mode != nil {
		t.Fatalf("a wrong password still published %v", f.order)
	}
	f.set(func() { f.rejectCert = true })
	if _, err := upgradeNetwork(ztMain(), ztTestPassword, 0); err == nil || f.mode != nil {
		t.Fatalf("err %v, mode %+v: published although this node's certificate does not hold", err, f.mode)
	}
}

// A laptop that was closed during the upgrade, and a stranger.
func TestTrialCertifiesLateDevices(t *testing.T) {
	f := upgradeFixture(t)
	if _, err := upgradeNetwork(ztMain(), ztTestPassword, 0); err != nil {
		t.Fatal(err)
	}
	f.set(func() { f.peers = append(f.peers, peerRow(7, "10.9.0.7", "laptop", true, true)) })
	z, _ := fetchZT(ztMain())
	s := summarizeZT(ztMain(), z, listDevices(ztMain()), true)
	if s.State != "trial" || strings.Join(s.Waiting, ",") != "laptop" {
		t.Fatalf("state %s, waiting %v", s.State, s.Waiting)
	}
	if n, err := certifyWaiting(ztMain(), ztTestPassword); err != nil || n != 1 {
		t.Fatalf("certified %d, %v", n, err)
	}
	if c := f.certOf(testKeyB64(7)); c == nil || !c.Exit {
		t.Fatalf("laptop: %+v, want a certificate with the exit duty it has now", c)
	}
	if n, _ := certifyWaiting(ztMain(), ztTestPassword); n != 0 {
		t.Fatalf("signed %d again", n)
	}
	// A provisioned address change during the trial is followed as well.
	f.set(func() { f.peers[1]["overlay_ip"] = "10.9.0.33" })
	if n, _ := certifyWaiting(ztMain(), ztTestPassword); n != 1 || f.certOf(testKeyB64(3)).OverlayIP != "10.9.0.33" {
		t.Fatal("a device that changed its address keeps a certificate for the old one")
	}
}

// Once blocking has begun, an old approval is not enough; a new one is, and the
// device is told the address it was certified for.
func TestAfterTrialOnlyNewApprovalsCount(t *testing.T) {
	f := upgradeFixture(t)
	if _, err := upgradeNetwork(ztMain(), ztTestPassword, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := setEnforceAfter(ztMain(), ztTestPassword, 0); err != nil {
		t.Fatal(err)
	}
	old, fresh := peerRow(8, "10.9.0.8", "lost phone", false, true), peerRow(9, "10.9.0.9", "new phone", false, true)
	f.set(func() {
		old["approved_at"], fresh["approved_at"] = f.mode.Ts-100, f.mode.Ts+1
		f.peers = append(f.peers, old, fresh)
	})
	if n, err := certifyWaiting(ztMain(), ztTestPassword); err != nil || n != 1 {
		t.Fatalf("certified %d, %v", n, err)
	}
	if f.certOf(testKeyB64(8)) != nil {
		t.Fatal("a device approved long ago got in by itself")
	}
	c := f.certOf(testKeyB64(9))
	if c == nil || c.Exit {
		t.Fatalf("new phone: %+v; being an exit needs an admin's word", c)
	}
	if len(f.provisions) != 1 || f.provisions[0].Address != "10.9.0.9" {
		t.Fatalf("provisions %+v: the device must learn its certified address", f.provisions)
	}
	// A person lets the old one in, and an admin's exit setting counts.
	on := true
	f.set(func() {
		f.nodeConfig = map[string]SignedNodeConfig{testKeyB64(8): {PubKey: testKeyB64(8), ExitNode: &on}}
	})
	if msg := ztCertifyApproved(ztMain(), ztTestPassword, testKeyB64(8), false); !strings.Contains(msg, "certified at 10.9.0.8") {
		t.Fatalf("message %q", msg)
	}
	if c := f.certOf(testKeyB64(8)); c == nil || !c.Exit {
		t.Fatalf("certificate %+v, want the exit right the admin gave", c)
	}
}

func TestCertificatesFollowAdminChanges(t *testing.T) {
	f := upgradeFixture(t)
	if _, err := upgradeNetwork(ztMain(), ztTestPassword, 0); err != nil {
		t.Fatal(err)
	}
	phone, nas := testKeyB64(3), testKeyB64(2)
	if why := ztRefuseAddress(phone, "10.9.0.2/24"); !strings.Contains(why, "nas") {
		t.Fatalf("another device's address was given out: %q", why)
	}
	if why := ztRefuseAddress(phone, "10.9.0.77/24"); why != "" {
		t.Fatal(why)
	}
	ztFollowProvision(ztTestPassword, phone, "10.9.0.77/24", "Phone 2")
	if c := f.certOf(phone); c.OverlayIP != "10.9.0.77" || c.Name != "Phone 2" || c.Exit {
		t.Fatalf("after an address change: %+v", c)
	}
	off := false
	ztFollowExit(ztTestPassword, nas, &off)
	if c := f.certOf(nas); c.Exit || c.OverlayIP != "10.9.0.2" {
		t.Fatalf("after switching the exit off: %+v", c)
	}
	// A revoked device is not brought back by a rename.
	f.set(func() { f.revoked = map[string]bool{nas: true} })
	before := len(f.certs)
	ztFollowProvision(ztTestPassword, nas, "", "new name")
	if len(f.certs) != before {
		t.Fatal("a revoked device got a new certificate")
	}
}

func TestZTSummaryStates(t *testing.T) {
	f := upgradeFixture(t)
	sum := func(admin bool) ztSummary {
		z, err := fetchZT(ztMain())
		if err != nil {
			t.Fatal(err)
		}
		return summarizeZT(ztMain(), z, listDevices(ztMain()), admin)
	}
	limit := time.Now().Add(ztFakeLimit).Unix()
	if s := sum(false); s.State != "nokey" || s.Blocks {
		t.Fatalf("without an admin: %+v", s)
	}
	if s := sum(true); s.State != "setup" || s.Blocks || !s.RootHere || len(s.Problems) != 3 || s.EnforceAfter < limit {
		t.Fatalf("before the upgrade: %+v", s)
	}
	f.set(func() { f.older = false }) // its two weeks are over, or it is new
	if s := sum(true); s.State != "setup" || !s.Blocks {
		t.Fatalf("a closed network without certificates: %+v", s)
	}
	f.set(func() { f.older = true })
	if _, err := upgradeNetwork(ztMain(), ztTestPassword, 48*time.Hour); err != nil {
		t.Fatal(err)
	}
	f.set(func() {
		f.holders = []string{testKeyB64(1), testKeyB64(2)}
		f.trial = []map[string]any{{"pubkey": testKeyB64(3), "why": "it uses 10.9.0.9", "last": 1}}
	})
	s := sum(true)
	if s.State != "trial" || s.Certified != 3 || strings.Join(s.Unconfirmed, ",") != "phone" {
		t.Fatalf("in the trial: %+v", s)
	}
	if s.RenewsItself == delegateKeyEncrypted {
		t.Fatalf("renews itself = %v", s.RenewsItself)
	}
	found := false
	for _, p := range s.Problems {
		found = found || (p.Name == "phone" && p.Why == "it uses 10.9.0.9")
	}
	if !found {
		t.Fatalf("what the trial noted is not listed: %+v", s.Problems)
	}
	if _, err := setEnforceAfter(ztMain(), ztTestPassword, 0); err != nil {
		t.Fatal(err)
	}
	if s := sum(true); s.State != "on" || !s.Blocks {
		t.Fatalf("after the trial: %+v", s)
	}
	// It cannot be opened again.
	if _, err := setEnforceAfter(ztMain(), ztTestPassword, 72*time.Hour); err == nil {
		t.Fatal("a network that blocks was opened again")
	}
}

// An older network keeps its trial when nobody else is connected: the others may
// just be switched off. A closed network has no trial.
func TestSetUpWhileAlone(t *testing.T) {
	f := upgradeFixture(t)
	f.set(func() { f.peers = nil })
	if _, err := upgradeNetwork(ztMain(), ztTestPassword, 0); err != nil {
		t.Fatal(err)
	}
	if wait := time.Until(time.Unix(f.mode.EnforceAfter, 0)); wait < 23*time.Hour {
		t.Fatalf("devices that are switched off are blocked after %v", wait)
	}
	f = newZTFake(t)
	if _, err := genAdminKey(ztTestPassword); err != nil {
		t.Fatal(err)
	}
	if _, err := upgradeNetwork(ztMain(), ztTestPassword, 72*time.Hour); err != nil {
		t.Fatal(err)
	}
	if f.mode.EnforceAfter > time.Now().Unix() {
		t.Fatal("a closed network says that it is open")
	}
}

// The lifetime changes, and nothing else does.
func TestCertLifetime(t *testing.T) {
	f := upgradeFixture(t)
	if setCertLifetime(ztMain(), ztTestPassword, 7) == nil {
		t.Fatal("a network without certificates got a mode")
	}
	if _, err := upgradeNetwork(ztMain(), ztTestPassword, 0); err != nil {
		t.Fatal(err)
	}
	was := *f.mode
	if err := setCertLifetime(ztMain(), ztTestPassword, 7); err != nil {
		t.Fatal(err)
	}
	if m := f.mode; m.CertLifetime != 7*86400 || !m.Enabled || m.EnforceAfter != was.EnforceAfter || m.Ts != was.Ts || m.Epoch <= was.Epoch {
		t.Fatalf("mode %+v, was %+v", m, was)
	}
	for _, bad := range []int{0, -3, 400} {
		if setCertLifetime(ztMain(), ztTestPassword, bad) == nil {
			t.Fatalf("%d days accepted", bad)
		}
	}
}

// Taking an approval back takes the certificate away. It is not renewed and not
// signed again by itself, only by a new approval.
func TestDenyVoidsTheCertificate(t *testing.T) {
	f := upgradeFixture(t)
	if _, err := upgradeNetwork(ztMain(), ztTestPassword, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := setEnforceAfter(ztMain(), ztTestPassword, 0); err != nil {
		t.Fatal(err)
	}
	phone := testKeyB64(3)
	if _, err := ztApprove(ztMain(), ztTestPassword, phone, "deny", false); err != nil {
		t.Fatal(err)
	}
	if c := f.certOf(phone); c == nil || c.NotAfter > 10 || c.NotAfter <= c.NotBefore {
		t.Fatalf("the newest certificate is %+v", c)
	}
	f.set(func() {
		for _, p := range f.peers {
			if p["pubkey"] == phone {
				p["approved"] = false
			}
		}
	})
	if n, err := renewCerts(ztMain(), ztTestPassword); n != 0 || err != nil {
		t.Fatalf("renewed %d, %v", n, err)
	}
	if n, err := certifyWaiting(ztMain(), ztTestPassword); n != 0 || err != nil {
		t.Fatalf("signed %d again, %v", n, err)
	}
	if msg, err := ztApprove(ztMain(), ztTestPassword, phone, "approve", false); err != nil || !strings.Contains(msg, "certified at 10.9.0.3") {
		t.Fatalf("approved again: %q, %v", msg, err)
	}
	if c := f.certOf(phone); time.Until(time.Unix(c.NotAfter, 0)) < 24*time.Hour {
		t.Fatalf("the new certificate is %+v", c)
	}
	if delegateKeyEncrypted { // the container's own key signs without one
		if _, err := ztApprove(ztMain(), "not the password", phone, "deny", false); err != errWrongPassword {
			t.Fatalf("err = %v", err)
		}
	}
}
