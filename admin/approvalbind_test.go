package main

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

// guestFixture is a device with an admin key that also runs a guest network.
func guestFixture(t *testing.T) (main, guest *ztFakeClient, at ztAt) {
	t.Helper()
	main = newZTFake(t)
	if _, err := genAdminKey(ztTestPassword); err != nil {
		t.Fatal(err)
	}
	newAdminMessage(ztTestPassword)
	akf, _ := currentAdminKeyFile()
	fp := adminKeyFingerprintB64(akf.PublicKey)
	id := netIDFor("guests")
	at, err := ztAtID(id)
	if err != nil || string(at) != mainCtlSocket()+"."+id {
		t.Fatalf("socket of the guest network: %q, %v", at, err)
	}
	guest = (&ztFakeClient{tag: "guest-tag", trustedFP: fp}).serve(t, string(at))
	main.set(func() {
		main.networks = []map[string]any{
			{"id": "main", "network_name": "home", "main": true, "running": true},
			{"id": id, "network_name": "guests", "running": true},
			{"id": netIDFor("stopped"), "network_name": "stopped", "running": false},
		}
	})
	return main, guest, at
}

// The first device that is shared to a guest network sets it up: certificates
// for this node and for the device, which has never connected there, all of them
// for that network only.
func TestSharingSetsUpAGuestNetwork(t *testing.T) {
	main, guest, at := guestFixture(t)
	guest.set(func() { guest.addresses = map[string]string{testKeyB64(2): "10.8.0.2"} })
	mainCerts := len(main.certs)

	msg := ztFollowShare(ztTestPassword, testKeyB64(2), "guests", "share", true)
	if !strings.Contains(msg, "certified at 10.8.0.2") {
		t.Fatalf("message %q", msg)
	}
	if guest.mode == nil || !guest.mode.Enabled || guest.mode.Net != "guest-tag" || guest.mode.EnforceAfter > time.Now().Unix() {
		t.Fatalf("mode %+v", guest.mode)
	}
	if c := guest.certOf(testKeyB64(1)); c == nil || c.Net != "guest-tag" {
		t.Fatalf("this node's certificate %+v", c)
	}
	if c := guest.certOf(testKeyB64(2)); c == nil || c.Net != "guest-tag" || c.OverlayIP != "10.8.0.2" || !c.Exit {
		t.Fatalf("the device's certificate %+v", c)
	}
	if len(main.certs) != mainCerts {
		t.Fatal("a certificate went to the main network")
	}
	if len(main.provisions)+len(guest.provisions) != 0 {
		t.Fatal("an address assignment names no network, so none may be signed for a guest network")
	}
	approved := map[string]bool{}
	for _, a := range guest.approvals {
		sig, _ := base64.StdEncoding.DecodeString(a.Sig)
		if a.Net != "guest-tag" || a.Action != "approve" || len(sig) == 0 || bytes.HasPrefix(sig, ztSigEnvelope) {
			t.Fatalf("not signed by the root key for that network: %+v", a)
		}
		approved[a.PubKey] = true
	}
	if len(approved) != 2 {
		t.Fatalf("approved %v, want the device and this node", approved)
	}
	// The container's own key is certified there now, separately from the main
	// network, so it renews there too.
	if passwordNeededOn(at, false) != delegateKeyEncrypted || !passwordNeededOn(at, true) {
		t.Fatal("who can sign for the guest network is wrong")
	}

	// Taking the device off voids its certificate there. It is not revoked: that
	// would lock it out of the main network as well.
	if msg := ztFollowShare(ztTestPassword, testKeyB64(2), "guests", "unshare", false); msg != "" {
		t.Fatalf("message %q", msg)
	}
	if c := guest.certOf(testKeyB64(2)); c.NotAfter > 10 || c.Exit {
		t.Fatalf("it still has %+v", c)
	}
	if len(main.certs) != mainCerts {
		t.Fatal("the main network was touched")
	}
	if msg := ztFollowShare(ztTestPassword, testKeyB64(2), "stopped", "share", false); !strings.Contains(msg, "does not run") {
		t.Fatalf("message %q", msg)
	}
}

// On an older guest network that is still open, letting one device in must not
// close it to those that are connected there without an approval.
func TestSharingToAnOlderGuestNetwork(t *testing.T) {
	_, guest, at := guestFixture(t)
	guest.set(func() {
		guest.older = true
		guest.peers = []map[string]any{peerRow(2, "10.8.0.2", "new", false, false), peerRow(3, "10.8.0.3", "old", false, false)}
	})
	if msg, err := ztApprove(at, ztTestPassword, testKeyB64(2), "approve", false); err != nil || !strings.Contains(msg, "certified") {
		t.Fatalf("%q, %v", msg, err)
	}
	if len(guest.approvals) != 0 {
		t.Fatalf("closed the network to a connected device: %+v", guest.approvals)
	}
	if guest.certOf(testKeyB64(2)) == nil || guest.certOf(testKeyB64(3)) != nil {
		t.Fatalf("certificates %+v", guest.certs)
	}
	if wait := time.Until(time.Unix(guest.mode.EnforceAfter, 0)); wait < ztUpgradeGraceMax-time.Hour {
		t.Fatalf("it closes after %v: too soon to look at the other devices", wait)
	}
	// Once approvals are in use, that device is just one that waits.
	guest.set(func() { guest.peers[1]["approved"] = true })
	if _, err := ztApprove(at, ztTestPassword, testKeyB64(4), "approve", false); err != nil {
		t.Fatal(err)
	}
	if len(guest.approvals) != 0 && guest.approvals[0].PubKey != testKeyB64(4) {
		t.Fatalf("approved %+v", guest.approvals)
	}
}

// Renewal covers every network this admin key governs, and no other.
func TestRenewalCoversGuestNetworks(t *testing.T) {
	main, guest, _ := guestFixture(t)
	other := (&ztFakeClient{tag: "other", trustedFP: "sha256:someone else"}).serve(t, mainCtlSocket()+"."+netIDFor("friends"))
	main.set(func() {
		main.networks = append(main.networks, map[string]any{"id": netIDFor("friends"), "network_name": "friends", "running": true})
	})
	nets := ztNetworks()
	if len(nets) != 2 || nets[0].ID != "main" || nets[0].Name != "home" || nets[1].Name != "guests" {
		t.Fatalf("networks %+v", nets)
	}
	old := SignedDeviceCert{PubKey: testKeyB64(5), OverlayIP: "10.8.0.5", Name: "nas", Tags: []string{"server"}, Exit: true,
		NotAfter: time.Now().Add(time.Hour).Unix()}
	for _, f := range []*ztFakeClient{guest, other} {
		f.set(func() {
			f.mode = &SignedZTMode{Enabled: true, CertLifetime: 30 * 86400}
			f.certs = []SignedDeviceCert{old}
		})
	}
	ztRenewAll(ztTestPassword)
	c := guest.certOf(testKeyB64(5))
	if len(guest.certs) != 2 || c.Net != "guest-tag" || !c.Exit || len(c.Tags) != 1 || time.Until(time.Unix(c.NotAfter, 0)) < 20*24*time.Hour {
		t.Fatalf("renewed %+v", guest.certs)
	}
	if len(other.certs) != 1 {
		t.Fatal("signed for a network that has another admin")
	}
}
