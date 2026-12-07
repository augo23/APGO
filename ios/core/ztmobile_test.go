package overlaymobile

import (
	"encoding/base64"
	"path/filepath"
	"testing"
	"time"
)

func TestPhoneDelegateApprovesWithoutPassword(t *testing.T) {
	e := newZTTestEnv(t)
	overlayCIDR = "10.99.0.0/24"
	t.Cleanup(func() { overlayCIDR = "" })
	dir := t.TempDir()
	t.Setenv("ZT_DELEGATE_KEY_FILE", filepath.Join(dir, "delegate.key"))

	if delegateActive() {
		t.Fatal("no delegate key yet, but reported active")
	}
	pubB64, err := DelegatePublicKey()
	if err != nil {
		t.Fatal(err)
	}
	again, _ := DelegatePublicKey()
	if again != pubB64 {
		t.Fatal("delegate key not persisted")
	}
	if ApproveDevice("", base64.StdEncoding.EncodeToString(make([]byte, 32)), "approve") == nil {
		t.Fatal("an uncertified phone approved without the admin password")
	}

	// The root admin certifies the phone's key.
	d := SignedDelegation{Net: currentNetworkTag(), Action: "grant", DelegatePub: pubB64, Name: "my phone",
		NotBefore: time.Now().Add(-time.Minute).Unix(), NotAfter: time.Now().Add(time.Hour).Unix(), Serial: time.Now().UnixNano()}
	d.Sig = e.rootSign(canonicalDelegation(d))
	if err := e.submit(ztKindDelegation, d); err != nil {
		t.Fatal(err)
	}
	if !DelegateActive() {
		t.Fatal("certified delegate not active")
	}
	e.enable()

	dev := [32]byte{0x55, 7}
	devB64 := base64.StdEncoding.EncodeToString(dev[:])
	if err := ApproveDevice("", devB64, "approve"); err != nil {
		t.Fatalf("certified phone could not approve: %v", err)
	}
	c, ok := ztCertFor(dev)
	if !ok {
		t.Fatal("approval under zero trust did not issue a certificate")
	}
	want := ztDeviceAddress(dev)
	if c.rec.OverlayIP != want || want == "" {
		t.Fatalf("certificate names %q, want the device's derived address %q", c.rec.OverlayIP, want)
	}
	if !admitted(dev) {
		t.Fatal("device not admitted after approval")
	}
	if err := IssueDeviceCert("", devB64, "10.99.0.77", "Phone,admin", true); err != nil {
		t.Fatal(err)
	}
	c, _ = ztCertFor(dev)
	if c.rec.OverlayIP != "10.99.0.77" || !c.tags["phone"] || !c.rec.Exit {
		t.Fatalf("reissued certificate wrong: %+v", c.rec)
	}
}
