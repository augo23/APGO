//go:build !windows

package main

import (
	"strings"
	"testing"
	"time"
)

func TestZTDeviceFollowsItsCertificate(t *testing.T) {
	e := newZTTestEnv(t)
	oldCIDR, oldIP := overlayCIDR, myOverlayIP()
	overlayCIDR = "10.99.0.0/24"
	t.Cleanup(func() {
		overlayCIDR = oldCIDR
		setMyOverlayIP(oldIP)
		provisions.mu.Lock()
		delete(provisions.recs, gKP.pub)
		provisions.mu.Unlock()
	})
	setMyOverlayIP("10.99.0.50")
	if _, ok := ztOwnAddress(); ok || ztKeepOwnAddress() {
		t.Fatal("no certificate, and yet it decides")
	}
	e.cert(gKP.pub, "10.99.0.50", false)
	if ztKeepOwnAddress() {
		t.Fatal("in the move period the certificate does not decide yet")
	}
	ztMoveEnds.Store(0)
	if !ztKeepOwnAddress() {
		t.Fatal("the certified address is up for discussion")
	}
	time.Sleep(time.Millisecond)
	e.cert(gKP.pub, "10.99.0.60", false)
	if ip, ok := ztOwnAddress(); !ok || ip != "10.99.0.60" || ztWithMask(ip) != "10.99.0.60/24" {
		t.Fatalf("own address %q, %v", ip, ok)
	}

	// An admin assigns another address: the certificate for it follows at once,
	// so the device does not go back in between. If none comes, it does.
	assign := func(at time.Time) {
		provisions.mu.Lock()
		provisions.recs[gKP.pub] = SignedProvision{PubKey: b64Key(gKP.pub), Address: "10.99.0.70/24", Seq: at.UnixNano()}
		provisions.mu.Unlock()
	}
	assign(time.Now())
	if ip, _ := ztOwnAddress(); ip != "10.99.0.70" {
		t.Fatalf("went back to %s", ip)
	}
	c := certFor(gKP.pub, "10.99.0.60", nil, false)
	c.Serial = time.Now().Add(-time.Hour).UnixNano()
	c.Sig = e.rootSign(canonicalDeviceCert(c))
	zt.mu.Lock()
	delete(zt.certs, gKP.pub)
	zt.mu.Unlock()
	if err := e.submit(ztKindCert, c); err != nil {
		t.Fatal(err)
	}
	assign(time.Now().Add(-2 * time.Minute))
	if ip, _ := ztOwnAddress(); ip != "10.99.0.60" {
		t.Fatalf("stays on %s without a certificate for it", ip)
	}

	// Never outside the network's own addresses.
	time.Sleep(time.Millisecond)
	e.cert(gKP.pub, "192.0.2.1", false)
	if ip, ok := ztOwnAddress(); ok {
		t.Fatalf("a certificate moves the device to %s", ip)
	}
}

// The address proposed for a device that has never connected is the one it will
// derive, unless another device has that.
func TestZTAddressForNewDevice(t *testing.T) {
	e := newZTTestEnv(t)
	oldCIDR := overlayCIDR
	overlayCIDR = "10.99.0.0/24"
	t.Cleanup(func() { overlayCIDR = oldCIDR })
	dev := [32]byte{0x42, 7}
	first, err := deriveOverlayIP(overlayCIDR, dev)
	if err != nil {
		t.Fatal(err)
	}
	if ip := ztAddressFor(dev); ip != stripMask(first) {
		t.Fatalf("proposed %s, it will take %s", ip, first)
	}
	e.cert([32]byte{9}, stripMask(first), false)
	next := ztAddressFor(dev)
	if next == "" || next == stripMask(first) || !strings.HasPrefix(next, "10.99.0.") {
		t.Fatalf("proposed %q although %s is taken", next, first)
	}
	e.cert(dev, next, false)
	if ip := ztAddressFor(dev); ip != next {
		t.Fatalf("a certified device keeps its address, got %s", ip)
	}
}
