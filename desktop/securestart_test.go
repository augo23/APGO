package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func (f *ztFakeClient) moveTo(name, psk string) {
	f.mu.Lock()
	f.netName, f.netPSK = name, psk
	f.sealed, f.mode, f.certs, f.dels, f.order = nil, nil, nil, nil, nil
	f.mu.Unlock()
	netIDCache.Lock()
	netIDCache.id = ""
	netIDCache.Unlock()
	ztCertifiedCache.invalidate()
}

func (f *ztFakeClient) steps() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.order)
}

func TestCreateNetworkChecks(t *testing.T) {
	newZTFake(t)
	for _, c := range [][3]string{
		{" ", ztTestPassword, ztTestPassword},
		{"home", ztTestPassword, "something else entirely"},
		{"home", "elevenchars", "elevenchars"},
	} {
		if _, err := createNetwork(c[0], c[1], c[2]); err == nil {
			t.Errorf("created a network from %q", c)
		}
	}
	if adminKeyConfigured() {
		t.Fatal("a refused network left an admin key behind")
	}
}

// The admin key exists before the client has ever run on the network. The
// client gets it, the certificate and the mode once it does, and not before.
func TestSecureStart(t *testing.T) {
	f := newZTFake(t)
	old := secureStartPoll
	secureStartPoll = 5 * time.Millisecond
	t.Cleanup(func() { secureStartPoll = old; secureStartLatest.Store(nil) })

	n, err := createNetwork(" home ", ztTestPassword, ztTestPassword)
	if err != nil {
		t.Fatal(err)
	}
	if n.Name != "home" || len(n.PSK) != len("base64:")+44 || !strings.HasPrefix(n.adminFP(), "sha256:") {
		t.Fatalf("network %+v", n)
	}
	if n2, err := createNetwork("home", ztTestPassword, ztTestPassword); err != nil || n2.PSK == n.PSK || n2.AdminPub == n.AdminPub {
		t.Fatal("two networks share a key")
	} else {
		n2.discard()
	}
	if !localAdminKeyIs(n.AdminPub) {
		t.Fatal("giving up on a second network lost the first one's admin key")
	}

	// The client is still on another network: its admin key must not go there.
	n.finishWhenConnected(ztTestPassword)
	time.Sleep(50 * time.Millisecond)
	if got := f.steps(); len(got) != 0 {
		t.Fatalf("the previous network was sent %v", got)
	}
	if adminKeyAvailable() {
		t.Fatal("the new admin key counts as the previous network's")
	}

	f.mu.Lock()
	f.localRequired = true
	f.mu.Unlock()
	f.moveTo(n.Name, n.PSK)
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if got := f.steps(); slices.Contains(got, "mode") {
			if got[0] != "sealed" || got[len(got)-1] != "mode" || !slices.Contains(got, "cert") {
				t.Fatalf("order %v: want the admin key first and the mode last", got)
			}
			break
		}
		if time.Now().After(end) {
			t.Fatalf("not finished: %v", f.steps())
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.mode.EnforceAfter > time.Now().Unix() {
		t.Fatal("a new network has a trial period")
	}
}

// An interrupted start leaves the network closed, and the Zero trust page
// finishes it with the password.
func TestSecureStartInterrupted(t *testing.T) {
	f := newZTFake(t)
	n, err := createNetwork("home", ztTestPassword, ztTestPassword)
	if err != nil {
		t.Fatal(err)
	}
	f.localRequired = true
	f.moveTo(n.Name, n.PSK)
	z, err := fetchZT()
	if err != nil {
		t.Fatal(err)
	}
	if s := summarizeZT(z, listDevices(), false); s.State != "unfinished" || !s.RootHere {
		t.Fatalf("summary %+v", s)
	}
	if _, err := upgradeNetwork(ztTestPassword, 0); err != nil {
		t.Fatal(err)
	}
	if got := f.steps(); got[0] != "sealed" || got[len(got)-1] != "mode" {
		t.Fatalf("order %v", got)
	}
}

// Under zero trust no other device has a copy of the admin key, so a computer
// that switches between networks must find each one's again.
func TestAdminKeyReturnsWithItsNetwork(t *testing.T) {
	f := newZTFake(t)
	home, err := createNetwork("home", ztTestPassword, ztTestPassword)
	if err != nil {
		t.Fatal(err)
	}
	work, err := createNetwork("work", ztTestPassword, ztTestPassword)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		for _, n := range []newNetwork{home, work} {
			f.moveTo(n.Name, n.PSK)
			if akf, ok := currentAdminKeyFile(); !ok || akf.PublicKey != n.AdminPub {
				t.Fatalf("round %d: no admin key for %s", i, n.Name)
			}
		}
	}
	f.moveTo("cafe", "base64:AAAA")
	if adminKeyAvailable() {
		t.Fatal("a third network got one of the keys")
	}
	files, _ := filepath.Glob(filepath.Dir(adminKeyPath()) + "/admin.key*")
	keys := 0
	for _, p := range files {
		if !strings.HasSuffix(p, ".network") {
			keys++
		}
		if st, err := os.Stat(p); err != nil || st.Mode().Perm()&0o077 != 0 {
			t.Errorf("%s: %v %v", p, st, err)
		}
	}
	if keys != 2 {
		t.Fatalf("%d key files for two networks: %v", keys, files)
	}
}
