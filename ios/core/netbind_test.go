package overlaymobile

import (
	"encoding/base64"
	"errors"
	"path/filepath"
	"testing"
)

func resetNetBind(t *testing.T) {
	t.Helper()
	t.Setenv("NETCONFIG_FILE", filepath.Join(t.TempDir(), "netconfig.json"))
	netBind.Lock()
	netBind.loaded, netBind.past, netBind.current = false, nil, ""
	netBind.Unlock()
}

// An approval signed for one network is refused on another that trusts the
// same admin key; old unbound approvals stop being accepted once the network
// has been re-signed; a signed rename keeps the old name's records valid.
func TestApprovalsBoundToNetwork(t *testing.T) {
	e := newZTTestEnv(t)
	resetNetBind(t)
	setCurrentNetwork("net-a")
	oldStore := approvals
	approvals = &approvalStore{recs: map[[32]byte]storedApproval{}}
	t.Cleanup(func() { approvals = oldStore })

	sign := func(net, pub string, seq int64) SignedApproval {
		a := SignedApproval{Action: "approve", PubKey: pub, Seq: seq, Ts: 1, Net: net}
		if net == "" {
			a.Sig = e.rootSign(canonicalApproval(a.Action, a.PubKey, a.Seq, a.Ts))
		} else {
			a.Sig = e.rootSign(canonicalApprovalNet(net, a.Action, a.PubKey, a.Seq, a.Ts))
		}
		return a
	}
	pk := func(b byte) string {
		var k [32]byte
		k[0] = b
		return base64.StdEncoding.EncodeToString(k[:])
	}

	if _, ok := verifyApproval(sign(networkTag("net-a"), pk(1), 1)); !ok {
		t.Fatal("approval for this network refused")
	}
	if _, ok := verifyApproval(sign(networkTag("net-b"), pk(1), 1)); ok {
		t.Fatal("approval signed for another network accepted")
	}
	// A bound record cannot be relabelled: the tag is inside the signature.
	moved := sign(networkTag("net-b"), pk(1), 1)
	moved.Net = networkTag("net-a")
	if _, ok := verifyApproval(moved); ok {
		t.Fatal("re-tagged approval accepted")
	}

	// Before migration: unbound approvals still work (old panels, old nodes).
	old := sign("", pk(2), 1)
	pub, ok := verifyApproval(old)
	if !ok {
		t.Fatal("unbound approval refused before the network was migrated")
	}
	approvals.applySigned(old, pub)

	// The panel re-signs it bound; the bound copy supersedes it.
	re := sign(networkTag("net-a"), pk(2), 2)
	pub, ok = verifyApproval(re)
	if !ok {
		t.Fatal("re-signed approval refused")
	}
	approvals.applySigned(re, pub)
	if approvals.hasUnbound() || !approvals.hasBound() {
		t.Fatal("migration state wrong")
	}
	// Now an old unbound approval (say, from another network sharing the
	// key) is refused.
	if _, ok := verifyApproval(sign("", pk(3), 1)); ok {
		t.Fatal("unbound approval accepted after migration")
	}
	// ...but this node's own file still loads (verified when it arrived).
	if _, ok := verifyApprovalFrom(sign("", pk(3), 1), true); !ok {
		t.Fatal("stored approval refused on load")
	}

	// A signed rename: records bound to the old name stay valid here.
	leavingCurrentNetwork()
	setCurrentNetwork("net-a-renamed")
	if _, ok := verifyApproval(sign(networkTag("net-a"), pk(4), 1)); !ok {
		t.Fatal("approval bound to this network's previous name refused")
	}
	if _, ok := verifyApproval(sign(networkTag("net-b"), pk(4), 1)); ok {
		t.Fatal("another network accepted after a rename")
	}
	// The remembered names survive a restart.
	netBind.Lock()
	netBind.loaded, netBind.past = false, nil
	netBind.Unlock()
	if !networkTagAccepted(networkTag("net-a")) {
		t.Fatal("previous network name forgotten across a restart")
	}
}

func TestZTRecordsBoundToNetwork(t *testing.T) {
	e := newZTTestEnv(t)
	m := SignedZTMode{Net: networkTag("some-other-net"), Enabled: true, CertLifetime: 3600, Epoch: 1, Ts: 1}
	m.Sig = e.rootSign(canonicalZTMode(m))
	if err := e.submit(ztKindMode, m); !errors.Is(err, errZTOtherNetwork) {
		t.Fatalf("mode record for another network: %v", err)
	}
	c := certFor([32]byte{9}, "10.99.0.9", nil, false)
	c.Net = networkTag("some-other-net")
	c.Sig = e.rootSign(canonicalDeviceCert(c))
	if err := e.submit(ztKindCert, c); !errors.Is(err, errZTOtherNetwork) {
		t.Fatalf("certificate for another network: %v", err)
	}
}
