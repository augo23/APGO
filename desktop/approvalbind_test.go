package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"testing"
)

// This device's delegate key is certified on the main network only, so what is
// signed for another network must carry the root key's signature.
func TestApprovalsOnAnotherNetwork(t *testing.T) {
	newZTFake(t)
	if _, err := genAdminKey(ztTestPassword); err != nil {
		t.Fatal(err)
	}
	newNetworkZTMessage(ztTestPassword)

	var peers []map[string]any
	selfApproved := false
	var got []SignedApproval
	sock := mainCtlSocket() + "." + netIDFor("guests")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var out any = map[string]bool{"ok": true}
		switch r.URL.Path {
		case "/api/info":
			out = map[string]any{"public_key": testKeyB64(1), "network_tag": "guest-tag", "self_approved": selfApproved}
		case "/api/sessions":
			out = peers
		case "/api/approve-signed":
			var a SignedApproval
			_ = json.NewDecoder(r.Body).Decode(&a)
			got = append(got, a)
		}
		_ = json.NewEncoder(w).Encode(out)
	})}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })

	if s, err := netSocketByID(netIDFor("guests")); err != nil || s != sock {
		t.Fatalf("socket of the other network: %q, %v", s, err)
	}

	// Sharing a device approves it, and the one that manages the network.
	approveOnOther(ztTestPassword, sock, testKeyB64(2))
	if len(got) != 2 || got[0].PubKey != testKeyB64(1) || got[1].PubKey != testKeyB64(2) {
		t.Fatalf("approved %+v", got)
	}
	for _, a := range got {
		sig, _ := base64.StdEncoding.DecodeString(a.Sig)
		if a.Net != "guest-tag" || a.Action != "approve" || len(sig) == 0 || bytes.HasPrefix(sig, ztSigEnvelope) {
			t.Fatalf("not signed by the root key for that network: %+v", a)
		}
	}

	// But not if that would cut off a device that was let in without one.
	got, peers = nil, []map[string]any{{"pubkey": testKeyB64(3), "approved": false}}
	approveOnOther(ztTestPassword, sock, testKeyB64(2))
	if len(got) != 0 {
		t.Fatalf("closed the network to a connected device: %+v", got)
	}

	// Once approvals are in use, that device is just one that waits.
	selfApproved = true
	approveOnOther(ztTestPassword, sock, testKeyB64(2))
	if len(got) != 1 || got[0].PubKey != testKeyB64(2) {
		t.Fatalf("approved %+v", got)
	}

	if !passwordNeeded(otherNetwork("0123abcd")) {
		t.Fatal("another network needs the admin password")
	}
}
