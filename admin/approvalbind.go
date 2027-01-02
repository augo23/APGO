package main

// approvalbind.go signs approvals bound to the network they are for, and
// migrates a network's older, unbound approvals (the client's netbind.go).
//
// One admin key can govern several isolated networks (guest networks inherit
// it), so an approval that does not name its network could be replayed from one
// into another. Each approval now carries the target network's tag, which the
// client reports in /api/info. A client too old to report one gets the old,
// unbound form, which it can verify.
//
// The client keeps accepting unbound approvals until every one it holds has
// been re-signed. So after the operator approves a device (the admin key is
// unlocked at that moment), the panel re-signs every unbound approval that
// network still holds. Each new copy has a higher sequence number and
// replaces the old one everywhere it spreads.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"
)

// netIDFor is the id of another network, as in the name of its control socket
// (the client's multinet.go).
func netIDFor(name string) string {
	h := sha256.Sum256([]byte(name))
	return hex.EncodeToString(h[:4])
}

func canonicalApprovalNet(net, action, pubB64 string, seq, ts int64) string {
	return fmt.Sprintf("OVLYAPPROVE2|%s|%s|%s|%d|%d", net, action, pubB64, seq, ts)
}

// signApprovalBound signs an approval for the network at. A client too old for
// network tags gets the old, unbound form.
func signApprovalBound(at ztAt, password, targetPubB64, action string) (SignedApproval, error) {
	net := at.tag()
	adminKeyMu.Lock()
	defer adminKeyMu.Unlock()
	seq := time.Now().UnixNano()
	ts := time.Now().Unix()
	msg := canonicalApproval(action, targetPubB64, seq, ts)
	if net != "" {
		msg = canonicalApprovalNet(net, action, targetPubB64, seq, ts)
	}
	sig, err := adminSignOn(at, password, []byte(msg), false)
	if err != nil {
		return SignedApproval{}, err
	}
	return SignedApproval{Action: action, PubKey: targetPubB64, Seq: seq, Ts: ts, Sig: sig, Net: net}, nil
}

// approveOn signs an approval and hands it to the network's client.
func approveOn(at ztAt, password, pub, action string) error {
	rec, err := signApprovalBound(at, password, pub, action)
	if err != nil {
		return err
	}
	blob, _ := json.Marshal(rec)
	code, resp, err := at.call(http.MethodPost, "/api/approve-signed", blob)
	if err == nil && code != http.StatusOK {
		err = fmt.Errorf("the client refused the approval: %s", strings.TrimSpace(string(resp)))
	}
	return err
}

// resignUnboundApprovals re-signs, bound to its network, every approval the
// client still holds without a network tag.
func resignUnboundApprovals(at ztAt, password string) {
	if at.tag() == "" {
		return // the client predates network binding
	}
	var list []struct {
		PubKey string `json:"pubkey"`
		Action string `json:"action"`
	}
	if !at.get("/api/approvals-unbound", &list) || len(list) == 0 {
		return
	}
	done := 0
	for _, a := range list {
		if a.Action != "approve" && a.Action != "deny" {
			continue
		}
		if err := approveOn(at, password, a.PubKey, a.Action); err != nil {
			log.Printf("[admission] re-signing approvals for network binding stopped: %v", err)
			break
		}
		done++
	}
	log.Printf("[admission] re-signed %d of %d older approval(s) so they are bound to this network", done, len(list))
}

var errNetworkNotHere = errors.New("that network does not run on this device")

// ztApprove lets the device pub into a network, or takes that back ("deny"). exit
// makes it an exit node there. It returns what happened, for the person.
//
// A device gets in with a certificate, so approving signs one and denying voids
// it. The approval itself is still signed: it tells the other admin devices that
// a person let this device in, and an older network that is moving goes by it.
func ztApprove(at ztAt, password, pub, action string, exit bool) (string, error) {
	self, ok := at.info()
	if !ok || self.PubKey == "" {
		return "", errNetworkNotHere
	}
	if action == "deny" {
		if err := approveOn(at, password, pub, action); err != nil {
			return "", err
		}
		return "", ztVoidCert(at, password, pub)
	}
	z, zerr := fetchZT(at)
	// While an older network is moving, the first approval closes it to every
	// device that has none (the client's approvals.go). Letting one device in is
	// no reason to cut off those that are connected there without. Its
	// certificate is enough.
	alone := true
	if zerr == nil && z.WarnOnly && !self.Approved {
		for _, d := range listDevices(at) {
			alone = alone && (d.Self || d.Approved || d.PubKey == pub)
		}
	}
	if alone {
		if err := approveOn(at, password, pub, action); err != nil {
			return "", err
		}
		if !self.Approved {
			// The one that manages the network must not be left out.
			if err := approveOn(at, password, self.PubKey, action); err != nil {
				return "", err
			}
		}
	}
	if zerr != nil {
		return "", nil // a client without certificates
	}
	// The first device let in also sets the network up, if that was not done
	// yet. A network of this device's own that is still moving is left alone: how
	// long its trial lasts is for the person to say, on the Zero trust page.
	if !z.ready() && (z.Active || at != ztMain()) {
		if err := rootPasswordOK(password); err != nil {
			return "approved, but this network has no certificates yet: open Zero trust to sign them", nil
		}
		if _, _, _, err := ztSetUp(at, password, ztUpgradeGraceMax); err != nil {
			return "approved, but this network has no certificates yet: " + err.Error(), nil
		}
	}
	// The key is unlocked now: bind this network's older approvals to it, so they
	// can no longer be replayed elsewhere.
	inBackground(func() { resignUnboundApprovals(at, password) })
	return ztCertifyApproved(at, password, pub, exit), nil
}

// ztFollowShare gives a device that was just shared into a guest network its
// certificate there, before it has ever connected, or takes it back.
func ztFollowShare(password, pub, network, action string, exit bool) string {
	at, err := ztAtID(netIDFor(network))
	if err != nil {
		return err.Error()
	}
	do, what := "approve", "it cannot connect there yet: "
	if action != "share" {
		do, what = "deny", "it left, but it still has its certificate there: "
	}
	msg, err := ztApprove(at, password, pub, do, exit)
	if err != nil {
		return what + err.Error()
	}
	return msg
}
