package main

// approvalbind.go signs approvals bound to the network they are for, and
// migrates a network's older, unbound approvals (the client's netbind.go).
//
// One admin key can govern several isolated networks (secondary networks
// inherit it), so an approval that does not name its network could be
// replayed from one into another. Each approval now carries the target
// network's tag, which the client reports in /api/info. A client too old to
// report one gets the old, unbound form, which it can verify.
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
	"fmt"
	"log"
	"net/http"
	"time"
)

// otherNetwork: net, as the panels name networks, is not the main one. Only the
// root key signs for those: a delegate key is certified for the main network.
func otherNetwork(net string) bool { return net != "" && net != "main" }

// netIDFor is the id of another network, as in the name of its control socket
// (the client's multinet.go).
func netIDFor(name string) string {
	h := sha256.Sum256([]byte(name))
	return hex.EncodeToString(h[:4])
}

func canonicalApprovalNet(net, action, pubB64 string, seq, ts int64) string {
	return fmt.Sprintf("OVLYAPPROVE2|%s|%s|%s|%d|%d", net, action, pubB64, seq, ts)
}

// networkTagOn is the network tag the client on sock reports, or "".
func networkTagOn(sock string) string {
	code, body, err := ctlOn(sock, http.MethodGet, "/api/info", nil)
	if err != nil || code != http.StatusOK {
		return ""
	}
	var m struct {
		Tag string `json:"network_tag"`
	}
	_ = json.Unmarshal(body, &m)
	return m.Tag
}

// signApprovalBound signs an approval for the network tagged net ("" = the
// old unbound form). rootOnly: see otherNetwork.
func signApprovalBound(password, targetPubB64, action, net string, rootOnly bool) (SignedApproval, error) {
	adminKeyMu.Lock()
	defer adminKeyMu.Unlock()
	seq := time.Now().UnixNano()
	ts := time.Now().Unix()
	msg := canonicalApproval(action, targetPubB64, seq, ts)
	if net != "" {
		msg = canonicalApprovalNet(net, action, targetPubB64, seq, ts)
	}
	sig, err := adminSignB64(password, []byte(msg), rootOnly)
	if err != nil {
		return SignedApproval{}, err
	}
	return SignedApproval{Action: action, PubKey: targetPubB64, Seq: seq, Ts: ts, Sig: sig, Net: net}, nil
}

// resignUnboundApprovals re-signs, bound to net, every approval the client
// on sock still holds without a network tag.
func resignUnboundApprovals(password, sock, net string, rootOnly bool) {
	if net == "" {
		return // the client predates network binding
	}
	code, body, err := ctlOn(sock, http.MethodGet, "/api/approvals-unbound", nil)
	if err != nil || code != http.StatusOK {
		return
	}
	var list []struct {
		PubKey string `json:"pubkey"`
		Action string `json:"action"`
	}
	if json.Unmarshal(body, &list) != nil || len(list) == 0 {
		return
	}
	done := 0
	for _, a := range list {
		if a.Action != "approve" && a.Action != "deny" {
			continue
		}
		rec, err := signApprovalBound(password, a.PubKey, a.Action, net, rootOnly)
		if err != nil {
			log.Printf("[admission] re-signing approvals for network binding stopped: %v", err)
			break
		}
		blob, _ := json.Marshal(rec)
		if c, _, err := ctlOn(sock, http.MethodPost, "/api/approve-signed", blob); err == nil && c == http.StatusOK {
			done++
		}
	}
	log.Printf("[admission] re-signed %d of %d older approval(s) so they are bound to this network", done, len(list))
}

// approveOnOther approves this device on another network of it, and the device
// pub ("" = no other). The first approval closes a network to every device that
// has none, so the one that manages it must not be left out. pub, which an admin
// is sharing to the network, is not a reason to close it to devices that are
// connected there and were let in without an approval.
func approveOnOther(password, sock, pub string) {
	var self struct {
		Tag      string `json:"network_tag"`
		Pub      string `json:"public_key"`
		Approved bool   `json:"self_approved"`
	}
	code, body, err := ctlOn(sock, http.MethodGet, "/api/info", nil)
	if err != nil || code != http.StatusOK || json.Unmarshal(body, &self) != nil || self.Tag == "" || self.Pub == "" {
		return // it does not run, or its client is too old
	}
	if pub != "" && !self.Approved {
		var peers []struct {
			Pub      string `json:"pubkey"`
			Approved bool   `json:"approved"`
		}
		code, body, err := ctlOn(sock, http.MethodGet, "/api/sessions", nil)
		if err != nil || code != http.StatusOK || json.Unmarshal(body, &peers) != nil {
			return
		}
		for _, p := range peers {
			if !p.Approved && p.Pub != pub {
				return
			}
		}
	}
	var l []string
	if !self.Approved {
		l = append(l, self.Pub)
	}
	if pub != "" {
		l = append(l, pub)
	}
	for _, p := range l {
		rec, err := signApprovalBound(password, p, "approve", self.Tag, true)
		if err != nil {
			log.Printf("[admission] could not approve a device on another network: %v", err)
			return
		}
		blob, _ := json.Marshal(rec)
		if code, body, err := ctlOn(sock, http.MethodPost, "/api/approve-signed", blob); err != nil || code != http.StatusOK {
			log.Printf("[admission] could not approve a device on another network: %v %s", err, body)
		}
	}
}
