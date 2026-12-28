package main

// ztdefault.go makes zero trust the DEFAULT for a new network. Shared verbatim
// by the container admin panel (admin/) and the desktop app (desktop/).
//
// A network becomes a zero-trust network when its admin key is created: that is
// the first moment anyone can sign certificates, and usually there is only one
// node. enableZTForNewNetwork certifies what is there and switches the mode on.
// The person can opt out where the key is created, and switch it off later on
// the Zero trust page. Networks that already have an admin key are never
// touched: switching those on needs a person to check that every device is
// certified (docs/zero-trust.md).
//
// Certificates expire, so a default has to come with renewal nobody has to
// remember:
//
//   - the container signs with its own unencrypted admin device key and renews
//     every 10 minutes (startZTRenewer), so certificates last a week;
//   - the desktop's keys are behind a password, so its certificates last 90
//     days, are renewed whenever that password is typed for anything
//     (ztRenewSoon), and it warns well before they run out (ztWarnExpiry).

import (
	"errors"
	"fmt"
	"log"
	"os"
	"sync/atomic"
	"time"
)

const (
	// ztNewNetworkGrace is how long a network that already had other devices
	// when its admin key was made only warns.
	ztNewNetworkGrace = 24 * time.Hour
	// ztSelfDelegationDays is how long the container's own admin device key is
	// good for. Everything it signed stops counting when it runs out.
	ztSelfDelegationDays = 5 * 365
)

// enableZTForNewNetwork switches zero trust on right after genAdminKey made the
// network's admin key. The mode is published LAST, and only once this node's
// own certificate is known to be valid, so a failure leaves an ordinary network
// and not one that locked itself out. It returns a line for the person.
func enableZTForNewNetwork(password string) (string, error) {
	z, err := fetchZT()
	if err != nil {
		return "", err
	}
	if z.Mode != nil {
		return "", errors.New("this network already has a zero-trust setting")
	}
	lifeDays := ztNewNetworkCertDays
	if !delegateKeyEncrypted {
		// Unattended renewal needs a key that signs with no password.
		d, have := loadDelegateRecord()
		if !have {
			name, _ := os.Hostname()
			if _, err := createDelegateKey(name, ""); err != nil {
				return "", err
			}
			d, _ = loadDelegateRecord()
		}
		if err := grantDelegation(password, d.PublicKey, d.Name, ztSelfDelegationDays); err != nil {
			return "", err
		}
	}

	exits := currentExits()
	others := 0
	for _, d := range listDevices() {
		// Everyone connected now was just approved (bootstrapApprovals).
		if !d.Self {
			others++
		}
		if d.OverlayIP == "" {
			continue // still connecting: listed as uncertified on the page
		}
		adminKeyMu.Lock()
		c, err := signDeviceCert(password, d.PubKey, d.OverlayIP, d.Name, nil, exits[d.PubKey], time.Duration(lifeDays)*24*time.Hour)
		adminKeyMu.Unlock()
		if err == nil {
			err = ztSubmit("cert", c)
		}
		if err != nil {
			return "", err
		}
	}
	if z, err = fetchZT(); err != nil {
		return "", err
	}
	selfOK := false
	for _, c := range z.Certs {
		selfOK = selfOK || (c.Valid && c.PubKey == z.SelfPubKey)
	}
	if !selfOK {
		return "", errors.New("this node's own certificate was not accepted")
	}

	delay := time.Duration(0)
	if others > 0 {
		delay = ztNewNetworkGrace
	}
	m, err := publishZTMode(password, true, delay, lifeDays)
	if err != nil {
		return "", err
	}
	if delay == 0 {
		return "Zero trust is on: a device gets in only after you approve it here. Add devices with the join QR.", nil
	}
	return fmt.Sprintf("Zero trust is on, and starts blocking on %s. The %d device(s) connected now are certified; approve any other device before then, or it will be cut off.",
		time.Unix(m.EnforceAfter, 0).Format("2006-01-02 15:04"), others), nil
}

// newNetworkZTMessage runs enableZTForNewNetwork and words the outcome. The
// admin key exists either way.
func newNetworkZTMessage(password string) string {
	msg, err := enableZTForNewNetwork(password)
	if err != nil {
		log.Printf("[zt] zero trust was not switched on for the new network: %v", err)
		return "Zero trust is OFF: it could not be switched on (" + err.Error() + "). Any device with the network key can connect until you switch it on under Zero trust."
	}
	log.Printf("[zt] %s", msg)
	return msg
}

// currentExits lists the devices acting as an exit now. Under zero trust that
// needs a right in the certificate, so leaving it out would break full VPN.
func currentExits() map[string]bool {
	out := map[string]bool{}
	var self struct {
		PubKey string `json:"public_key"`
		Exit   bool   `json:"exit_node"`
	}
	if ztGetJSON("/api/info", &self) && self.Exit {
		out[self.PubKey] = true
	}
	var ss []struct {
		PubKey string `json:"pubkey"`
		Exit   bool   `json:"exit"`
	}
	if ztGetJSON("/api/sessions", &ss) {
		for _, s := range ss {
			if s.Exit {
				out[s.PubKey] = true
			}
		}
	}
	return out
}

// ztRenewedAt is when ztRenewSoon last ran (Unix seconds).
var ztRenewedAt atomic.Int64

// ztRenewSoon renews certificates past half their life with a password that
// just signed something else, at most once an hour. Where nothing can renew
// unattended (the desktop), this is what keeps a network in use from expiring.
func ztRenewSoon(password string) {
	last, now := ztRenewedAt.Load(), time.Now().Unix()
	if password == "" || now-last < 3600 || !ztRenewedAt.CompareAndSwap(last, now) {
		return
	}
	go func() {
		z, err := fetchZT()
		if err != nil || !z.Required {
			return
		}
		if n, err := renewCerts(password); err != nil {
			log.Printf("[zt] certificate renewal failed after %d: %v", n, err)
		} else if n > 0 {
			log.Printf("[zt] renewed %d device certificate(s)", n)
		}
	}()
}

var ztWarnedAt atomic.Int64

// ztWarnExpiry tells the person, at most once a day, that certificates are about
// to run out and nothing is renewing them.
func ztWarnExpiry() {
	now := time.Now()
	if now.Unix()-ztWarnedAt.Load() < 86400 || !canSignAdmin() {
		return
	}
	z, err := fetchZT()
	if err != nil {
		return
	}
	d, _ := loadDelegateRecord()
	if msg := ztExpiryWarning(z, delegateFPHex(d.PublicKey), now); msg != "" {
		ztWarnedAt.Store(now.Unix())
		log.Printf("[zt] %s", msg)
		ztAlert(msg)
	}
}

// ztExpiryWarning is the text of that warning, or "" if all is well.
func ztExpiryWarning(z ztRemote, ownDelegateFP string, now time.Time) string {
	if !z.Required {
		return ""
	}
	for _, d := range z.Delegations {
		if d.Valid && d.FP == ownDelegateFP && time.Unix(d.NotAfter, 0).Sub(now) < 30*24*time.Hour {
			return "This admin device's own key expires on " + time.Unix(d.NotAfter, 0).Format("2006-01-02") +
				", and every certificate it signed with it. Certify it again on the Zero trust page."
		}
	}
	life := ztLifetime(z)
	n := 0
	var first int64
	for _, c := range z.Certs {
		left := time.Unix(c.NotAfter, 0).Sub(now)
		if c.Revoked || left > life/4 || left < 0 {
			continue
		}
		if n++; first == 0 || c.NotAfter < first {
			first = c.NotAfter
		}
	}
	if n == 0 {
		return ""
	}
	return fmt.Sprintf("%d device certificate(s) expire soon, the first on %s, and those devices will then be cut off. Open Zero trust and click Renew certificates.",
		n, time.Unix(first, 0).Format("2006-01-02"))
}
