package main

// ztdefault.go signs a network's first certificates as soon as it has an admin,
// and keeps them from running out. Shared verbatim by the container admin panel
// (admin/) and the desktop app (desktop/).
//
// Without an admin key nobody can let a device in, and creating one is the first
// moment certificates can be signed. So that always happens in the same step.
// There is nothing to opt out of: a network is zero trust or it does not work.
//
// Certificates expire, so there has to be a renewal nobody has to remember:
//
//   - the container signs with its own unencrypted admin device key and renews
//     every 10 minutes (startZTRenewer), so certificates last a month and one
//     that stays down for two weeks cuts nobody off;
//   - the desktop's keys are behind a password, so its certificates last 90
//     days, are renewed whenever that password is typed for anything
//     (ztRenewSoon), and it warns well before they run out (ztWarnExpiry).

import (
	"errors"
	"fmt"
	"log"
	"sync/atomic"
	"time"
)

const (
	// ztSelfDelegationDays is how long the container's own admin device key is
	// good for. Everything it signed stops counting when it runs out.
	ztSelfDelegationDays = 5 * 365
)

// setUpNewAdmin signs the first certificates right after genAdminKey made the
// network's admin key. The mode is published LAST, and only once this node's own
// certificate is known to be valid. It returns a line for the person.
func setUpNewAdmin(password string) (string, error) {
	z, err := fetchZT(ztMain())
	if err != nil {
		return "", err
	}
	if z.ready() {
		return "", errors.New("this network has its certificates already")
	}
	m, others, _, err := ztSetUp(ztMain(), password, ztUpgradeGrace)
	if err != nil {
		return "", err
	}
	if m.EnforceAfter <= time.Now().Unix() {
		return "Your network is ready: a device gets in only after you approve it here. Add devices with the join QR.", nil
	}
	return fmt.Sprintf("From %s on only devices you approved get in. The %d device(s) connected now have their certificate; approve any other device before then, or it will be cut off.",
		time.Unix(m.EnforceAfter, 0).Format("2006-01-02 15:04"), others), nil
}

// newAdminMessage runs setUpNewAdmin and words the outcome. The admin key exists
// either way.
func newAdminMessage(password string) string {
	msg, err := setUpNewAdmin(password)
	if err != nil {
		log.Printf("[zt] the first certificates were not signed: %v", err)
		return "One step is left: the certificates could not be signed yet (" + err.Error() + "). Finish it under Zero trust. No new device gets in before that."
	}
	log.Printf("[zt] %s", msg)
	return msg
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
	go ztRenewAll(password)
}

var ztWarnedAt atomic.Int64

// ztWarnExpiry tells the person, at most once a day, that certificates are about
// to run out and nothing is renewing them.
func ztWarnExpiry() {
	now := time.Now()
	if now.Unix()-ztWarnedAt.Load() < 86400 || !canSignAdmin() {
		return
	}
	d, _ := loadDelegateRecord()
	for _, n := range ztNetworks() {
		z, err := fetchZT(n.at)
		if err != nil {
			continue
		}
		msg := ztExpiryWarning(z, delegateFPHex(d.PublicKey), now)
		if msg == "" {
			continue
		}
		if n.at != ztMain() {
			msg = "Network " + n.Name + ": " + msg
		}
		ztWarnedAt.Store(now.Unix())
		log.Printf("[zt] %s", msg)
		ztAlert(msg)
	}
}

// ztExpiryWarning is the text of that warning, or "" if all is well.
func ztExpiryWarning(z ztRemote, ownDelegateFP string, now time.Time) string {
	if !z.ready() {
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
