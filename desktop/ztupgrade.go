package main

// ztupgrade.go moves an EXISTING network to zero trust in one step, and keeps
// certificates in line with what admins change afterwards. Shared verbatim by
// the container admin panel (admin/) and the desktop app (desktop/).
//
// What makes the move safe is that it copies the network as it works today:
//
//  1. every device that is connected and approved gets a certificate for the
//     address it uses now, with the exit right if it is an exit now;
//  2. the mode is published last, and only if this node's own certificate was
//     accepted, so a failure on the way changes nothing;
//  3. for a trial period (a day unless told otherwise) nothing is blocked. Each
//     node notes what it would have blocked, and the page lists it. A device
//     that was switched off gets its certificate when it connects.
//
// It can be run again at any time: it signs only what is missing.

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	ztUpgradeGrace    = 24 * time.Hour
	ztUpgradeGraceMax = 14 * 24 * time.Hour
)

// ztCertJob is a certificate still to be signed.
type ztCertJob struct {
	dev  ztDevice
	name string
	tags []string
	exit bool
}

// ztSkipped is a device that gets none, and why, in words for a person.
type ztSkipped struct {
	PubKey string `json:"pubkey"`
	Name   string `json:"name"`
	Why    string `json:"why"`
}

func (d ztDevice) label() string {
	if d.Name != "" {
		return d.Name
	}
	if d.Claimed != "" {
		return fmt.Sprintf("%s (calls itself %q)", d.OverlayIP, d.Claimed)
	}
	if d.OverlayIP != "" {
		return d.OverlayIP
	}
	return d.Code
}

// ztCertWork compares the devices connected now with the certificates there
// are, and returns what has to be signed so that every approved device keeps
// working as it does today: its address, and its exit duty.
func ztCertWork(z ztRemote, devs []ztDevice) (jobs []ztCertJob, skipped []ztSkipped) {
	certs := map[string]ztRemoteCert{}
	for _, c := range z.Certs {
		certs[c.PubKey] = c
	}
	users := map[string]int{} // address -> connected devices using it
	connected := map[string]bool{}
	for _, d := range devs {
		connected[d.PubKey] = true
		if d.Approved || d.Self {
			users[d.OverlayIP]++
		}
	}
	for _, d := range devs {
		skip := func(why string) {
			skipped = append(skipped, ztSkipped{PubKey: d.PubKey, Name: d.label(), Why: why})
		}
		c, have := certs[d.PubKey]
		switch {
		case !d.Approved && !d.Self:
			skip("not approved")
			continue
		case have && c.Revoked:
			skip("revoked")
			continue
		case d.OverlayIP == "":
			skip("still connecting, its address is not known yet")
			continue
		case users[d.OverlayIP] > 1:
			skip("another device uses the same address " + d.OverlayIP + "; give one of them a new address first")
			continue
		}
		if owner, taken := ztAddressTaken(z, d.OverlayIP, d.PubKey); taken && !connected[owner.PubKey] {
			skip("the address " + d.OverlayIP + " is certified for " + certLabel(owner) + ", which is not connected; revoke that device or change the address")
			continue
		}
		if have && c.Valid && c.OverlayIP == d.OverlayIP && (c.Exit || !d.Exit) {
			continue // in order
		}
		j := ztCertJob{dev: d, name: d.Name, exit: d.Exit}
		if j.name == "" {
			j.name = d.Claimed // a person has just compared its code
		}
		if have {
			j.tags, j.exit = c.Tags, j.exit || c.Exit
			if j.name == "" {
				j.name = c.Name
			}
		}
		jobs = append(jobs, j)
	}
	return jobs, skipped
}

func certLabel(c ztRemoteCert) string {
	if c.Name != "" {
		return c.Name
	}
	return c.KeyFP
}

// ztAddressTaken returns the valid certificate that gives ip to another device.
func ztAddressTaken(z ztRemote, ip, pub string) (ztRemoteCert, bool) {
	for _, c := range z.Certs {
		if c.Valid && c.OverlayIP == ip && c.PubKey != pub {
			return c, true
		}
	}
	return ztRemoteCert{}, false
}

// ztSignJobs signs and publishes certificates; tags are added to those of a
// device's current certificate.
func ztSignJobs(password string, jobs []ztCertJob, tags []string, life time.Duration) (int, error) {
	adminKeyMu.Lock()
	defer adminKeyMu.Unlock()
	for i, j := range jobs {
		c, err := signDeviceCert(password, j.dev.PubKey, j.dev.OverlayIP, j.name, append(append([]string{}, j.tags...), tags...), j.exit, life)
		if err == nil {
			err = ztSubmit("cert", c)
		}
		if err != nil {
			return i, err
		}
	}
	return len(jobs), nil
}

// ztPrepareSigner gives a panel that runs unattended a signing key of its own,
// certified by the root key, so that it can renew certificates by itself.
func ztPrepareSigner(password string) error {
	if delegateKeyEncrypted || delegateCertified() {
		return nil
	}
	d, have := loadDelegateRecord()
	if !have {
		name, _ := os.Hostname()
		if _, err := createDelegateKey(name, ""); err != nil {
			return err
		}
		d, _ = loadDelegateRecord()
	}
	return grantDelegation(password, d.PublicKey, d.Name, ztSelfDelegationDays)
}

// rootPasswordOK checks the root admin password before anything is changed.
func rootPasswordOK(password string) error {
	akf, ok := currentAdminKeyFile()
	if !ok {
		return errors.New("this needs the network's main admin key, which is not on this device. Open the admin panel of the device where the network was created")
	}
	seed, err := decryptSeed(akf, password)
	if err != nil {
		return errWrongPassword
	}
	zero(seed)
	return nil
}

// ztSwitchOn certifies every connected, approved device and then publishes the
// mode. Nothing is blocked before grace is over; with no other device around
// there is nothing to try out, and it starts at once.
func ztSwitchOn(password string, grace time.Duration) (SignedZTMode, int, []ztSkipped, error) {
	var none SignedZTMode
	if err := ztPrepareSigner(password); err != nil {
		return none, 0, nil, err
	}
	z, err := fetchZT()
	if err != nil {
		return none, 0, nil, err
	}
	devs := listDevices()
	jobs, skipped := ztCertWork(z, devs)
	if _, err := ztSignJobs(password, jobs, nil, ztNewNetworkCertDays*24*time.Hour); err != nil {
		return none, 0, nil, err
	}
	if z, err = fetchZT(); err != nil {
		return none, 0, nil, err
	}
	selfOK, certified := false, 0
	valid := map[string]bool{}
	for _, c := range z.Certs {
		if c.Valid {
			valid[c.PubKey] = true
			selfOK = selfOK || c.PubKey == z.SelfPubKey
		}
	}
	if !selfOK {
		return none, 0, skipped, errors.New("this node's own certificate was not accepted")
	}
	others := 0
	for _, d := range devs {
		if !d.Self {
			others++
			if valid[d.PubKey] {
				certified++
			}
		}
	}
	if others == 0 {
		grace = 0
	}
	m, err := publishZTMode(password, true, grace, ztNewNetworkCertDays)
	return m, certified, skipped, err
}

// upgradeNetwork is the "Upgrade this network" button.
func upgradeNetwork(password string, grace time.Duration) (string, error) {
	if grace <= 0 {
		grace = ztUpgradeGrace
	}
	if grace > ztUpgradeGraceMax {
		grace = ztUpgradeGraceMax
	}
	z, err := fetchZT()
	if err != nil {
		return "", err
	}
	if z.Mode != nil && z.Mode.Enabled {
		return "", errors.New("zero trust is already on for this network")
	}
	if err := rootPasswordOK(password); err != nil {
		return "", err
	}
	if err := handOverAdminKey(); err != nil {
		return "", err
	}
	m, certified, skipped, err := ztSwitchOn(password, grace)
	if err != nil {
		return "", err
	}
	// Approvals from before network binding stop travelling under zero trust.
	inBackground(func() { resignUnboundApprovals(password, mainCtlSocket(), ztNet(), false) })
	log.Printf("[zt] network upgraded: %d other device(s) certified, %d skipped, enforced from %s",
		certified, len(skipped), time.Unix(m.EnforceAfter, 0).Format(time.RFC3339))
	if m.EnforceAfter <= time.Now().Unix() {
		return "Zero trust is on: a device gets in only after you approve it here.", nil
	}
	msg := fmt.Sprintf("Done. %d other device(s) got their certificate. Nothing is blocked until %s; until then you can see here what would be.",
		certified, time.Unix(m.EnforceAfter, 0).Format("2006-01-02 15:04"))
	if len(skipped) > 0 {
		msg += fmt.Sprintf(" %d device(s) need a look first.", len(skipped))
	}
	return msg, nil
}

// setEnforceAfter starts blocking now (0) or moves the start of it.
func setEnforceAfter(password string, in time.Duration) (string, error) {
	z, err := fetchZT()
	if err != nil {
		return "", err
	}
	if z.Mode == nil || !z.Mode.Enabled {
		return "", errors.New("zero trust is not switched on yet")
	}
	if in > ztUpgradeGraceMax {
		in = ztUpgradeGraceMax
	}
	m, err := publishZTMode(password, true, in, int(ztLifetime(z)/(24*time.Hour)))
	if err != nil {
		return "", err
	}
	if in <= 0 {
		return "Zero trust now blocks every device without a certificate.", nil
	}
	return "Nothing is blocked until " + time.Unix(m.EnforceAfter, 0).Format("2006-01-02 15:04") + ".", nil
}

// ztWaiting lists the certificates to sign now without asking anyone again.
//
// During the trial: everything ztCertWork finds. Afterwards only a device an
// admin approved since zero trust was switched on, but which was not connected
// then. An older approval does not count any more: whether a device that stayed
// away during the whole trial still belongs here is for a person to say.
func ztWaiting(z ztRemote, devs []ztDevice) []ztCertJob {
	if z.Mode == nil || !z.Mode.Enabled {
		return nil
	}
	if z.WarnOnly {
		jobs, _ := ztCertWork(z, devs)
		return jobs
	}
	had := map[string]bool{}
	for _, c := range z.Certs {
		had[c.PubKey] = true // expired or voided: renewal's business, or a person's
	}
	fresh := make([]ztDevice, 0, len(devs))
	for _, d := range devs {
		if !d.Self && !had[d.PubKey] && d.ApprovedAt >= z.Mode.Ts {
			d.Approved, d.Exit = true, adminExitSetting(d.PubKey)
			fresh = append(fresh, d)
		}
	}
	jobs, _ := ztCertWork(z, fresh)
	return jobs
}

// certifyWaiting signs them.
func certifyWaiting(password string) (int, error) {
	z, err := fetchZT()
	if err != nil {
		return 0, err
	}
	jobs := ztWaiting(z, listDevices())
	if len(jobs) == 0 {
		return 0, nil
	}
	n, err := ztSignJobs(password, jobs, nil, ztLifetime(z))
	if err == nil && z.Active {
		for _, j := range jobs {
			ztAssignAddress(password, j.dev)
		}
	}
	return n, err
}

// startZTCertifier signs waiting certificates every minute where that needs no
// person (the container's own key).
func startZTCertifier() {
	if delegateKeyEncrypted {
		return
	}
	go func() {
		for range time.Tick(time.Minute) {
			if !delegateCertified() {
				continue
			}
			if n, err := certifyWaiting(""); err != nil {
				log.Printf("[zt] could not certify a waiting device: %v", err)
			} else if n > 0 {
				log.Printf("[zt] certified %d approved device(s) that connected", n)
			}
		}
	}()
}

// adminExitSetting reports whether an admin made this device an exit node.
// Under zero trust a device's own word for it is not enough.
func adminExitSetting(pub string) bool {
	var rec SignedNodeConfig
	return ztGetJSON("/api/node-config-record?pubkey="+url.QueryEscape(pub), &rec) &&
		rec.PubKey == pub && rec.ExitNode != nil && *rec.ExitNode
}

// ztAssignAddress tells a device the address its certificate names. A device
// that is configured with another one moves to it; otherwise everything it sent
// would be dropped for coming from the wrong address.
func ztAssignAddress(password string, d ztDevice) {
	rec, err := signProvision(password, d.PubKey, d.OverlayIP, "")
	if err != nil {
		log.Printf("[zt] could not assign %s its certified address: %v", d.label(), err)
		return
	}
	b, _ := json.Marshal(rec)
	if code, resp, err := ztCtl(http.MethodPost, "/api/provision-signed", b); err != nil || code != http.StatusOK {
		log.Printf("[zt] could not assign %s its certified address: %v %s", d.label(), err, strings.TrimSpace(string(resp)))
	}
}

// ztCertifyApproved issues a certificate for a device that was just approved,
// when the network is in zero trust (where an approval alone admits nobody).
// It returns what happened, for the person; "" means nothing to do.
func ztCertifyApproved(password, pubB64 string) string {
	z, err := fetchZT()
	if err != nil || !z.Required {
		return ""
	}
	for _, d := range listDevices() {
		if d.PubKey != pubB64 || d.OverlayIP == "" {
			continue
		}
		d.Approved = true
		if !z.WarnOnly {
			d.Exit = adminExitSetting(pubB64)
		}
		jobs, skipped := ztCertWork(z, []ztDevice{d})
		if len(skipped) > 0 {
			return "approved, but not certified: " + skipped[0].Why
		}
		if _, err := ztSignJobs(password, jobs, nil, ztLifetime(z)); err != nil {
			return "approved, but its zero-trust certificate was not issued: " + err.Error()
		}
		if z.Active {
			ztAssignAddress(password, d)
		}
		return "approved and certified at " + d.OverlayIP
	}
	return "approved; it gets its certificate once it is connected"
}

// --- keeping certificates in line with other admin changes ---------------------

// ztRefuseAddress says why an address cannot be assigned to a device, or "".
func ztRefuseAddress(pub, address string) string {
	ip := addressIP(address)
	if ip == "" {
		return ""
	}
	z, err := fetchZT()
	if err != nil || !z.Required {
		return ""
	}
	if owner, taken := ztAddressTaken(z, ip, pub); taken {
		return ip + " belongs to " + certLabel(owner) + ". Revoke that device or give it another address first."
	}
	return ""
}

func addressIP(address string) string {
	host, _, _ := strings.Cut(strings.TrimSpace(address), "/")
	if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
		return ip.To4().String()
	}
	return ""
}

// ztFollow reissues a device's certificate after an admin changed something the
// certificate also says. Without this a device that got a new address lost its
// connection, and a new exit node was not used by anyone.
func ztFollow(password, pub string, change func(*SignedDeviceCert)) error {
	z, err := fetchZT()
	if err != nil || (!z.Required && len(z.Certs) == 0) {
		return nil
	}
	for _, c := range z.Certs {
		if c.PubKey != pub || c.Revoked || !c.Valid {
			continue
		}
		n := c.SignedDeviceCert
		change(&n)
		if n.OverlayIP == c.OverlayIP && n.Name == c.Name && n.Exit == c.Exit {
			return nil
		}
		j := ztCertJob{dev: ztDevice{PubKey: pub, OverlayIP: n.OverlayIP}, name: n.Name, tags: n.Tags, exit: n.Exit}
		_, err := ztSignJobs(password, []ztCertJob{j}, nil, ztLifetime(z))
		return err
	}
	return nil
}

// ztFollowProvision: an admin assigned an address or a name.
func ztFollowProvision(password, pub, address, name string) {
	err := ztFollow(password, pub, func(c *SignedDeviceCert) {
		if ip := addressIP(address); ip != "" {
			c.OverlayIP = ip
		}
		if name = strings.TrimSpace(name); name != "" {
			c.Name = name
		}
	})
	if err != nil {
		log.Printf("[zt] the device's certificate was not updated after the change: %v", err)
	}
}

// ztFollowExit: an admin switched a device's exit duty.
func ztFollowExit(password, pub string, on *bool) {
	if on == nil || pub == "" {
		return
	}
	if err := ztFollow(password, pub, func(c *SignedDeviceCert) { c.Exit = *on }); err != nil {
		log.Printf("[zt] the device's certificate was not updated after the exit change: %v", err)
	}
}

// --- the card on the Zero trust page -------------------------------------------

type ztProblem struct {
	Name string `json:"name"`
	Why  string `json:"why"`
}

// ztSummary is what the card shows. State is one of:
//
//	nokey       the network has no admin key: anyone with the network key gets in
//	off         it has one, but zero trust is off
//	unfinished  this node requires zero trust, but nobody has switched it on yet
//	trial       on, nothing is blocked before enforce_after
//	on          on
type ztSummary struct {
	State        string      `json:"state"`
	EnforceAfter int64       `json:"enforce_after"`
	Devices      int         `json:"devices"`
	Certified    int         `json:"certified"`
	Waiting      []string    `json:"waiting"`     // approved, certificate not signed yet
	Problems     []ztProblem `json:"problems"`    // devices that will be, or are, cut off
	Unconfirmed  []string    `json:"unconfirmed"` // have not shown that they know the mode
	RenewsItself bool        `json:"renews_itself"`
	CanRenew     bool        `json:"can_renew"` // this panel could, once it has a key of its own
	RootHere     bool        `json:"root_here"`
	GraceHours   int         `json:"grace_hours"`
}

func summarizeZT(z ztRemote, devs []ztDevice, adminKnown bool) ztSummary {
	s := ztSummary{RootHere: adminKeyAvailable(), CanRenew: !delegateKeyEncrypted,
		GraceHours: int(ztUpgradeGrace / time.Hour), Waiting: []string{}, Problems: []ztProblem{}, Unconfirmed: []string{}}
	switch {
	case !adminKnown && !z.LocalRequired:
		s.State = "nokey"
	case z.Mode != nil && z.Mode.Enabled && z.WarnOnly:
		s.State = "trial"
	case z.Mode != nil && z.Mode.Enabled:
		s.State = "on"
	case z.LocalRequired && z.Mode == nil:
		s.State = "unfinished"
	default:
		s.State = "off"
	}
	if z.Mode != nil {
		s.EnforceAfter = z.Mode.EnforceAfter
	}
	valid, names, holds := map[string]bool{}, map[string]string{}, map[string]bool{}
	for _, c := range z.Certs {
		valid[c.PubKey] = c.Valid
		names[c.PubKey] = c.Name
	}
	for _, k := range z.ModeHolders {
		holds[k] = true
	}
	jobs := ztWaiting(z, devs)
	waiting := map[string]bool{}
	for _, j := range jobs {
		waiting[j.dev.PubKey] = true
		s.Waiting = append(s.Waiting, j.dev.label())
	}
	_, skipped := ztCertWork(z, devs)
	listed := map[string]bool{}
	for _, k := range skipped {
		if s.State == "on" && valid[k.PubKey] {
			continue
		}
		listed[k.PubKey] = true
		s.Problems = append(s.Problems, ztProblem{Name: k.Name, Why: k.Why})
	}
	for _, d := range devs {
		s.Devices++
		names[d.PubKey] = d.label()
		if valid[d.PubKey] {
			s.Certified++
		} else if s.State == "on" && !waiting[d.PubKey] && !listed[d.PubKey] {
			listed[d.PubKey] = true
			s.Problems = append(s.Problems, ztProblem{Name: d.label(), Why: "it has no valid certificate; approve it if it belongs here"})
		}
		if (s.State == "trial" || s.State == "on") && !d.Self && !d.Relayed && valid[d.PubKey] && !holds[d.PubKey] {
			s.Unconfirmed = append(s.Unconfirmed, d.label())
		}
	}
	for _, n := range z.Trial {
		if !waiting[n.PubKey] && !listed[n.PubKey] {
			name := names[n.PubKey]
			if name == "" {
				name = n.PubKey
			}
			s.Problems = append(s.Problems, ztProblem{Name: name, Why: n.Why})
		}
	}
	if d, ok := loadDelegateRecord(); ok && !d.Encrypted {
		s.RenewsItself = delegateCertified()
	}
	return s
}
