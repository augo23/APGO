package main

// ztupgrade.go gives a network its certificates in one step, and keeps them in
// line with what admins change afterwards. Shared verbatim by the container
// admin panel (admin/) and the desktop app (desktop/).
//
// Zero trust is always on: a node blocks every device without a certificate. The
// one exception is a network from before that. Each of its nodes stays open for
// two weeks after it was updated and then closes by itself (the client's
// ztmove.go). The certificates have to be there by then, and signing them copies
// the network as it works today:
//
//  1. every device that is connected and approved gets a certificate for the
//     address it uses now, with the exit right if it is an exit now;
//  2. the mode is published last, and only if this node's own certificate was
//     accepted, so a failure on the way changes nothing;
//  3. for a trial period (a day unless told otherwise) nothing is blocked. Each
//     node notes what it would have blocked, and the page lists it. A device
//     that was switched off gets its certificate when it connects.
//
// A new network has no trial: it is closed from its first packet.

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
func ztSignJobs(at ztAt, password string, jobs []ztCertJob, tags []string, life time.Duration) (int, error) {
	adminKeyMu.Lock()
	defer adminKeyMu.Unlock()
	for i, j := range jobs {
		c, err := signDeviceCert(at, password, j.dev.PubKey, j.dev.OverlayIP, j.name, append(append([]string{}, j.tags...), tags...), j.exit, life)
		if err == nil {
			err = ztSubmit(at, "cert", c)
		}
		if err != nil {
			return i, err
		}
	}
	return len(jobs), nil
}

// ztPrepareSigner gives a panel that runs unattended a signing key of its own,
// certified by the root key, so that it can renew certificates by itself.
func ztPrepareSigner(at ztAt, password string) error {
	if delegateKeyEncrypted || delegateCertifiedOn(at) {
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
	return grantDelegation(at, password, d.PublicKey, d.Name, ztSelfDelegationDays)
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

// ztSetUp certifies every connected, approved device and then publishes the
// mode. An older network blocks nobody before grace is over. A new one is closed
// already, and there is nothing to try out.
func ztSetUp(at ztAt, password string, grace time.Duration) (SignedZTMode, int, []ztSkipped, error) {
	var none SignedZTMode
	if err := ztPrepareSigner(at, password); err != nil {
		return none, 0, nil, err
	}
	z, err := fetchZT(at)
	if err != nil {
		return none, 0, nil, err
	}
	devs := listDevices(at)
	jobs, skipped := ztCertWork(z, devs)
	if _, err := ztSignJobs(at, password, jobs, nil, ztDefaultCertLifetime); err != nil {
		return none, 0, nil, err
	}
	if z, err = fetchZT(at); err != nil {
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
	// An older network may have devices that are switched off now, also when no
	// other is connected. A client from before zero trust was always on says
	// neither; there a node that is alone starts a new network.
	if z.Active || (others == 0 && !z.WarnOnly) {
		grace = 0
	}
	now := time.Now()
	m, err := publishZTMode(at, password, now.Add(grace), ztDefaultCertLifetime, now)
	return m, certified, skipped, err
}

// upgradeNetwork is the button on the Zero trust page that signs a network's
// certificates.
func upgradeNetwork(at ztAt, password string, grace time.Duration) (string, error) {
	if grace <= 0 {
		grace = ztUpgradeGrace
	}
	if grace > ztUpgradeGraceMax {
		grace = ztUpgradeGraceMax
	}
	z, err := fetchZT(at)
	if err != nil {
		return "", err
	}
	if z.ready() {
		return "", errors.New("this network has its certificates already")
	}
	if err := rootPasswordOK(password); err != nil {
		return "", err
	}
	if at == ztMain() {
		if err := handOverAdminKey(); err != nil {
			return "", err
		}
	}
	m, certified, skipped, err := ztSetUp(at, password, grace)
	if err != nil {
		return "", err
	}
	// Approvals from before network binding no longer travel.
	inBackground(func() { resignUnboundApprovals(at, password) })
	log.Printf("[zt] certificates signed: %d other device(s) certified, %d skipped, needed from %s",
		certified, len(skipped), time.Unix(m.EnforceAfter, 0).Format(time.RFC3339))
	if m.EnforceAfter <= time.Now().Unix() {
		return "This network is set up: a device gets in only after you approve it here.", nil
	}
	msg := fmt.Sprintf("Done. %d other device(s) got their certificate. Nothing is blocked until %s; until then you can see here what would be.",
		certified, time.Unix(m.EnforceAfter, 0).Format("2006-01-02 15:04"))
	if len(skipped) > 0 {
		msg += fmt.Sprintf(" %d device(s) need a look first.", len(skipped))
	}
	return msg, nil
}

// setEnforceAfter ends the trial of an older network now (0) or moves its end. A
// node never stays open longer than its own two weeks, and one that has begun to
// block goes on.
func setEnforceAfter(at ztAt, password string, in time.Duration) (string, error) {
	z, err := fetchZT(at)
	if err != nil {
		return "", err
	}
	if !z.ready() {
		return "", errors.New("this network has no certificates yet: set it up first")
	}
	if in > 0 && z.Active {
		return "", errors.New("devices without a certificate are blocked already, and that stays")
	}
	if in > ztUpgradeGraceMax {
		in = ztUpgradeGraceMax
	}
	now := time.Now()
	m, err := publishZTMode(at, password, now.Add(in), ztLifetime(z), now)
	if err != nil {
		return "", err
	}
	if in <= 0 {
		return "Every device without a certificate is blocked.", nil
	}
	end := m.EnforceAfter
	if z.MoveEnds > 0 {
		if z, err = fetchZT(at); err == nil && z.EnforceFrom > 0 {
			end = min(end, z.EnforceFrom) // this node's own limit comes first
		}
	}
	return "Nothing is blocked until " + time.Unix(end, 0).Format("2006-01-02 15:04") + ".", nil
}

// ztWaiting lists the certificates to sign now without asking anyone again.
//
// During the trial: everything ztCertWork finds. Afterwards only a device an
// admin approved since the network was set up, but which was not connected
// then. An older approval does not count any more: whether a device that stayed
// away during the whole trial still belongs here is for a person to say.
func ztWaiting(at ztAt, z ztRemote, devs []ztDevice) []ztCertJob {
	if !z.ready() {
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
			d.Approved, d.Exit = true, adminExitSetting(at, d.PubKey)
			fresh = append(fresh, d)
		}
	}
	jobs, _ := ztCertWork(z, fresh)
	return jobs
}

// certifyWaiting signs them.
func certifyWaiting(at ztAt, password string) (int, error) {
	z, err := fetchZT(at)
	if err != nil {
		return 0, err
	}
	jobs := ztWaiting(at, z, listDevices(at))
	if len(jobs) == 0 {
		return 0, nil
	}
	n, err := ztSignJobs(at, password, jobs, nil, ztLifetime(z))
	if err == nil && z.Active {
		for _, j := range jobs {
			ztAssignAddress(at, password, j.dev)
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
			for _, n := range ztNetworks() {
				if !delegateCertifiedOn(n.at) {
					continue
				}
				if done, err := certifyWaiting(n.at, ""); err != nil {
					log.Printf("[zt] %scould not certify a waiting device: %v", n.label(), err)
				} else if done > 0 {
					log.Printf("[zt] %scertified %d approved device(s) that connected", n.label(), done)
				}
			}
		}
	}()
}

// adminExitSetting reports whether an admin made this device an exit node.
// The device's own word for it is not enough.
func adminExitSetting(at ztAt, pub string) bool {
	var rec SignedNodeConfig
	return at.get("/api/node-config-record?pubkey="+url.QueryEscape(pub), &rec) &&
		rec.PubKey == pub && rec.ExitNode != nil && *rec.ExitNode
}

// ztAssignAddress tells a device the address its certificate names. A device
// that is configured with another one moves to it; otherwise everything it sent
// would be dropped for coming from the wrong address. Only on the main network:
// such a record names no network, so one for a guest network could be used on any
// other. There the device follows its certificate (the client's ztaddr.go).
func ztAssignAddress(at ztAt, password string, d ztDevice) {
	if at != ztMain() {
		return
	}
	rec, err := signProvision(password, d.PubKey, d.OverlayIP, "")
	if err != nil {
		log.Printf("[zt] could not assign %s its certified address: %v", d.label(), err)
		return
	}
	b, _ := json.Marshal(rec)
	if code, resp, err := at.call(http.MethodPost, "/api/provision-signed", b); err != nil || code != http.StatusOK {
		log.Printf("[zt] could not assign %s its certified address: %v %s", d.label(), err, strings.TrimSpace(string(resp)))
	}
}

// ztCertifyApproved issues a certificate for a device that was just approved: the
// approval alone admits nobody. exit makes it an exit node there; otherwise it
// is one if an admin set that. It returns what happened, for the person.
func ztCertifyApproved(at ztAt, password, pubB64 string, exit bool) string {
	z, err := fetchZT(at)
	if err != nil {
		return "" // a client without certificates
	}
	dev := ztDevice{PubKey: pubB64}
	for _, d := range listDevices(at) {
		if d.PubKey == pubB64 {
			dev = d
		}
	}
	if dev.OverlayIP == "" {
		// Not connected. The client knows which address it will take. (An older
		// one does not tell, and the certificate follows when it connects.)
		var a struct {
			IP string `json:"address"`
		}
		if at.get("/api/zt-address?pubkey="+url.QueryEscape(pubB64), &a); a.IP == "" {
			return "approved; it gets its certificate once it is connected"
		}
		dev.OverlayIP = a.IP
	}
	dev.Approved = true
	if !z.WarnOnly {
		dev.Exit = adminExitSetting(at, pubB64)
	}
	dev.Exit = dev.Exit || exit
	jobs, skipped := ztCertWork(z, []ztDevice{dev})
	if len(skipped) > 0 {
		return "approved, but not certified: " + skipped[0].Why
	}
	if _, err := ztSignJobs(at, password, jobs, nil, ztLifetime(z)); err != nil {
		return "approved, but its certificate was not issued: " + err.Error()
	}
	if z.Active {
		ztAssignAddress(at, password, dev)
	}
	return "approved and certified at " + dev.OverlayIP
}

// ztVoidCert takes a device's certificate for one network away. The newest
// certificate counts, so this signs one that ran out long ago. A revocation
// would do more than that: it names no network.
func ztVoidCert(at ztAt, password, pub string) error {
	z, err := fetchZT(at)
	if err != nil {
		return err
	}
	for _, c := range z.Certs {
		if c.PubKey != pub || !c.Valid {
			continue
		}
		n := c.SignedDeviceCert
		n.Net, n.Exit = at.tag(), false
		n.NotBefore, n.NotAfter, n.Serial = 1, 2, time.Now().UnixNano()
		adminKeyMu.Lock()
		n.Sig, err = adminSignOn(at, password, []byte(canonicalDeviceCert(n)), false)
		adminKeyMu.Unlock()
		if err != nil {
			return err
		}
		return ztSubmit(at, "cert", n)
	}
	return nil
}

// --- keeping certificates in line with other admin changes ---------------------

// ztRefuseAddress says why an address cannot be assigned to a device, or "".
func ztRefuseAddress(pub, address string) string {
	ip := addressIP(address)
	if ip == "" {
		return ""
	}
	z, err := fetchZT(ztMain())
	if err != nil {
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
	z, err := fetchZT(ztMain())
	if err != nil {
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
		_, err := ztSignJobs(ztMain(), password, []ztCertJob{j}, nil, ztLifetime(z))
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
//	nokey  the network has no admin key, so nobody can let a device in
//	setup  it has one, but no certificates have been signed
//	trial  it has certificates; nothing is blocked before enforce_after
//	on     only devices with a certificate get in
type ztSummary struct {
	State        string      `json:"state"`
	Blocks       bool        `json:"blocks"`        // this node blocks devices without a certificate
	EnforceAfter int64       `json:"enforce_after"` // when it will, if it does not; 0: not known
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

func summarizeZT(at ztAt, z ztRemote, devs []ztDevice, adminKnown bool) ztSummary {
	s := ztSummary{Blocks: z.Active, EnforceAfter: z.EnforceFrom, RootHere: adminKeyAvailable(), CanRenew: !delegateKeyEncrypted,
		GraceHours: int(ztUpgradeGrace / time.Hour), Waiting: []string{}, Problems: []ztProblem{}, Unconfirmed: []string{}}
	switch {
	case !adminKnown:
		s.State = "nokey"
	case !z.ready():
		s.State = "setup"
	case z.WarnOnly:
		s.State = "trial"
	default:
		s.State = "on"
	}
	if s.EnforceAfter == 0 && z.ready() {
		s.EnforceAfter = z.Mode.EnforceAfter // an older client does not say
	}
	valid, names, holds := map[string]bool{}, map[string]string{}, map[string]bool{}
	for _, c := range z.Certs {
		valid[c.PubKey] = c.Valid
		names[c.PubKey] = c.Name
	}
	for _, k := range z.ModeHolders {
		holds[k] = true
	}
	jobs := ztWaiting(at, z, devs)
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
		s.RenewsItself = delegateCertifiedOn(at)
	}
	return s
}
