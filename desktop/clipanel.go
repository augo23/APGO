package main

// clipanel.go has the `apgo` commands (cli.go) that manage a network: they need
// the network admin key, so they are only in the programs with a dashboard.
// Shared verbatim by the server dashboard (admin/) and the desktop app
// (desktop/).
//
// Whatever a dashboard button does goes through the dashboard's own handler
// (cliHost.panel), in this process: the same checks, the same signing, the same
// answers. This file only finds the device, asks for the password and prints.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	qrcode "github.com/skip2/go-qrcode"
)

// background is work a handler started for itself, such as signing older
// approvals again. A server just goes on; a command has to wait for it before it
// ends.
var background sync.WaitGroup

func inBackground(f func()) { background.Go(f) }

// cliPanel answers requests from inside this process with the handlers of the
// dashboard. session logs them in; whoever can run this program can read its key
// files anyway, and anything that signs asks for the admin password.
func cliPanel(h http.Handler, session func(*http.Request)) func(method, path string, body []byte) (int, []byte, error) {
	return func(method, path string, body []byte) (int, []byte, error) {
		r, err := http.NewRequest(method, "http://localhost"+path, bytes.NewReader(body))
		if err != nil {
			return 0, nil, err
		}
		r.RemoteAddr = "127.0.0.1:0"
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Requested-With", "overlay-admin")
		session(r)
		w := &cliAnswerWriter{head: http.Header{}, code: http.StatusOK}
		h.ServeHTTP(w, r)
		return w.code, w.body.Bytes(), nil
	}
}

type cliAnswerWriter struct {
	head http.Header
	code int
	body bytes.Buffer
}

func (w *cliAnswerWriter) Header() http.Header         { return w.head }
func (w *cliAnswerWriter) WriteHeader(code int)        { w.code = code }
func (w *cliAnswerWriter) Write(b []byte) (int, error) { return w.body.Write(b) }

var errCLINoKey = errors.New("this device does not manage the network: it holds no admin key.\n  First admin:   apgo key create\n  Otherwise use the device the network was created on")

// sign makes a dashboard request that signs something. The password is asked for
// once, and again if it was wrong.
func (c *cliRun) sign(path string, body map[string]any, rootOnly bool) (cliObj, error) {
	at, err := ztAtID(c.net)
	if err != nil {
		return nil, err
	}
	if !canSignAdmin() {
		return nil, errCLINoKey
	}
	if rootOnly && !adminKeyAvailable() {
		return nil, errors.New("this needs the main admin key: use the device the network was created on")
	}
	for try := 1; ; try++ {
		if c.password == "" && passwordNeededOn(at, rootOnly) {
			what := "Network admin password"
			if !rootOnly && delegateCertifiedOn(at) {
				what = "Password of this admin device"
			}
			pw, err := c.secret(what)
			if err != nil {
				return nil, err
			}
			c.password = pw
		}
		body["password"] = c.password
		b, _ := json.Marshal(body)
		code, resp, err := c.host.panel(http.MethodPost, path, b)
		if code == http.StatusUnauthorized && c.tty && !c.said && try < 3 {
			fmt.Fprintln(c.err, cliSafe(strings.TrimSpace(string(resp)))+". Try again.")
			c.password = ""
			continue
		}
		var o cliObj
		if err := cliAnswer(code, resp, err, nil); err != nil {
			return nil, cliPanelError(resp, err)
		}
		_ = json.Unmarshal(resp, &o)
		c.said = true
		return o, nil
	}
}

// cliPanelError unwraps {"error": "..."}, which the desktop panel answers when
// the node is not running.
func cliPanelError(resp []byte, err error) error {
	var o cliObj
	if json.Unmarshal(resp, &o) == nil {
		switch o.str("error") {
		case "":
		case "client not running", "client not reachable":
			return errCLIDown
		default:
			return errors.New(o.str("error"))
		}
	}
	return err
}

func (c *cliRun) panelGet(path string, v any) error {
	code, resp, err := c.host.panel(http.MethodGet, path, nil)
	if err := cliAnswer(code, resp, err, v); err != nil {
		return cliPanelError(resp, err)
	}
	return nil
}

func cliPanelCommands() []cliCommand {
	return []cliCommand{
		{"This device", "create", "NAME", "make a new network, with this device as its first", "name= cidr=", `
Take a name nobody else is likely to use, such as blue-heron-42: devices find
each other under a hash of it.
Asks for a network admin password: whoever has it decides who is on the network.
It cannot be recovered. Every other device waits until you approve it.
  --name NAME              how this device is called on the network
  --cidr 10.22.55.0/24     the addresses to use`, cliCreate},

		{"Your network", "join-code", "", "what a new device needs to join; --qr for a phone", "qr", `
It contains the network key: treat it like a password.
  --qr    draw it as a QR code for the phone app`, cliJoinCode},
		{"Your network", "approve", "DEVICE...", "let a waiting device in", "yes all net=", `
Compare the device code first: the device shows it too (apgo status there).
  --all    every device that is waiting now`, cliApprove},
		{"Your network", "deny", "DEVICE...", "take the approval back", "yes net=", "", cliDeny},
		{"Your network", "revoke", "DEVICE...", "lock a device out of the whole network", "yes net=", "", cliRevoke},
		{"Your network", "restore", "DEVICE...", "undo revoke", "yes net=", "", cliRestore},
		{"Your network", "rename", "DEVICE NAME", "give a device a name", "", "", cliRename},
		{"Your network", "assign", "DEVICE ADDRESS", "give a device a fixed address", "", "", cliAssign},
		{"Your network", "settings", "[DEVICE|all]", "settings an admin gave a device, or all of them", "json", "", cliShowSettings},
		{"Your network", "set", "DEVICE|all NAME=VALUE...", "change settings on any device from here", "", cliSetHelp, cliSet},
		{"Your network", "share", "DEVICE NETWORK", "put a device on one of your guest networks", "exit-node", `
  --exit-node    it also shares its internet connection there`, cliShare},
		{"Your network", "unshare", "DEVICE NETWORK", "take it off again", "", "", cliUnshare},
		{"Your network", "shares", "", "which device is on which guest network", "json", "", cliShares},
		{"Your network", "rotate-key", "", "replace the network key on every device", "yes name=", `
For when the key got into the wrong hands. Devices that are connected now move
over by themselves. One that is off keeps the old key and has to join again.
  --name NAME    also change the name of the network`, cliRotate},

		{"Trust", "zt", "[COMMAND]", "zero trust: who gets in, and what they may reach", "json yes hours= days= name= net=", `
Only devices with a certificate get in, on every network; approving a device
gives it one. A network from before that stays open for two weeks after the
update, so that you can give its devices theirs.
  apgo zt                       state, certificates, what needs attention
  apgo zt upgrade [--hours 24]  give an older network its certificates; until then
                                nothing is blocked
  apgo zt extend [--hours 72]   more time, while nothing is blocked yet
  apgo zt enforce               start blocking now
  apgo zt certify               certify approved devices that have no certificate
  apgo zt renew                 renew the certificates
  apgo zt auto-renew            let this server renew them by itself
  apgo zt lifetime DAYS         how long new certificates last
  apgo zt tag DEVICE [TAG...]   the tags of a device, for the access rules
  apgo zt rules                 show the access rules
  apgo zt rules FILE            publish them (- reads standard input), one a line:
                                tag:phone -> tag:server tcp 22,443
  apgo zt admins                other devices that may manage the network
  apgo zt make-admin            make this device one of them
  apgo zt add-admin KEY --name NAME [--days 365]
  apgo zt remove-admin NAME
  --net NAME    on one of your guest networks`, cliZT},
		{"Trust", "key", "[create|password|adopt]", "the network admin key", "yes", `
  apgo key             its fingerprint, and whether this device holds it
  apgo key create      make one for a network that has none
  apgo key password    change the network admin password
  apgo key adopt       use the key file of another network for this one`, cliKey},
		{"Trust", "dashboard-login", "[USER]", "set the user name and password of the dashboard", "", "", cliLogin},
	}
}

// --- a new network ----------------------------------------------------------

// cliNewNetwork is what cliCreateNetwork (cliglue.go) saves and starts, in the way
// of its program. cliCanCreate says why it cannot.
type cliNewNetwork struct{ Name, Password, DeviceName, CIDR string }

func cliCreate(c *cliRun, args []string) error {
	if err := cliWant(args, 1, 1, "create NAME"); err != nil {
		return err
	}
	if err := cliCanCreate(c); err != nil {
		return err
	}
	if err := cliCheckCIDR(c.flags["cidr"]); err != nil {
		return err
	}
	c.sayf("Choose a network admin password (at least %d characters). It decides who gets on\nthe network and cannot be recovered: write it down.", minAdminPasswordLen)
	pw, err := c.newSecret("Network admin password")
	if err != nil {
		return err
	}
	if err := checkNewNetwork(args[0], pw, pw); err != nil {
		return err
	}
	if err := cliCreateNetwork(c, cliNewNetwork{Name: args[0], Password: pw, DeviceName: c.flags["name"], CIDR: c.flags["cidr"]}); err != nil {
		return err
	}
	i, err := c.waitUp(2 * time.Minute)
	if err != nil {
		return err
	}
	for end := time.Now().Add(time.Minute); ; time.Sleep(cliPoll) {
		if z, err := fetchZT(ztMain()); err == nil && z.ready() {
			break
		}
		if time.Now().After(end) {
			return errors.New("the network exists and lets nobody in, but the last step is missing: apgo zt upgrade")
		}
	}
	c.sayf("The network %q is ready. This device has the address %s.", cliSafe(strings.TrimSpace(args[0])), i.str("overlay_ip"))
	c.sayf("Add the next one:  apgo join-code        and there:  apgo join")
	c.sayf("Then let it in:    apgo peers            and:        apgo approve ADDRESS")
	return nil
}

func cliCheckCIDR(s string) error {
	if s == "" {
		return nil
	}
	if ip, _, err := net.ParseCIDR(s); err != nil || ip.To4() == nil {
		return cliUsage(fmt.Sprintf("%q is not a range like 10.22.55.0/24", s))
	}
	return nil
}

func cliJoinCode(c *cliRun, args []string) error {
	if err := cliWant(args, 0, 0, "join-code [--qr]"); err != nil {
		return err
	}
	if _, err := c.ready(); err != nil {
		return err
	}
	payload, jp, err := buildJoinPayload()
	if err != nil {
		return err
	}
	if jp.AdminKeyFP == "" {
		fmt.Fprintln(c.err, "Note: this network has no admin yet, so nobody can let the new device in. Make one first: apgo key create")
	}
	if !c.on("qr") {
		c.sayf("%s", encodeJoinCode(payload))
		return nil
	}
	q, err := qrcode.New(string(payload), qrcode.Low)
	if err != nil {
		return err
	}
	fmt.Fprint(c.out, q.ToSmallString(false))
	c.sayf("Scan it with the APGO app.")
	return nil
}

// --- devices ----------------------------------------------------------------

func (c *cliRun) devices(args []string) ([]cliDevice, error) {
	if len(args) == 0 {
		return nil, cliUsage("which device? See: apgo peers")
	}
	var l []cliDevice
	for _, a := range args {
		d, err := c.device(a)
		if err != nil {
			return nil, err
		}
		if d.Self {
			return nil, errors.New("that is this device")
		}
		l = append(l, d)
	}
	return l, nil
}

func cliApprove(c *cliRun, args []string) error {
	peers, err := c.peers()
	if err != nil {
		return err
	}
	var waiting, l []cliDevice
	for _, d := range peers {
		if !d.Approved && !d.LockedOut {
			waiting = append(waiting, d)
		}
	}
	if c.on("all") {
		if len(args) > 0 {
			return cliUsage("either --all or devices, not both")
		}
		if l = waiting; len(l) == 0 {
			c.sayf("No device is waiting.")
			return nil
		}
	} else if len(args) == 0 {
		return cliUsage("which device? See: apgo peers")
	}
	for _, a := range args {
		// Of two devices with one name, the one that waits is meant.
		d, err := cliFind(waiting, a)
		if err == errCLINoDevice {
			d, err = c.device(a)
		}
		if err != nil {
			return err
		}
		if d.Self {
			if canSignAdmin() { // it has the key, but lost its own certificate
				return errors.New("this device is the one you are using. If apgo status says it is not approved: apgo zt upgrade")
			}
			return errors.New("this device cannot approve itself. Do it on one that manages the network")
		}
		if d.LockedOut {
			return fmt.Errorf("%s is locked out. Let it back in with: apgo restore", d.label())
		}
		l = append(l, d)
	}
	if !canSignAdmin() {
		return errCLINoKey
	}
	rows := [][]string{{"DEVICE", "DEVICE CODE"}}
	for _, d := range l {
		rows = append(rows, []string{d.label(), d.Code})
	}
	c.table(rows)
	if err := c.confirm("Does the device show the same code?"); err != nil {
		return err
	}
	return c.each(l, "/api/approve", "approve", "%s is approved.")
}

// each signs one action for each device.
func (c *cliRun) each(l []cliDevice, path, action, done string) error {
	for _, d := range l {
		body := map[string]any{"pubkey": d.PubKey, "action": action, "net": c.net, "remote": d.Remote}
		o, err := c.sign(path, body, false)
		if err != nil {
			return fmt.Errorf("%s: %w", d.label(), err)
		}
		c.sayf(done, d.label())
		if m := o.str("message"); m != "" {
			c.sayf("  %s", cliSafe(m))
		}
	}
	return nil
}

func cliDeny(c *cliRun, args []string) error {
	l, err := c.devices(args)
	if err != nil {
		return err
	}
	if err := c.confirm(fmt.Sprintf("Take back the approval of %s?", cliLabels(l))); err != nil {
		return err
	}
	return c.each(l, "/api/approve", "deny", "%s is no longer approved.")
}

func cliLabels(l []cliDevice) string {
	var s []string
	for _, d := range l {
		s = append(s, d.label())
	}
	return strings.Join(s, ", ")
}

func cliRevoke(c *cliRun, args []string) error {
	l, err := c.devices(args)
	if err != nil {
		return err
	}
	if !canSignAdmin() {
		return errCLINoKey
	}
	if err := c.confirm(fmt.Sprintf("Lock %s out of the whole network?", cliLabels(l))); err != nil {
		return err
	}
	undo := "apgo restore"
	if c.net != "" {
		undo += " --net " + strings.ReplaceAll(cliSafe(c.netName), "%", "%%")
	}
	return c.each(l, "/api/revoke", "revoke", "%s is locked out. To undo it: "+undo)
}

func cliRestore(c *cliRun, args []string) error {
	all, err := c.revoked()
	if err != nil {
		return err
	}
	if len(args) == 0 {
		return cliRevocations(c, nil)
	}
	for _, a := range args {
		d, err := cliFind(all, a)
		if err != nil {
			return fmt.Errorf("no locked-out device is called %q. See: apgo revocations", a)
		}
		if d.Signed {
			if err := c.each([]cliDevice{d}, "/api/revoke", "restore", "%s may connect again."); err != nil {
				return err
			}
			continue
		}
		if err := c.post("/api/local-restore", map[string]string{"pubkey": d.PubKey}, nil); err != nil {
			return err
		}
		c.sayf("%s may connect to this device again.", d.label())
	}
	return nil
}

func cliRename(c *cliRun, args []string) error {
	if err := cliWant(args, 2, 2, "rename DEVICE NAME"); err != nil {
		return err
	}
	return c.provision(args[0], "", args[1])
}

func cliAssign(c *cliRun, args []string) error {
	if err := cliWant(args, 2, 2, "assign DEVICE ADDRESS"); err != nil {
		return err
	}
	if net.ParseIP(args[1]).To4() == nil {
		return cliUsage(fmt.Sprintf("%q is not an address like 10.22.55.9", args[1]))
	}
	return c.provision(args[0], args[1], "")
}

func (c *cliRun) provision(device, address, name string) error {
	d, err := c.device(device)
	if err != nil {
		return err
	}
	if _, err := c.sign("/api/provision", map[string]any{"pubkey": d.PubKey, "address": address, "name": name}, false); err != nil {
		return err
	}
	if name != "" {
		c.sayf("%s is now called %s.", d.label(), cliSafe(name))
	} else {
		c.sayf("%s now has the address %s.", d.label(), address)
	}
	return nil
}

// --- settings of devices ----------------------------------------------------

const cliSetHelp = `
"apgo set nas exit_node=on" changes one device, "apgo set all dht=on" every one.
"this" is the device you are on. A device's own setting wins over the one for all.

  exit_node=on|off            share its internet connection with your devices
  exit_up= exit_down=         limits for that, e.g. 20mbit
  exit_quota=                 and per month, e.g. 200GB
  use_public_relays=on|off    use strangers' relays if there is no direct path
  public_relay=on|off         be such a relay (relay_up= relay_down= relay_quota=)
  public_exit=on|off          share its internet connection with any APGO user
                              (public_exit_up= _down= _quota= _max_clients=)
  dht=on|off                  find devices through the BitTorrent DHT
  trackers_on=on|off          find devices through trackers
  trackers=URL,URL            the tracker list
  rendezvous_on=on|off        find devices through the rendezvous server
  rendezvous=URL              the server
  rendezvous_auth=            its user:password or token; asked for if left empty
  socks5_listen=ADDR:PORT     a SOCKS5 proxy on the device, empty for none
  socks5_user= socks5_pass=   its sign-in; the password is asked for if empty
  socks5_overlay_only=on|off  the proxy reaches only the network, not the internet
  ipv6=on|off                 use IPv6 (from the next start)
  post_quantum=on|off         the post-quantum layer
  refresh_routes=on           look for better paths once, now`

var cliSetKinds = map[string]string{
	"exit_node": "bool", "use_public_relays": "bool", "public_relay": "bool", "public_exit": "bool", "dht": "bool",
	"trackers_on": "bool", "rendezvous_on": "bool", "socks5_overlay_only": "bool", "ipv6": "bool", "refresh_routes": "bool",
	"post_quantum": "policy", "trackers": "list", "public_exit_max_clients": "number",
	"rendezvous_auth": "secret", "socks5_pass": "secret",
	"exit_up": "rate", "exit_down": "rate", "exit_quota": "rate", "relay_up": "rate", "relay_down": "rate", "relay_quota": "rate",
	"public_exit_up": "rate", "public_exit_down": "rate", "public_exit_quota": "rate",
	"rendezvous": "text", "socks5_listen": "text", "socks5_user": "text",
}

// target is the device settings are for; "all" is every device ("" as its key).
func (c *cliRun) target(name string) (pubkey, label string, err error) {
	if name == "all" {
		return "", "every device", nil
	}
	d, err := c.device(name)
	return d.PubKey, d.label(), err
}

func cliSet(c *cliRun, args []string) error {
	if err := cliWant(args, 2, -1, "set DEVICE|all NAME=VALUE..."); err != nil {
		return err
	}
	set, err := cliSettings(args[1:])
	if err != nil {
		return err
	}
	pub, label, err := c.target(args[0])
	if err != nil {
		return err
	}
	body, policy := map[string]any{"pubkey": pub}, map[string]any(nil)
	names := make([]string, 0, len(set))
	for k := range set {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		v := set[k]
		switch cliSetKinds[k] {
		case "bool", "policy":
			on, err := cliSwitch(v)
			if err != nil {
				return err
			}
			if k == "post_quantum" {
				policy = map[string]any{"pubkey": pub, "post_quantum": on}
				continue
			}
			body[k] = on
		case "number":
			n, err := strconv.Atoi(v)
			if err != nil {
				return cliUsage(k + " must be a number")
			}
			body[k] = n
		case "list":
			body[k] = strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' })
		case "rate":
			if v != "" && v != "unlimited" && parseAdminRate(v) <= 0 {
				return cliUsage(fmt.Sprintf("%s: %q is not an amount like 20mbit or 200GB", k, v))
			}
			body[k] = v
		case "secret":
			if v == "" {
				if v, err = c.secret(k); err != nil {
					return err
				}
			}
			body[k] = v
		case "text":
			body[k] = v
		default:
			return cliUsage(fmt.Sprintf("there is no setting %q. All of them: apgo help set", k))
		}
	}
	if len(body) > 1 {
		if _, err := c.sign("/api/node-config", body, false); err != nil {
			return err
		}
	}
	if policy != nil {
		if _, err := c.sign("/api/policy", policy, false); err != nil {
			return err
		}
	}
	c.sayf("Saved for %s. A device that is off gets it when it connects.", label)
	return nil
}

func cliShowSettings(c *cliRun, args []string) error {
	if err := cliWant(args, 0, 1, "settings [DEVICE|all]"); err != nil {
		return err
	}
	name := "this"
	if len(args) > 0 {
		name = args[0]
	}
	pub, _, err := c.target(name)
	if err != nil {
		return err
	}
	path := "/api/node-config?pubkey=" + url.QueryEscape(pub)
	if pub == "" {
		path = "/api/node-config?scope=network"
	}
	if c.on("json") {
		return c.raw(path)
	}
	var s cliObj
	if err := c.get(path, &s); err != nil {
		return err
	}
	rates := map[string]string{"exit_up": "exit_up_bps", "exit_down": "exit_down_bps", "relay_up": "relay_up_bps", "relay_down": "relay_down_bps",
		"public_exit_up": "public_exit_up_bps", "public_exit_down": "public_exit_down_bps",
		"exit_quota": "exit_quota_bytes", "relay_quota": "relay_quota_bytes", "public_exit_quota": "public_exit_quota_bytes"}
	names := make([]string, 0, len(cliSetKinds))
	for k := range cliSetKinds {
		names = append(names, k)
	}
	sort.Strings(names)
	for _, k := range names {
		v := ""
		switch cliSetKinds[k] {
		case "bool":
			if _, known := s[k].(bool); !known || k == "refresh_routes" {
				continue
			}
			v = cliOnOff(s.yes(k))
		case "secret":
			if s.str(k) != "" || k == "socks5_pass" && s.yes("socks5_has_pass") {
				v = "(set, not shown)"
			}
		case "list":
			v = strings.Join(s.list(k), ",")
		case "number":
			if n := s.num(k); n > 0 {
				v = strconv.FormatInt(n, 10)
			}
		case "rate":
			if n := s.num(rates[k]); n > 0 && strings.HasSuffix(k, "quota") {
				v = strings.ReplaceAll(cliBytes(n), " ", "")
			} else if n > 0 {
				v = cliRate(n)
			}
		case "text":
			v = s.str(k)
		}
		if v != "" {
			c.sayf("%s=%s", k, cliSafe(v))
		}
	}
	return nil
}

// --- guest networks ---------------------------------------------------------

func cliShare(c *cliRun, args []string) error {
	return c.share(args, "share", "%s is on %q as soon as it connects.")
}

func cliUnshare(c *cliRun, args []string) error {
	return c.share(args, "unshare", "%s is no longer on %q.")
}

func (c *cliRun) share(args []string, action, done string) error {
	if err := cliWant(args, 2, 2, action+" DEVICE NETWORK"); err != nil {
		return err
	}
	d, err := c.device(args[0])
	if err != nil {
		return err
	}
	name := args[1]
	if action == "share" {
		n, err := c.network(name)
		if err != nil {
			return err
		}
		if n.Main {
			return errors.New("that is the main network. Devices join it with: apgo join-code")
		}
		name = n.NetworkName
	}
	o, err := c.sign("/api/share", map[string]any{"pubkey": d.PubKey, "network_name": name, "action": action, "exit_node": c.on("exit-node")}, true)
	if err != nil {
		return err
	}
	c.sayf(done, d.label(), cliSafe(name))
	if m := o.str("message"); m != "" {
		c.sayf("  %s", cliSafe(m))
	}
	return nil
}

func cliShares(c *cliRun, args []string) error {
	if c.on("json") {
		return c.raw("/api/netshares")
	}
	var l []struct {
		Action      string `json:"action"`
		PubKey      string `json:"pubkey"`
		NetworkName string `json:"network_name"`
		ExitNode    bool   `json:"exit_node"`
	}
	if err := c.get("/api/netshares", &l); err != nil {
		return err
	}
	peers, err := c.peers()
	if err != nil {
		return err
	}
	rows := [][]string{{"NETWORK", "DEVICE", "NOTES"}}
	for _, s := range l {
		if s.Action != "share" {
			continue
		}
		name, note := s.PubKey, ""
		if d, err := cliFind(peers, s.PubKey); err == nil {
			name = d.label()
		}
		if s.ExitNode {
			note = "exit node there"
		}
		rows = append(rows, []string{s.NetworkName, name, note})
	}
	if len(rows) == 1 {
		c.sayf("No guest network is shared with a device. To share one: apgo share DEVICE NETWORK")
		return nil
	}
	c.table(rows)
	return nil
}

func cliRotate(c *cliRun, args []string) error {
	if err := cliWant(args, 0, 0, "rotate-key [--name NAME]"); err != nil {
		return err
	}
	_, jp, err := buildJoinPayload()
	if err != nil {
		return err
	}
	if n := c.flags["name"]; n != "" {
		jp.NetworkName = n
	}
	if err := c.confirm("Replace the network key? Devices that are off now have to join again."); err != nil {
		return err
	}
	var g cliObj
	if err := c.get("/api/gen-psk", &g); err != nil {
		return err
	}
	if _, err := c.sign("/api/network", map[string]any{"network_name": jp.NetworkName, "psk": g.str("psk")}, true); err != nil {
		return err
	}
	c.sayf("The new key is on its way to every connected device. They reconnect with it by themselves.")
	return nil
}

// --- trust ------------------------------------------------------------------

func cliKey(c *cliRun, args []string) error {
	if err := cliWant(args, 0, 1, "key [create|password|adopt]"); err != nil {
		return err
	}
	if len(args) == 0 {
		args = []string{""}
	}
	i, err := c.ready()
	if err != nil {
		return err
	}
	switch args[0] {
	case "":
		fp := i.str("admin_key_fp")
		if fp == "" {
			c.sayf("This device knows no admin key.\n  New network:              apgo key create\n  Confirm an existing one:  apgo trust")
			return nil
		}
		holds := "no"
		if adminKeyAvailable() {
			holds = "yes, locked with the network admin password"
		} else if delegateCertified() {
			holds = "no, but it may approve devices (see: apgo zt admins)"
		}
		c.facts("Fingerprint", fp, "Held here", holds)
		if foreignAdminKeyFile() {
			c.sayf("The admin key file on this device belongs to another network. To use it here: apgo key adopt")
		}
		return nil
	case "create":
		if adminKeyAvailable() {
			return errors.New("this network has an admin key already")
		}
		if i.str("admin_key_fp") != "" {
			return errors.New("this network has an admin key already; it is on another device")
		}
		c.sayf("Choose a network admin password (at least %d characters). It cannot be recovered:\nwrite it down.", minAdminPasswordLen)
		pw, err := c.newSecret("Network admin password")
		if err != nil {
			return err
		}
		pub, err := genAdminKey(pw)
		if err != nil {
			return err
		}
		c.sayf("Admin key created. Its fingerprint is\n  %s", adminKeyFingerprintB64(pub))
		c.sayf("%s", newAdminMessage(pw))
		return nil
	case "password":
		if !adminKeyAvailable() {
			return errCLINoKey
		}
		old, err := c.secret("Current network admin password")
		if err != nil {
			return err
		}
		pw, err := c.newSecret("New network admin password")
		if err != nil {
			return err
		}
		if err := changeAdminPassword(old, pw); err != nil {
			return err
		}
		c.sayf("The network admin password is changed.")
		return nil
	case "adopt":
		if !foreignAdminKeyFile() {
			return errors.New("there is no key file of another network on this device")
		}
		if err := c.confirm("Use the admin key of another network for this one too?"); err != nil {
			return err
		}
		pw, err := c.secret("Its password")
		if err != nil {
			return err
		}
		if err := bindForeignAdminKey(pw); err != nil {
			return err
		}
		c.sayf("This network uses that admin key now.")
		return nil
	}
	return cliUsage("write it as: apgo key [create|password|adopt]")
}

func cliLogin(c *cliRun, args []string) error {
	if err := cliWant(args, 0, 1, "dashboard-login [USER]"); err != nil {
		return err
	}
	user := currentUsername()
	if len(args) > 0 {
		user = strings.TrimSpace(args[0])
	}
	if user == "" {
		user = "admin"
	}
	pw, err := c.newSecret("New dashboard password for " + user)
	if err != nil {
		return err
	}
	if len(pw) < 6 {
		return errors.New("the dashboard password needs at least 6 characters")
	}
	nc, err := newCreds(user, pw)
	if err == nil {
		err = saveCreds(nc)
	}
	if err != nil {
		return err
	}
	c.sayf("Sign in to the dashboard as %q with the new password.", cliSafe(user))
	return nil
}

type cliZTState struct {
	ZT       ztRemote   `json:"zt"`
	ACL      string     `json:"acl_text"`
	Devices  []ztDevice `json:"devices"`
	Summary  ztSummary  `json:"summary"`
	Delegate string     `json:"delegate_pub"`
}

func cliZT(c *cliRun, args []string) error {
	if _, err := c.ready(); err != nil {
		return err
	}
	page := "/api/zt-admin?net=" + c.net
	if c.on("json") && len(args) == 0 {
		var v json.RawMessage
		if err := c.panelGet(page, &v); err != nil {
			return err
		}
		return c.printJSON(v)
	}
	var s cliZTState
	if err := c.panelGet(page, &s); err != nil {
		return err
	}
	if len(args) == 0 {
		c.ztStatus(s)
		return nil
	}
	hours, err := c.number("hours")
	if err != nil {
		return err
	}
	days, err := c.number("days")
	if err != nil {
		return err
	}
	act := func(rootOnly bool, body map[string]any) error {
		body["net"] = c.net
		o, err := c.sign("/api/zt-admin", body, rootOnly)
		if err == nil {
			c.sayf("%s", cliSafe(o.str("message")))
		}
		return err
	}
	what, rest := args[0], args[1:]
	switch what {
	case "rules", "tag", "add-admin", "remove-admin", "lifetime":
	default:
		if len(rest) > 0 {
			return cliUsage(fmt.Sprintf("apgo zt %s takes nothing after it. See: apgo help zt", what))
		}
	}
	switch what {
	case "status":
		c.ztStatus(s)
		return nil
	case "upgrade":
		if s.Summary.State == "setup" && !s.Summary.Blocks {
			for _, p := range s.Summary.Problems {
				c.sayf("Look at this device first, it gets no certificate: %s: %s", cliSafe(p.Name), cliSafe(p.Why))
			}
			if err := c.confirm("From then on only devices with a certificate get in. Go on?"); err != nil {
				return err
			}
		}
		return act(true, map[string]any{"action": "upgrade", "grace_hours": hours})
	case "certify":
		return act(false, map[string]any{"action": "certify-waiting"})
	case "enforce":
		if err := c.confirm("Block every device without a certificate from now on?"); err != nil {
			return err
		}
		return act(true, map[string]any{"action": "enforce-now"})
	case "extend":
		if hours == 0 {
			hours = 72
		}
		return act(true, map[string]any{"action": "extend", "grace_hours": hours})
	case "off":
		return errors.New("zero trust cannot be switched off. To let a device in: apgo approve")
	case "lifetime":
		if len(rest) != 1 {
			return cliUsage("write it as: apgo zt lifetime DAYS")
		}
		n, err := strconv.Atoi(rest[0])
		if err != nil {
			return cliUsage(fmt.Sprintf("%q is not a number of days", rest[0]))
		}
		return act(true, map[string]any{"action": "lifetime", "lifetime_days": n})
	case "renew":
		return act(false, map[string]any{"action": "renew"})
	case "auto-renew":
		return act(true, map[string]any{"action": "auto-renew"})
	case "tag":
		return c.ztTag(s, rest, act)
	case "rules":
		if len(rest) == 0 {
			if s.ZT.ACL == nil {
				c.sayf("No access rules: devices on the network may reach each other freely.")
				return nil
			}
			c.sayf("%s", cliSafe(strings.TrimSpace(s.ACL)))
			return nil
		}
		if len(rest) > 1 {
			return cliUsage("write it as: apgo zt rules FILE   (or - for standard input)")
		}
		text, err := c.readFile(rest[0])
		if err != nil {
			return err
		}
		rules, err := parseACLText(text)
		if err != nil {
			return err
		}
		q := fmt.Sprintf("Publish %d rule(s)? Everything they do not allow is refused.", len(rules))
		if err := c.confirm(q); err != nil {
			return err
		}
		return act(false, map[string]any{"action": "acl", "rules": text})
	case "admins":
		rows := [][]string{{"NAME", "KEY", "VALID UNTIL"}}
		for _, d := range s.ZT.Delegations {
			until := time.Unix(d.NotAfter, 0).Format("2006-01-02")
			if !d.Valid {
				until = "no longer valid"
			}
			name := d.Name
			if d.DelegatePub == s.Delegate {
				name += " (this device)"
			}
			rows = append(rows, []string{name, d.FP[:min(12, len(d.FP))], until})
		}
		if len(rows) == 1 {
			c.sayf("Only the main admin key manages this network. To let another device do it, run there: apgo zt make-admin")
			return nil
		}
		c.table(rows)
		return nil
	case "make-admin":
		return c.ztMakeAdmin(s, days, act)
	case "add-admin":
		if len(rest) != 1 || c.flags["name"] == "" {
			return cliUsage("write it as: apgo zt add-admin KEY --name NAME")
		}
		if err := c.confirm(fmt.Sprintf("Let %q approve devices and change settings on this network?", c.flags["name"])); err != nil {
			return err
		}
		return act(true, map[string]any{"action": "grant", "delegate_pub": rest[0], "name": c.flags["name"], "days": days})
	case "remove-admin":
		if len(rest) != 1 {
			return cliUsage("write it as: apgo zt remove-admin NAME")
		}
		var hits []ztRemoteDelegation
		for _, d := range s.ZT.Delegations {
			if d.Valid && (strings.EqualFold(d.Name, rest[0]) || d.DelegatePub == rest[0] || len(rest[0]) >= 8 && strings.HasPrefix(d.FP, rest[0])) {
				hits = append(hits, d)
			}
		}
		if len(hits) != 1 {
			return fmt.Errorf("%d admin devices match %q. See: apgo zt admins", len(hits), rest[0])
		}
		if err := c.confirm(fmt.Sprintf("Take away %q? Certificates it signed stop counting.", hits[0].Name)); err != nil {
			return err
		}
		return act(true, map[string]any{"action": "revoke-delegate", "delegate_pub": hits[0].DelegatePub, "name": hits[0].Name})
	}
	return cliUsage(fmt.Sprintf("there is no \"apgo zt %s\". See: apgo help zt", what))
}

func (c *cliRun) number(flag string) (int, error) {
	if c.flags[flag] == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(c.flags[flag])
	if err != nil || n < 1 {
		return 0, cliUsage(fmt.Sprintf("--%s needs a number", flag))
	}
	return n, nil
}

func (c *cliRun) readFile(name string) (string, error) {
	if name == "-" {
		b, err := io.ReadAll(io.LimitReader(c.in, 1<<20))
		return string(b), err
	}
	b, err := os.ReadFile(name) // #nosec G304 -- the file the person named
	return string(b), err
}

func (c *cliRun) ztStatus(s cliZTState) {
	g := s.Summary
	c.sayf("%s", ztStateText(g))
	if g.State == "nokey" {
		return
	}
	for _, p := range g.Problems {
		c.sayf("! %s: %s", cliSafe(p.Name), cliSafe(p.Why))
	}
	if len(g.Waiting) > 0 && !g.RenewsItself {
		c.sayf("! approved, but without a certificate: %s. Sign it: apgo zt certify", cliSafe(strings.Join(g.Waiting, ", ")))
	}
	if len(g.Unconfirmed) > 0 {
		c.sayf("! not confirmed the rule yet: %s. If it stays like this, update APGO there", cliSafe(strings.Join(g.Unconfirmed, ", ")))
	}
	certs := map[string]ztRemoteCert{}
	for _, k := range s.ZT.Certs {
		certs[k.PubKey] = k
	}
	rows := [][]string{{"DEVICE", "ADDRESS", "CERTIFICATE", "TAGS", "NOTES"}}
	row := func(name, ip string, k ztRemoteCert, has, self bool) {
		state, notes := "none", []string{}
		switch {
		case has && k.Revoked:
			state = "revoked"
		case has && k.Valid:
			state = "valid until " + time.Unix(k.NotAfter, 0).Format("2006-01-02")
		case has:
			state = "not valid"
		}
		if self {
			notes = append(notes, "this device")
		}
		if has && k.Exit {
			notes = append(notes, "may be an exit node")
		}
		rows = append(rows, []string{name, ip, state, strings.Join(k.Tags, ","), strings.Join(notes, ", ")})
	}
	for _, d := range s.Devices {
		k, has := certs[d.PubKey]
		delete(certs, d.PubKey)
		row(d.label(), d.OverlayIP, k, has, d.Self)
	}
	var off []ztRemoteCert
	for _, k := range certs {
		off = append(off, k)
	}
	sort.Slice(off, func(i, j int) bool { return cliIPLess(off[i].OverlayIP, off[j].OverlayIP) })
	for _, k := range off {
		row(certLabel(k)+", not connected", k.OverlayIP, k, true, false)
	}
	c.sayf("")
	c.table(rows)
	if s.ZT.ACL != nil {
		c.sayf("\n%d access rule(s). Show them: apgo zt rules", len(s.ZT.ACL.Rules))
	}
	if g.State == "on" || g.State == "trial" {
		if g.RenewsItself {
			c.sayf("\nThis server renews the certificates by itself.")
		} else if g.CanRenew {
			c.sayf("\nNothing renews the certificates by itself yet. Let this server do it: apgo zt auto-renew")
		} else {
			c.sayf("\nThe certificates are renewed whenever you use the admin password here.")
		}
	}
}

// ztStateText says where a network stands, and what to do next.
func ztStateText(g ztSummary) string {
	when := "after the next update"
	if g.EnforceAfter > 0 {
		when = "on " + time.Unix(g.EnforceAfter, 0).Format("2006-01-02 15:04")
	}
	switch {
	case g.State == "on":
		return "Only devices with a certificate get in."
	case g.State == "trial":
		return "The devices have their certificates. Those without one are blocked from " + strings.TrimPrefix(when, "on ") + " on."
	case g.State == "nokey" && g.Blocks:
		return "This network has no admin yet, so nobody can let a device in. Make one: apgo key create"
	case g.State == "nokey":
		return "This network is from before zero trust and has no admin. It closes " + when + ", and then nobody can let a device in. Make one: apgo key create"
	case g.Blocks:
		return "One step left: this device blocks everyone, because no certificate is signed yet. Finish with: apgo zt upgrade"
	}
	return "This network is from before zero trust. It closes " + when + ", and then only devices with a certificate get in. Give them theirs: apgo zt upgrade"
}

// ztTag signs a device's certificate again with other tags.
func (c *cliRun) ztTag(s cliZTState, args []string, act func(bool, map[string]any) error) error {
	if len(args) == 0 {
		return cliUsage("write it as: apgo zt tag DEVICE [TAG...]")
	}
	d, err := c.device(args[0])
	if err != nil {
		return err
	}
	for _, k := range s.ZT.Certs {
		if k.PubKey == d.PubKey && !k.Revoked {
			return act(false, map[string]any{"action": "issue", "pubkey": k.PubKey, "ip": k.OverlayIP, "name": k.Name, "exit": k.Exit, "tags": args[1:]})
		}
	}
	return fmt.Errorf("%s has no certificate yet: apgo approve it first", d.label())
}

func (c *cliRun) ztMakeAdmin(s cliZTState, days int, act func(bool, map[string]any) error) error {
	at, err := ztAtID(c.net)
	if err != nil {
		return err
	}
	if delegateCertifiedOn(at) {
		return errors.New("this device is an admin device already")
	}
	if s.Delegate != "" {
		c.sayf("This device has a key that waits to be confirmed. On the device that holds the main admin key run:\n\n  apgo zt add-admin %s --name NAME", s.Delegate)
		return nil
	}
	body := map[string]any{"action": "create-delegate", "name": c.flags["name"], "days": days}
	if delegateKeyEncrypted {
		pw, err := c.newSecret(fmt.Sprintf("A password for this admin device (at least %d characters)", minAdminPasswordLen))
		if err != nil {
			return err
		}
		body["passphrase"] = pw
	}
	if adminKeyAvailable() {
		return act(true, body)
	}
	b, _ := json.Marshal(body)
	code, resp, err := c.host.panel(http.MethodPost, "/api/zt-admin", b)
	if err := cliAnswer(code, resp, err, nil); err != nil {
		return err
	}
	if err := c.panelGet("/api/zt-admin?net="+c.net, &s); err != nil {
		return err
	}
	return c.ztMakeAdmin(s, days, act)
}

// cliSignedExitNode makes this device an exit node, or stops it, with the
// setting an admin gives it: that one lasts, and zero trust asks for it.
func cliSignedExitNode(c *cliRun, on bool) error {
	me, err := c.self()
	if err != nil {
		return err
	}
	if _, err := c.sign("/api/node-config", map[string]any{"pubkey": me.PubKey, "exit_node": on}, false); err != nil {
		return err
	}
	if on {
		c.sayf("This device is now an exit node for your devices.")
	} else {
		c.sayf("This device is no longer an exit node.")
	}
	return nil
}
