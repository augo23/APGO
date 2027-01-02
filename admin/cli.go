package main

// cli.go is the `apgo` command line. Shared verbatim by the node (client/), the
// server dashboard (admin/) and the desktop app (desktop/), so that the same
// commands work on a router, in a container and on a laptop.
//
// The commands in this file talk to the running node over its control socket,
// as the dashboards do. Those that sign something with the network admin key are
// in clipanel.go: they need a program with a dashboard in it, and run the code
// behind the dashboard's own buttons.
//
// Names, addresses and codes of other devices are printed through cliSafe: a
// device that is not approved yet chooses its own name, and must not be able to
// send control sequences to the terminal of the person who looks at it.

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"

	"golang.org/x/term"
)

// cliHost is what the program around this file provides.
type cliHost struct {
	// ctl makes one request to a control socket; sock "" is the main network's.
	ctl func(sock, method, path string, body []byte) (int, []byte, error)
	// panel makes one request to the dashboard's API; nil without a dashboard.
	panel func(method, path string, body []byte) (int, []byte, error)
	// where names the place the node was looked for, and start says how to
	// start it, for the message that it does not answer.
	where, start string
	logFile      string
	logHelp      string       // where else the log can be
	commands     []cliCommand // on top of cliNodeCommands

	// What a program does differently from the plain control API. nil = as is.
	join     func(c *cliRun, code string) error
	vpn      func(c *cliRun, on *bool, exit *string, public *bool) error
	exitNode func(c *cliRun, on bool) error
	trust    func(c *cliRun, fingerprint string) error

	finish func() // waits for work a command left running
}

type cliCommand struct {
	group, name, args, about string
	flags                    string // e.g. "json yes hours=": a trailing = takes a value
	help                     string // more lines for `apgo help NAME`
	run                      func(c *cliRun, args []string) error
}

// cliRun is one invocation.
type cliRun struct {
	host  *cliHost
	in    *bufio.Reader
	out   io.Writer
	err   io.Writer
	tty   bool // a person is typing
	term  *term.Terminal
	flags map[string]string

	net      string // --net: the id of another network of this node,
	netName  string // its name
	sock     string // and its control socket
	password string // the admin password, once typed
	said     bool   // it was accepted once
}

// cliUsage is a mistake in the command itself.
type cliUsage string

func (e cliUsage) Error() string { return string(e) }

var errCLIDown = errors.New("the node does not answer")

// isCLI reports whether the program was started as a command: under the name
// apgo, or with arguments. macOS passes -psn_… to an app it opens.
func isCLI(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	if strings.TrimSuffix(filepath.Base(argv[0]), ".exe") == "apgo" {
		return true
	}
	// "APGO" typed on a Mac finds the command too. The app itself is always
	// started with its whole path.
	if runtime.GOOS == "darwin" && argv[0] == "APGO" {
		return true
	}
	return len(argv) > 1 && !strings.HasPrefix(argv[1], "-psn_")
}

// runCLI runs one command and returns the exit status: 0 done, 1 failed,
// 2 not a valid command.
func runCLI(host *cliHost, args []string) int {
	c := &cliRun{host: host, in: bufio.NewReader(os.Stdin), out: os.Stdout, err: os.Stderr,
		tty: term.IsTerminal(int(os.Stdin.Fd()))}
	if host.finish != nil {
		defer host.finish()
	}
	return c.main(args)
}

func (c *cliRun) main(args []string) int {
	err := c.dispatch(args)
	var usage cliUsage
	switch {
	case err == nil:
		return 0
	case errors.As(err, &usage):
		fmt.Fprintln(c.err, "apgo:", err)
		return 2
	case errors.Is(err, errCLIDown):
		fmt.Fprintf(c.err, "apgo: the APGO node on this machine does not answer (%s).\n", c.host.where)
		if c.host.start != "" {
			fmt.Fprintln(c.err, c.host.start)
		}
		return 1
	}
	fmt.Fprintln(c.err, "apgo:", cliSafe(err.Error()))
	return 1
}

func (c *cliRun) dispatch(args []string) error {
	if len(args) == 0 {
		return cliHelp(c, nil)
	}
	name := args[0]
	if name == "-h" || name == "--help" || name == "-help" {
		name = "help"
	}
	cmd := c.command(name)
	if cmd == nil {
		return c.noCommand(name)
	}
	c.flags = map[string]string{}
	pos, err := c.parse(cmd, args[1:])
	if err != nil {
		return err
	}
	if c.on("help") {
		return cliHelp(c, []string{cmd.name})
	}
	if n := c.flags["net"]; n != "" {
		if err := c.useNet(n); err != nil {
			return err
		}
	}
	return cmd.run(c, pos)
}

var cliShort = map[string]string{"y": "yes", "f": "follow", "n": "lines", "h": "help"}

// parse separates flags, which may stand anywhere, from the other arguments.
func (c *cliRun) parse(cmd *cliCommand, args []string) ([]string, error) {
	known := map[string]bool{"help": false} // name -> takes a value
	for _, f := range strings.Fields(cmd.flags) {
		known[strings.TrimSuffix(f, "=")] = strings.HasSuffix(f, "=")
	}
	var pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return append(pos, args[i+1:]...), nil
		}
		if len(a) < 2 || a[0] != '-' {
			pos = append(pos, a)
			continue
		}
		name, val, has := strings.Cut(strings.TrimLeft(a, "-"), "=")
		if long := cliShort[name]; long != "" && !strings.HasPrefix(a, "--") {
			name = long
		}
		takes, ok := known[name]
		if !ok {
			return nil, cliUsage(fmt.Sprintf("%q is not an option of %s. See: apgo help %s", a, cmd.name, cmd.name))
		}
		switch {
		case !takes:
			val = "1"
		case !has:
			if i++; i == len(args) {
				return nil, cliUsage(fmt.Sprintf("%s needs a value", a))
			}
			val = args[i]
		}
		c.flags[name] = val
	}
	return pos, nil
}

func (c *cliRun) on(flag string) bool { return c.flags[flag] != "" }

func (c *cliRun) commands() []cliCommand {
	return append(cliNodeCommands(), c.host.commands...)
}

func (c *cliRun) command(name string) *cliCommand {
	switch name { // other words for the same thing
	case "sessions", "devices":
		name = "peers"
	case "info":
		name = "status"
	case "logs":
		name = "log"
	case "replicas":
		name = "services"
	case "zero-trust":
		name = "zt"
	case "joincode":
		name = "join-code"
	}
	for _, cmd := range c.commands() {
		if cmd.name == name {
			return &cmd
		}
	}
	return nil
}

func (c *cliRun) noCommand(name string) error {
	if c.host.panel == nil && slices.Contains(cliPanelOnly, name) {
		return cliUsage(fmt.Sprintf("%q is for the device that manages the network: run it there", name))
	}
	return cliUsage(fmt.Sprintf("there is no command %q. All commands: apgo help", name))
}

// cliPanelOnly are the commands of clipanel.go, for a node that has none of them.
var cliPanelOnly = []string{"create", "join-code", "approve", "deny", "revoke", "restore", "rename", "assign", "settings", "set",
	"share", "unshare", "shares", "rotate-key", "zt", "key", "dashboard-login"}

// --- talking to the node ----------------------------------------------------

func (c *cliRun) request(method, path string, body any) (int, []byte, error) {
	var b []byte
	if body != nil {
		b, _ = json.Marshal(body)
	}
	code, resp, err := c.host.ctl(c.sock, method, path, b)
	if err != nil {
		return 0, nil, errCLIDown
	}
	return code, resp, nil
}

func (c *cliRun) get(path string, v any) error {
	code, resp, err := c.request(http.MethodGet, path, nil)
	return cliAnswer(code, resp, err, v)
}

func (c *cliRun) post(path string, body, v any) error {
	if body == nil {
		body = map[string]any{}
	}
	code, resp, err := c.request(http.MethodPost, path, body)
	return cliAnswer(code, resp, err, v)
}

// cliAnswer turns a refusal into an error with the node's own words.
func cliAnswer(code int, resp []byte, err error, v any) error {
	if err != nil {
		return err
	}
	if code != http.StatusOK {
		msg := strings.TrimSpace(string(resp))
		if msg == "" || code == http.StatusNotFound && strings.Contains(msg, "page not found") {
			msg = fmt.Sprintf("this node does not support that (HTTP %d); it may need an update", code)
		}
		return errors.New(msg)
	}
	if v == nil {
		return nil
	}
	return json.Unmarshal(resp, v)
}

// raw prints an answer as JSON, for scripts.
func (c *cliRun) raw(path string) error {
	var v json.RawMessage
	if err := c.get(path, &v); err != nil {
		return err
	}
	return c.printJSON(v)
}

func (c *cliRun) printJSON(b []byte) error {
	var buf bytes.Buffer
	if err := json.Indent(&buf, b, "", "  "); err != nil {
		return err
	}
	_, err := fmt.Fprintln(c.out, buf.String())
	return err
}

type cliObj map[string]any

func (o cliObj) str(k string) string { s, _ := o[k].(string); return s }
func (o cliObj) yes(k string) bool   { b, _ := o[k].(bool); return b }
func (o cliObj) num(k string) int64  { f, _ := o[k].(float64); return int64(f) }
func (o cliObj) obj(k string) cliObj { m, _ := o[k].(map[string]any); return m }
func (o cliObj) list(k string) []string {
	l, _ := o[k].([]any)
	out := []string{}
	for _, v := range l {
		out = append(out, fmt.Sprint(v))
	}
	return out
}

// info is the node's own state. A node that waits for its network or for its
// key answers too, but can do nothing yet.
func (c *cliRun) info() (cliObj, error) {
	var i cliObj
	if err := c.get("/api/info", &i); err != nil {
		return nil, err
	}
	if i["needs_state_key"] != nil {
		return i, errors.New("this node's files are encrypted with a key it does not have. Open the APGO app, or check APGO_STATE_KEY_FILE")
	}
	return i, nil
}

func (c *cliRun) ready() (cliObj, error) {
	i, err := c.info()
	if err == nil && i.yes("needs_setup") {
		err = errors.New(c.noNetwork())
	}
	return i, err
}

func (c *cliRun) noNetwork() string {
	s := "this device is not on a network yet.\n  Join one:   apgo join"
	if c.command("create") != nil {
		s = "this device is not on a network yet.\n  Make one:   apgo create NAME\n  Join one:   apgo join"
	}
	return s
}

type cliNetwork struct {
	ID            string `json:"id"`
	NetworkName   string `json:"network_name"`
	OverlayCIDR   string `json:"overlay_cidr"`
	Main          bool   `json:"main"`
	Enabled       bool   `json:"enabled"`
	Running       bool   `json:"running"`
	Origin        string `json:"origin"`
	ExitNode      bool   `json:"exit_node"`
	UseExit       bool   `json:"use_exit"`
	ExitPeer      string `json:"exit_peer"`
	ControlSocket string `json:"control_socket"`
	LastError     string `json:"last_error"`
}

func (c *cliRun) networks() ([]cliNetwork, error) {
	var l []cliNetwork
	err := c.get("/api/networks", &l)
	return l, err
}

func (c *cliRun) network(name string) (cliNetwork, error) {
	l, err := c.networks()
	if err != nil {
		return cliNetwork{}, err
	}
	for _, n := range l {
		if n.ID == name || strings.EqualFold(n.NetworkName, name) {
			return n, nil
		}
	}
	return cliNetwork{}, fmt.Errorf("this device is not on a network called %q. See: apgo networks", name)
}

// useNet points the command at another of this node's networks.
func (c *cliRun) useNet(name string) error {
	n, err := c.network(name)
	if err != nil || n.Main {
		return err
	}
	if n.ControlSocket == "" {
		return fmt.Errorf("the network %q is not running here", name)
	}
	c.net, c.netName, c.sock = n.ID, n.NetworkName, n.ControlSocket
	return nil
}

type cliDevice struct {
	Name         string `json:"name"`
	ClaimedName  string `json:"claimed_name"`
	OverlayIP    string `json:"overlay_ip"`
	PubKey       string `json:"pubkey"`
	KeyFP        string `json:"key_fp"`
	Code         string `json:"code"`
	Remote       string `json:"remote"`
	Path         string `json:"path"`
	Via          string `json:"via"`
	Approved     bool   `json:"approved"`
	Established  bool   `json:"established"`
	Relayed      bool   `json:"relayed"`
	Exit         bool   `json:"exit"`
	ExitFailed   bool   `json:"exit_failed"`
	ActiveExit   bool   `json:"active_exit"`
	Asleep       bool   `json:"asleep"`
	LastSeenUnix int64  `json:"last_seen_unix"`
	RouteRTTMs   int64  `json:"route_rtt_ms"`
	Self         bool   `json:"-"`
	LockedOut    bool   `json:"-"`
	Signed       bool   `json:"signed"` // revocations only
	Action       string `json:"action"` // revocations only
}

// label is how the device is called in messages.
func (d cliDevice) label() string {
	n := d.Name
	if n == "" {
		n = d.ClaimedName
	}
	switch {
	case n != "" && d.OverlayIP != "":
		n += " (" + d.OverlayIP + ")"
	case n == "" && d.OverlayIP != "":
		n = d.OverlayIP
	case n == "":
		n = d.KeyFP
	}
	return cliSafe(n)
}

func (c *cliRun) peers() ([]cliDevice, error) {
	if _, err := c.ready(); err != nil {
		return nil, err
	}
	var l []cliDevice
	if err := c.get("/api/sessions", &l); err != nil {
		return nil, err
	}
	// One that is locked out still knocks. It must not look like a new one.
	if out, err := c.revoked(); err == nil {
		for i := range l {
			l[i].LockedOut = slices.ContainsFunc(out, func(d cliDevice) bool { return d.PubKey == l[i].PubKey })
		}
	}
	sort.SliceStable(l, func(i, j int) bool { return cliIPLess(l[i].OverlayIP, l[j].OverlayIP) })
	return l, nil
}

func cliIPLess(a, b string) bool {
	x, y := net.ParseIP(a).To4(), net.ParseIP(b).To4()
	if x == nil || y == nil {
		return x != nil
	}
	return bytes.Compare(x, y) < 0
}

func (c *cliRun) self() (cliDevice, error) {
	i, err := c.ready()
	return cliDevice{Name: i.str("friendly_name"), OverlayIP: i.str("overlay_ip"), PubKey: i.str("public_key"),
		KeyFP: i.str("key_fp"), Code: i.str("device_code"), Approved: true, Self: true}, err
}

// device finds the device a person means by its name, address, code or key.
func (c *cliRun) device(q string) (cliDevice, error) {
	me, err := c.self()
	if err != nil {
		return me, err
	}
	if q == "this" || q == "self" {
		return me, nil
	}
	peers, err := c.peers()
	if err != nil {
		return me, err
	}
	d, err := cliFind(append(peers, me), q)
	if err == errCLINoDevice {
		if raw, e := base64.StdEncoding.DecodeString(q); e == nil && len(raw) == 32 {
			return cliDevice{PubKey: q, KeyFP: q}, nil // a key, of a device that is off
		}
		return d, fmt.Errorf("no connected device is called %q. See: apgo peers", q)
	}
	return d, err
}

var errCLINoDevice = errors.New("no such device")

// cliFind matches in order of how hard the property is to fake: the key and its
// fingerprints, the address, the name, and last a name the device gave itself.
func cliFind(devs []cliDevice, q string) (cliDevice, error) {
	code := func(s string) string { return strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(s)) }
	for _, match := range []func(d cliDevice) bool{
		func(d cliDevice) bool { return d.PubKey == q },
		func(d cliDevice) bool { return d.KeyFP != "" && strings.EqualFold(d.KeyFP, q) },
		func(d cliDevice) bool { return d.Code != "" && code(d.Code) == code(q) },
		func(d cliDevice) bool { return d.OverlayIP == q },
		func(d cliDevice) bool { return d.Name != "" && strings.EqualFold(d.Name, q) },
		func(d cliDevice) bool { return d.ClaimedName != "" && strings.EqualFold(d.ClaimedName, q) },
	} {
		found := map[string]cliDevice{}
		var hit cliDevice
		for _, d := range devs {
			if match(d) {
				hit, found[d.PubKey] = d, d
			}
		}
		if len(found) == 1 {
			return hit, nil
		}
		if len(found) > 1 {
			var l []string
			for _, d := range found {
				l = append(l, fmt.Sprintf("%s, code %s", d.label(), cliSafe(d.Code)))
			}
			sort.Strings(l)
			return hit, fmt.Errorf("%q means more than one device; use the address or the code:\n  %s", q, strings.Join(l, "\n  "))
		}
	}
	return cliDevice{}, errCLINoDevice
}

// --- talking to the person --------------------------------------------------

// cliSafe drops everything that is not a printable character or a line break.
func cliSafe(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || unicode.IsPrint(r) {
			return r
		}
		return -1
	}, s)
}

func (c *cliRun) sayf(format string, a ...any) { fmt.Fprintf(c.out, format+"\n", a...) }

func (c *cliRun) table(rows [][]string) {
	w := tabwriter.NewWriter(c.out, 0, 4, 2, ' ', 0)
	for _, r := range rows {
		for i, s := range r {
			if s = strings.ReplaceAll(cliSafe(s), "\n", " "); s == "" {
				s = "-"
			}
			if i > 0 {
				fmt.Fprint(w, "\t")
			}
			fmt.Fprint(w, s)
		}
		fmt.Fprintln(w)
	}
	w.Flush()
}

// facts prints "Name   value" lines, leaving out those without a value.
func (c *cliRun) facts(pairs ...string) {
	for i := 0; i+1 < len(pairs); i += 2 {
		if pairs[i+1] != "" {
			fmt.Fprintf(c.out, "%-14s %s\n", pairs[i], cliSafe(pairs[i+1]))
		}
	}
}

// secret reads one line that is not shown while it is typed. Without a terminal
// it is the next line of standard input, so a script can pipe it in.
//
// The terminal is read in raw mode: in its normal mode it cuts a line off after
// 1024 characters on macOS, and a join code can be longer than that.
func (c *cliRun) secret(prompt string) (string, error) {
	if !c.tty {
		s, err := c.in.ReadString('\n')
		if s = strings.TrimRight(s, "\r\n"); s == "" {
			if err != nil {
				return "", fmt.Errorf("%s needed: type it on a terminal, or pipe it in", strings.ToLower(prompt))
			}
			return "", fmt.Errorf("%s was empty", strings.ToLower(prompt))
		}
		return s, nil
	}
	fd := int(os.Stdin.Fd())
	old, err := term.MakeRaw(fd)
	if err != nil {
		return "", err
	}
	defer term.Restore(fd, old)
	if c.term == nil { // one for all: it may have read ahead
		c.term = term.NewTerminal(struct {
			io.Reader
			io.Writer
		}{os.Stdin, c.err}, "")
	}
	s, err := c.term.ReadPassword(prompt + ": ")
	if err != nil {
		fmt.Fprint(c.err, "\r\n")
		return "", errors.New("cancelled")
	}
	return s, nil
}

// newSecret asks for a password that is being chosen: twice, as a mistake in it
// cannot be undone.
func (c *cliRun) newSecret(prompt string) (string, error) {
	pw, err := c.secret(prompt)
	if err != nil || !c.tty {
		return pw, err
	}
	again, err := c.secret("The same again")
	if err == nil && again != pw {
		err = errors.New("the two passwords are not the same; nothing was changed")
	}
	return pw, err
}

// confirm asks before something that is hard to undo. --yes answers it.
func (c *cliRun) confirm(question string) error {
	if c.on("yes") {
		return nil
	}
	if !c.tty {
		return cliUsage("this asks for a confirmation: add --yes to a script")
	}
	fmt.Fprint(c.err, cliSafe(question)+" [y/N] ")
	s, _ := c.in.ReadString('\n')
	if s = strings.ToLower(strings.TrimSpace(s)); s != "y" && s != "yes" {
		return errors.New("cancelled; nothing was changed")
	}
	return nil
}

// cliSwitch reads on or off.
func cliSwitch(s string) (bool, error) {
	switch strings.ToLower(s) {
	case "on", "yes", "true", "1", "enable", "enabled":
		return true, nil
	case "off", "no", "false", "0", "disable", "disabled":
		return false, nil
	}
	return false, cliUsage(fmt.Sprintf("%q is not on or off", s))
}

func cliOnOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

func cliAgo(unix int64) string {
	if unix <= 0 {
		return ""
	}
	return cliDuration(time.Since(time.Unix(unix, 0))) + " ago"
}

func cliDuration(d time.Duration) string {
	switch s := int64(d.Seconds()); {
	case s < 0:
		return "0s"
	case s < 90:
		return fmt.Sprintf("%ds", s)
	case s < 90*60:
		return fmt.Sprintf("%dm", s/60)
	case s < 48*3600:
		return fmt.Sprintf("%dh", s/3600)
	default:
		return fmt.Sprintf("%dd", s/86400)
	}
}

// cliSettings reads key=value arguments.
func cliSettings(args []string) (map[string]string, error) {
	m := map[string]string{}
	for _, a := range args {
		k, v, ok := strings.Cut(a, "=")
		if !ok || k == "" {
			return nil, cliUsage(fmt.Sprintf("%q is not a setting: write name=value", a))
		}
		m[strings.ReplaceAll(strings.ToLower(k), "-", "_")] = v
	}
	return m, nil
}

func cliWant(args []string, min, max int, usage string) error {
	if len(args) < min || max >= 0 && len(args) > max {
		return cliUsage("write it as: apgo " + usage)
	}
	return nil
}

// --- commands ---------------------------------------------------------------

func cliNodeCommands() []cliCommand {
	return []cliCommand{
		{"This device", "status", "", "network, address, device code, problems", "json net=", "", cliStatus},
		{"This device", "join", "[CODE]", "join a network with a join code", "yes name=", `
The code comes from "apgo join-code" or the Join QR page of a device that
manages the network. Without CODE it is asked for, which keeps it out of the
shell history: it contains the network key.
  --name NAME   how this device is called on the network`, cliJoin},
		{"This device", "trust", "[FINGERPRINT]", "confirm the network's admin key", "yes", `
Only for a device that joined without a join code. Without a fingerprint it
lists the admin keys other devices offer. Compare one with "apgo key" on the
device that manages the network before you confirm it.`, cliTrust},
		{"This device", "ipv6", "on|off", "use IPv6 to reach other devices", "", "", cliIPv6},
		{"This device", "log", "[LINES]", "the node's log; -f follows it", "follow lines=", "", cliLog},

		{"Devices", "peers", "", "devices, their address, path and state", "json net=", `
PATH is how packets get there:
  lan      over the local network
  direct   over another private network
  wan, v6  over the internet, directly
  relay    through another device, which cannot read them`, cliPeers},
		{"Devices", "retry", "DEVICE", "try again to connect directly, not through a relay", "", "", cliRetry},
		{"Devices", "revocations", "", "devices that were locked out", "json net=", "", cliRevocations},
		{"Devices", "services", "", "addresses that several devices serve", "json", "", cliServices},

		{"Internet through another device", "vpn", "[on [EXIT]|off]", "send this device's internet traffic through an exit node", "json net=", `
  apgo vpn on           the fastest exit node
  apgo vpn on nas       always this one (name or address)
  apgo vpn on public    only public exit nodes
  apgo vpn off`, cliVPN},
		{"Internet through another device", "exits", "", "exit nodes and their delay", "json net=", "", cliExits},
		{"Internet through another device", "exit-node", "[on|off]", "let your devices use this device's internet connection", "json", "", cliExitNode},
		{"Internet through another device", "public-exit", "[on|off] [up=20mbit] [down=20mbit] [quota=200GB] [max_clients=16]", "let any APGO user use it", "json", `
Strangers' traffic then leaves from your internet address. They reach the public
internet only, never your network. It needs the DHT and the public relay:
  apgo discovery dht=on public_relay=on up=20mbit
An admin has to allow it too: apgo set DEVICE public_exit=on`, cliPublicExit},

		{"Finding each other", "discovery", "[NAME=VALUE...]", "trackers, DHT and relays: show or change", "json", `
  dht=on|off                find devices through the BitTorrent DHT
  trackers=on|off           find devices through public BitTorrent trackers
  use_public_relays=on|off  use strangers' relays if there is no direct path
  public_relay=on|off       be such a relay; needs a limit:
  up=20mbit down=20mbit quota=200GB
One of trackers, DHT and the rendezvous server always stays on. If that is the
server alone, it has to answer before the change is made.`, cliDiscovery},
		{"Finding each other", "trackers", "[add|remove URL...]", "the tracker list: show or change", "json", "", cliTrackers},
		{"Finding each other", "rendezvous", "[URL...|on|off|test|sign-in|sign-out]", "discovery over HTTPS: show or change", "json user=", `
  apgo rendezvous https://rv.example.com   use this server
  apgo rendezvous sign-in --user alice     set its password (asked for)
  apgo rendezvous sign-in                  set its token (asked for)
  apgo rendezvous test                     try it
  apgo rendezvous off                      stop using it, but keep it`, cliRendezvous},

		{"More networks", "networks", "", "networks this device is on", "json", "", cliNetworks},
		{"More networks", "network", "create [NAME]|join [CODE]|invite NAME|on NAME|off NAME|remove NAME", "add, switch or remove another network", "yes cidr=", `
These run next to the main network. "create" makes a guest network, "invite"
prints its join code, "off" keeps it but does not start it.
  --cidr 10.22.60.0/24   the addresses of a new guest network`, cliNetworkCmd},

		{"For scripts", "get", "PATH", "read from the control API, e.g. /api/info", "net=", "", cliGet},
		{"For scripts", "post", "PATH [JSON]", "write to the control API (JSON may come from standard input)", "net=", "", cliPost},
		{"For scripts", "help", "[COMMAND]", "this list, or more about one command", "", "", cliHelp},
	}
}

func cliHelp(c *cliRun, args []string) error {
	if len(args) > 0 {
		cmd := c.command(args[0])
		if cmd == nil {
			return c.noCommand(args[0])
		}
		c.sayf("apgo %s\n  %s", strings.TrimSpace(cmd.name+" "+cmd.args), cmd.about)
		if cmd.help != "" {
			c.sayf("%s", cmd.help)
		}
		var opts []string
		for _, f := range strings.Fields(cmd.flags) {
			switch f {
			case "json":
				opts = append(opts, "  --json        print JSON, for scripts")
			case "yes":
				opts = append(opts, "  --yes, -y     do not ask for a confirmation")
			case "net=":
				opts = append(opts, "  --net NAME    another network of this device")
			}
		}
		if len(opts) > 0 {
			c.sayf("\n%s", strings.Join(opts, "\n"))
		}
		return nil
	}
	c.sayf("apgo: manage this APGO device and its network from the command line")
	// Groups in the order they first appear, whichever file they are from.
	var order []string
	groups := map[string][]cliCommand{}
	for _, cmd := range c.commands() {
		if groups[cmd.group] == nil {
			order = append(order, cmd.group)
		}
		groups[cmd.group] = append(groups[cmd.group], cmd)
	}
	for _, g := range order {
		if g != "For scripts" {
			c.helpGroup(g, groups[g])
		}
	}
	c.helpGroup("For scripts", groups["For scripts"])
	c.sayf("\nDEVICE is a name, an address or a device code. More about one: apgo help COMMAND")
	if c.host.panel == nil {
		c.sayf("This device has no dashboard. Approve devices and change the network on one that has.")
	}
	return nil
}

func (c *cliRun) helpGroup(name string, cmds []cliCommand) {
	c.sayf("\n%s", name)
	for _, cmd := range cmds {
		left := cmd.name + " " + cmd.args
		if len(left) > 24 {
			left = cmd.name + " ..."
		}
		c.sayf("  %-24s %s", left, cmd.about)
	}
}

func cliStatus(c *cliRun, args []string) error {
	if err := cliWant(args, 0, 0, "status"); err != nil {
		return err
	}
	if c.on("json") {
		return c.raw("/api/info")
	}
	i, err := c.ready()
	if err != nil {
		return err
	}
	netName := cliSafe(c.netName)
	if l, err := c.networks(); err == nil && c.net == "" {
		for _, n := range l {
			if n.Main {
				netName = fmt.Sprintf("%s (%s)", n.NetworkName, n.OverlayCIDR)
			}
		}
	}
	approved := "yes"
	if cliNoAdmin(i) && i.yes("zero_trust") {
		approved = "NO: this network has no admin yet"
	} else if i.yes("admission_required") && !i.yes("self_approved") {
		approved = "NO: approve it on a device that manages the network, and compare the device code"
	}
	internet := "this device's own connection"
	if use, ok := c.internetVia(i); ok {
		internet = use
	}
	shares := "no"
	if i.yes("exit_node") {
		shares = "yes, with devices on this network"
	}
	if i.obj("public_exit").yes("enabled") {
		shares = "yes, with any APGO user"
	}
	c.facts("Network", netName,
		"Device", i.str("friendly_name"),
		"Address", i.str("overlay_ip"),
		"Device code", i.str("device_code"),
		"Approved", approved,
		"Post-quantum", cliOnOff(i.yes("post_quantum")),
		"Connected to", fmt.Sprintf("%d device(s)", i.num("sessions")),
		"Internet", internet,
		"Exit node", shares,
		"Public address", i.str("public_endpoint"),
		"NAT", i.str("nat"),
		"Running for", cliDuration(time.Duration(i.num("uptime_seconds"))*time.Second))
	for _, p := range c.problems(i) {
		c.sayf("\n! %s", cliSafe(p))
	}
	return nil
}

// cliNoAdmin: the node knows no admin key, and no peer names one either.
func cliNoAdmin(i cliObj) bool {
	l, _ := i["admin_key_offers"].([]any)
	return !i.yes("admin_trusted") && !i.yes("admin_key_pinned") && len(l) == 0
}

func (c *cliRun) problems(i cliObj) (l []string) {
	add := func(s string) {
		if s != "" {
			l = append(l, s)
		}
	}
	if at := i.num("zt_enforce_after"); !i.yes("zero_trust") && at > time.Now().Unix() {
		add("This network is from before zero trust. From " + time.Unix(at, 0).Format("2006-01-02 15:04") +
			" on only devices with a certificate get in. See on a device that manages the network: apgo zt")
	}
	if cliNoAdmin(i) {
		add("This network has no admin yet, and only an admin can let devices in. On its first device: apgo key create")
	}
	add(i.obj("ip_conflict").str("reason"))
	add(i.str("exit_node_error"))
	add(i.str("exit_node_note"))
	add(i.str("overlay_lan_conflict"))
	if !i.yes("self_approved") {
		return l // everything below follows from that, and it has its own line
	}
	// One sentence for every state (dataPathVerdict); these are not problems.
	v, fine := i.str("data_path_verdict"), false
	for _, s := range []string{"data is reaching the OS tunnel normally", "no data traffic yet", "only CONTROL traffic is arriving"} {
		fine = fine || strings.HasPrefix(v, s)
	}
	if strings.Contains(v, "ADMISSION CONTROL") {
		v = "Only devices that are not approved have sent data so far. It was not let in. See: apgo peers"
	}
	if !fine {
		add(v)
	}
	if n := i.num("zt_uncertified"); n > 0 && c.host.panel != nil {
		add(fmt.Sprintf("%d connected device(s) have no certificate. See: apgo zt", n))
	}
	if l, _ := i["admin_key_offers"].([]any); len(l) > 0 && !i.yes("admin_trusted") {
		add("This device does not know the network's admin key yet. See: apgo trust")
	}
	return l
}

func cliPeers(c *cliRun, args []string) error {
	if err := cliWant(args, 0, 0, "peers"); err != nil {
		return err
	}
	if c.on("json") {
		return c.raw("/api/sessions")
	}
	l, err := c.peers()
	if err != nil {
		return err
	}
	if len(l) == 0 {
		c.sayf("No other device yet. Finding the first one can take a minute.")
		return nil
	}
	rows := [][]string{{"NAME", "ADDRESS", "PATH", "DELAY", "LAST SEEN", "NOTES"}}
	waiting := [][]string{{"CALLS ITSELF", "ADDRESS", "DEVICE CODE"}}
	out := 0
	for _, d := range l {
		if d.LockedOut {
			out++
			continue
		}
		if !d.Approved {
			n := d.ClaimedName
			if n == "" {
				n = d.Name
			}
			waiting = append(waiting, []string{n, d.OverlayIP, d.Code})
			continue
		}
		path, delay := d.Path, ""
		if d.Relayed || path == "relay" {
			path = "relay"
			if d.Via != "" {
				path += " via " + d.Via
			}
		}
		if d.RouteRTTMs > 0 {
			delay = fmt.Sprintf("%d ms", d.RouteRTTMs)
		}
		var notes []string
		for _, n := range []struct {
			on   bool
			text string
		}{{d.ActiveExit, "exit node in use"}, {d.Exit && !d.ActiveExit, "exit node"}, {d.ExitFailed, "exit node, not working"}, {d.Asleep, "asleep"}} {
			if n.on {
				notes = append(notes, n.text)
			}
		}
		rows = append(rows, []string{d.Name, d.OverlayIP, path, delay, cliAgo(d.LastSeenUnix), strings.Join(notes, ", ")})
	}
	if len(rows) > 1 {
		c.table(rows)
	}
	if len(waiting) > 1 {
		if len(rows) > 1 {
			c.sayf("")
		}
		c.sayf("Waiting for approval:")
		c.table(waiting)
		if c.host.panel != nil {
			on := ""
			if c.net != "" {
				on = " --net " + cliSafe(c.netName)
			}
			c.sayf("If the code is the one the device shows: apgo approve ADDRESS%s", on)
		}
	}
	if out > 0 {
		c.sayf("\n%d device(s) here are locked out. See: apgo revocations", out)
	}
	return nil
}

func cliJoin(c *cliRun, args []string) error {
	if err := cliWant(args, 0, 1, "join [CODE]"); err != nil {
		return err
	}
	if c.host.join == nil {
		i, err := c.info()
		if err != nil {
			return err
		}
		if !i.yes("needs_setup") {
			return errors.New("this device is on a network already. To join one more next to it: apgo network join")
		}
	}
	code, err := c.joinCode(args)
	if err != nil {
		return err
	}
	if c.host.join != nil {
		return c.host.join(c, code)
	}
	if err := c.post("/api/setup", map[string]any{"join_code": code, "friendly_name": c.flags["name"], "post_quantum": true}, nil); err != nil {
		return err
	}
	return c.joined()
}

func (c *cliRun) joinCode(args []string) (string, error) {
	if len(args) > 0 {
		_, err := parseJoinCode(args[0])
		return args[0], err
	}
	code, err := c.secret("Join code")
	if err != nil {
		return "", err
	}
	for {
		_, err = parseJoinCode(code)
		if err == nil || !strings.HasPrefix(strings.TrimSpace(code), joinCodePrefix) {
			return code, err
		}
		// Mail and chat programs break a long line: go on with the next one.
		more, e := c.secret("The rest of the join code")
		if e != nil || more == "" {
			return code, err
		}
		code += more
	}
}

// joined waits for the node to come up on its new network and says what is next.
func (c *cliRun) joined() error {
	i, err := c.waitUp(time.Minute)
	if err != nil {
		return err
	}
	c.sayf("This device is on the network, with the address %s.", i.str("overlay_ip"))
	if i.yes("self_approved") {
		return nil
	}
	c.sayf("Now approve it on a device that manages the network. Its device code is\n\n    %s\n", cliSafe(i.str("device_code")))
	c.sayf("There: apgo approve %s   (or press Approve on the dashboard)", i.str("overlay_ip"))
	return nil
}

var cliPoll = time.Second // shorter in tests

// waitUp waits until the node, which restarts to apply its network, runs on it.
func (c *cliRun) waitUp(limit time.Duration) (cliObj, error) {
	fmt.Fprintln(c.err, "Starting...")
	for end := time.Now().Add(limit); ; time.Sleep(cliPoll) {
		i, err := c.info()
		if err == nil && !i.yes("needs_setup") && i.str("overlay_ip") != "" {
			return i, nil
		}
		if time.Now().After(end) {
			return nil, errors.New("the settings are saved, but the node has not come up yet. See: apgo log")
		}
	}
}

func cliTrust(c *cliRun, args []string) error {
	if err := cliWant(args, 0, 1, "trust [FINGERPRINT]"); err != nil {
		return err
	}
	i, err := c.ready()
	if err != nil {
		return err
	}
	if fp := i.str("admin_key_fp"); fp != "" {
		c.sayf("This device trusts the network admin key\n  %s", cliSafe(fp))
		return nil
	}
	if len(args) == 0 {
		offers, _ := i["admin_key_offers"].([]any)
		if len(offers) == 0 {
			c.sayf("This device knows no admin key yet, and no other device has offered one.")
			return nil
		}
		rows := [][]string{{"FINGERPRINT", "OFFERED BY"}}
		for _, o := range offers {
			m, _ := o.(map[string]any)
			rows = append(rows, []string{cliObj(m).str("fingerprint"), cliObj(m).str("from")})
		}
		c.table(rows)
		c.sayf("\nIf it is the one \"apgo key\" shows on the device that manages the network:\n  apgo trust FINGERPRINT")
		return nil
	}
	if err := c.confirm("Whoever holds this admin key decides who is on the network. Trust it?"); err != nil {
		return err
	}
	if c.host.trust != nil {
		return c.host.trust(c, args[0])
	}
	if err := c.post("/api/trust-admin-key", map[string]string{"fingerprint": args[0]}, nil); err != nil {
		return err
	}
	c.sayf("This device now trusts the network's admin key.")
	return nil
}

func cliIPv6(c *cliRun, args []string) error {
	if err := cliWant(args, 1, 1, "ipv6 on|off"); err != nil {
		return err
	}
	on, err := cliSwitch(args[0])
	if err != nil {
		return err
	}
	var r cliObj
	if err := c.post("/api/set-ipv6", map[string]bool{"enabled": on}, &r); err != nil {
		return err
	}
	c.sayf("IPv6 is %s.", cliOnOff(on))
	if r.yes("restart_required") {
		c.sayf("It takes effect when the node starts next.")
	}
	return nil
}

func cliLog(c *cliRun, args []string) error {
	if err := cliWant(args, 0, 1, "log [LINES]"); err != nil {
		return err
	}
	n := 100
	for _, s := range append(args, c.flags["lines"]) {
		if s == "" {
			continue
		}
		v, err := strconv.Atoi(s)
		if err != nil || v < 0 {
			return cliUsage(fmt.Sprintf("%q is not a number of lines", s))
		}
		n = v
	}
	f, err := os.Open(c.host.logFile)
	if err != nil {
		if c.host.logHelp != "" {
			err = fmt.Errorf("%w\n%s", err, c.host.logHelp)
		}
		return fmt.Errorf("cannot read the log: %w", err)
	}
	defer f.Close()
	if err := cliTail(f, c.out, n); err != nil || !c.on("follow") {
		return err
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt)
	for {
		select {
		case <-stop:
			return nil
		case <-time.After(500 * time.Millisecond):
		}
		if _, err := io.Copy(c.out, f); err != nil {
			return err
		}
		// Rotated or emptied: go on with the file that has the name now.
		if st, err := os.Stat(c.host.logFile); err == nil {
			if pos, _ := f.Seek(0, io.SeekCurrent); st.Size() < pos {
				if g, err := os.Open(c.host.logFile); err == nil {
					f.Close()
					f = g
				}
			}
		}
	}
}

// cliTail copies the last n lines of f to w and leaves f at its end. It reads
// backwards, as a log can be large.
func cliTail(f io.ReadSeeker, w io.Writer, n int) error {
	end, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return err
	}
	var tail []byte
	buf := make([]byte, 64<<10)
	for pos := end; pos > 0 && n > 0 && bytes.Count(tail, []byte("\n")) <= n; {
		size := min(pos, int64(len(buf)))
		pos -= size
		if _, err := f.Seek(pos, io.SeekStart); err != nil {
			return err
		}
		if _, err := io.ReadFull(f, buf[:size]); err != nil {
			return err
		}
		tail = append(append([]byte{}, buf[:size]...), tail...)
	}
	if _, err := f.Seek(end, io.SeekStart); err != nil || n == 0 {
		return err
	}
	lines := bytes.SplitAfter(tail, []byte("\n"))
	if len(lines) > 0 && len(lines[len(lines)-1]) == 0 {
		lines = lines[:len(lines)-1]
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	_, err = w.Write(bytes.Join(lines, nil))
	return err
}

func cliRetry(c *cliRun, args []string) error {
	if err := cliWant(args, 1, 1, "retry DEVICE"); err != nil {
		return err
	}
	d, err := c.device(args[0])
	if err != nil {
		return err
	}
	if err := c.post("/api/retry-direct", map[string]string{"overlay_ip": d.OverlayIP}, nil); err != nil {
		return err
	}
	c.sayf("Trying to reach %s directly. See the result with: apgo peers", d.label())
	return nil
}

func (c *cliRun) revoked() (l []cliDevice, err error) {
	var all []cliDevice
	if err = c.get("/api/revocations", &all); err != nil {
		return nil, err
	}
	for _, d := range all {
		if d.Action != "restore" {
			l = append(l, d)
		}
	}
	return l, nil
}

func cliRevocations(c *cliRun, args []string) error {
	if err := cliWant(args, 0, 0, "revocations"); err != nil {
		return err
	}
	if c.on("json") {
		return c.raw("/api/revocations")
	}
	l, err := c.revoked()
	if err != nil {
		return err
	}
	if len(l) == 0 {
		c.sayf("No device is locked out.")
		return nil
	}
	rows := [][]string{{"NAME", "ADDRESS", "KEY", "LOCKED OUT BY"}}
	for _, d := range l {
		by := "this device only"
		if d.Signed {
			by = "the network admin"
		}
		rows = append(rows, []string{d.Name, d.OverlayIP, d.KeyFP, by})
	}
	c.table(rows)
	return nil
}

func cliServices(c *cliRun, args []string) error {
	if c.on("json") {
		return c.raw("/api/services")
	}
	var r struct {
		Services []struct {
			Address    string `json:"address"`
			Candidates []struct {
				Address   string `json:"address"`
				Name      string `json:"name"`
				RTTMs     *int64 `json:"rtt_ms"`
				Usable    bool   `json:"usable"`
				Preferred bool   `json:"preferred"`
				Owner     bool   `json:"owner"`
			} `json:"candidates"`
		} `json:"services"`
	}
	if err := c.get("/api/services", &r); err != nil {
		return err
	}
	if len(r.Services) == 0 {
		c.sayf("No address is served by more than one device.")
		return nil
	}
	rows := [][]string{{"SERVICE", "DEVICE", "NAME", "DELAY", "NOTES"}}
	for _, s := range r.Services {
		for _, d := range s.Candidates {
			var notes []string
			if d.Preferred {
				notes = append(notes, "new connections go here")
			}
			if d.Owner {
				notes = append(notes, "owner of the address")
			}
			if !d.Usable {
				notes = append(notes, "not usable")
			}
			delay := ""
			if d.RTTMs != nil && *d.RTTMs >= 0 {
				delay = fmt.Sprintf("%d ms", *d.RTTMs)
			}
			rows = append(rows, []string{s.Address, d.Address, d.Name, delay, strings.Join(notes, ", ")})
		}
	}
	c.table(rows)
	return nil
}

// internetVia says which way this device's internet traffic goes, if an exit
// node is to carry it: one on this network, or on another one of this device.
func (c *cliRun) internetVia(i cliObj) (string, bool) {
	on := ""
	if !i.yes("use_exit") {
		if c.net != "" {
			return "", false
		}
		l, err := c.networks()
		if err != nil {
			return "", false
		}
		for _, n := range l {
			if n.UseExit && !n.Main && n.ControlSocket != "" {
				other := *c
				other.sock = n.ControlSocket
				if i, err = other.info(); err != nil || !i.yes("use_exit") {
					return fmt.Sprintf("through %q, which is still starting", cliSafe(n.NetworkName)), true
				}
				on = fmt.Sprintf(" on %q", cliSafe(n.NetworkName))
				break
			}
		}
		if on == "" {
			return "", false
		}
	}
	exit := ""
	if e := i.obj("current_exit"); e != nil {
		exit = fmt.Sprintf("%s (%s)", cliSafe(e.str("name")), cliSafe(e.str("overlay_ip")))
	} else if i.obj("public_exit_client").yes("active") {
		exit = "a public exit node"
	}
	if exit != "" && !i.yes("internet_uses_tunnel") {
		return fmt.Sprintf("out directly. %s%s is ready, but gets only what this machine routes into %s", exit, on, cliSafe(i.str("interface"))), true
	}
	if exit != "" {
		return "through " + exit + on, true
	}
	want := "the fastest exit node"
	if p := i.str("exit_pin"); p == "public" {
		want = "a public exit node"
	} else if p != "" {
		want = cliSafe(p)
	}
	until := "until then it goes out directly"
	if i.yes("internet_uses_tunnel") {
		until = "until then it is held back"
	}
	return fmt.Sprintf("through %s%s, which cannot be reached now; %s", want, on, until), true
}

func cliExits(c *cliRun, args []string) error {
	if err := cliWant(args, 0, 0, "exits"); err != nil {
		return err
	}
	if c.on("json") {
		return c.raw("/api/exits")
	}
	var r struct {
		UseExit bool `json:"use_exit"`
		Public  bool `json:"use_public_exits"`
		Exits   []struct {
			OverlayIP string `json:"overlay_ip"`
			Name      string `json:"name"`
			RttMs     int64  `json:"rtt_ms"`
			Reachable bool   `json:"reachable"`
			Selected  bool   `json:"selected"`
			Pinned    bool   `json:"pinned"`
		} `json:"exits"`
	}
	if err := c.get("/api/exits", &r); err != nil {
		return err
	}
	if len(r.Exits) == 0 && c.net != "" {
		c.sayf("No connected device on %q is an exit node. To share one: apgo share DEVICE %s --exit-node", cliSafe(c.netName), cliSafe(c.netName))
		return nil
	}
	if len(r.Exits) == 0 {
		c.sayf("No connected device is an exit node. To make this one an exit node: apgo exit-node on")
		return nil
	}
	rows := [][]string{{"NAME", "ADDRESS", "DELAY", "NOTES"}}
	for _, e := range r.Exits {
		delay := ""
		if e.RttMs >= 0 {
			delay = fmt.Sprintf("%d ms", e.RttMs)
		}
		var notes []string
		if e.Selected && r.UseExit {
			notes = append(notes, "in use")
		}
		if e.Pinned {
			notes = append(notes, "chosen by you")
		}
		if !e.Reachable && r.UseExit { // not measured otherwise
			notes = append(notes, "does not answer")
		}
		rows = append(rows, []string{e.Name, e.OverlayIP, delay, strings.Join(notes, ", ")})
	}
	c.table(rows)
	return nil
}

// exitNode finds a device that is to be an exit node. Just after a start the
// others have not all said what they are, so it gives them a moment.
func (c *cliRun) exitNode(name string) (cliDevice, error) {
	for end := time.Now().Add(30 * time.Second); ; time.Sleep(cliPoll) {
		d, err := c.device(name)
		if err == nil && (d.Exit || d.Self) {
			return d, nil
		}
		i, down := c.info()
		up := i.num("uptime_seconds")
		starting := up > 0 && up <= 30
		if c.net != "" { // changing a guest network's settings restarts it
			starting = starting || down != nil || up == 0
		}
		if !starting || time.Now().After(end) {
			return d, err
		}
	}
}

// On Linux, "vpn on" also asks for vpn_routes, which macOS and Windows do anyway.
var cliLinux = runtime.GOOS == "linux"

func cliVPN(c *cliRun, args []string) error {
	if len(args) == 0 {
		if c.on("json") {
			return c.raw("/api/exits")
		}
		i, err := c.ready()
		if err != nil {
			return err
		}
		if use, ok := c.internetVia(i); ok {
			sep := ":"
			if strings.HasPrefix(use, "out directly") {
				sep = ", but"
			}
			c.sayf("On%s internet traffic goes %s.", sep, use)
		} else {
			c.sayf("Off: internet traffic uses this device's own connection.")
		}
		return nil
	}
	if err := cliWant(args, 1, 2, "vpn on [EXIT] | vpn off"); err != nil {
		return err
	}
	on, err := cliSwitch(args[0])
	if err != nil {
		return err
	}
	exit := ""
	var public *bool
	switch {
	case !on && len(args) > 1:
		return cliUsage("write it as: apgo vpn off")
	case len(args) > 1 && strings.EqualFold(args[1], "public"):
		yes := true
		exit, public = "public", &yes
	case len(args) > 1 && !strings.EqualFold(args[1], "auto"):
		d, err := c.exitNode(args[1])
		if err != nil {
			return err
		}
		if d.Self {
			return errors.New("this device cannot be its own exit node")
		}
		if !d.Exit {
			return fmt.Errorf("%s is not an exit node, or has not announced it yet. See: apgo exits", d.label())
		}
		exit = d.OverlayIP
	}
	pin := &exit
	if !on {
		pin = nil // keep the choice for the next time
	}
	if c.net != "" {
		if public != nil {
			return errors.New("public exit nodes are used without --net: apgo vpn on public")
		}
		body := map[string]any{"network_name": c.netName, "use_exit": on}
		if cliLinux {
			body["vpn_routes"] = on
		}
		if pin != nil {
			body["exit_peer"] = *pin
		}
		c.sock = "" // the main client runs the others
		if err := c.post("/api/network-set", body, nil); err != nil {
			return err
		}
		if on {
			c.sayf("On: internet traffic goes through an exit node on %q as soon as one answers. See: apgo vpn", cliSafe(c.netName))
		} else {
			c.sayf("Off: internet traffic no longer uses %q.", cliSafe(c.netName))
		}
		return nil
	}
	if c.host.vpn != nil {
		return c.host.vpn(c, &on, pin, public)
	}
	if public != nil {
		if err := c.post("/api/use-public-exits", map[string]bool{"use_public_exits": *public}, nil); err != nil {
			return err
		}
	}
	body := map[string]any{"use_exit": on}
	if cliLinux && on {
		body["vpn_routes"] = true
	}
	if pin != nil {
		body["exit_peer"] = *pin
	}
	if err := c.post("/api/use-exit", body, nil); err != nil {
		return err
	}
	if !on {
		c.sayf("Off: internet traffic uses this device's own connection. If USE_EXIT=1 is set, it is on again when the node restarts.")
		return nil
	}
	keep := "USE_EXIT=1"
	if cliLinux {
		keep += ", VPN_ROUTES=1"
	}
	if exit != "" {
		keep += " and EXIT_PEER=" + exit
	}
	c.sayf("On: internet traffic goes through an exit node as soon as one answers. See: apgo vpn\nIt is off again when this node restarts. To keep it, set %s.", keep)
	return nil
}

func cliExitNode(c *cliRun, args []string) error {
	if err := cliWant(args, 0, 1, "exit-node [on|off]"); err != nil {
		return err
	}
	i, err := c.ready()
	if err != nil {
		return err
	}
	if len(args) == 0 {
		if c.on("json") {
			b, _ := json.Marshal(map[string]any{"exit_node": i["exit_node"], "error": i["exit_node_error"], "note": i["exit_node_note"]})
			return c.printJSON(b)
		}
		if i.yes("exit_node") {
			c.sayf("On: devices on this network can use this device's internet connection.")
		} else {
			c.sayf("Off: this device is not an exit node.")
		}
		for _, k := range []string{"exit_node_error", "exit_node_note"} {
			if s := i.str(k); s != "" {
				c.sayf("%s", cliSafe(s))
			}
		}
		return nil
	}
	on, err := cliSwitch(args[0])
	if err != nil {
		return err
	}
	if c.host.exitNode != nil {
		return c.host.exitNode(c, on)
	}
	if err := c.post("/api/exit-node", map[string]bool{"exit_node": on}, nil); err != nil {
		return err
	}
	if !on {
		c.sayf("This device is no longer an exit node.")
		return nil
	}
	c.sayf("This device is now an exit node, until it restarts. To keep it, set EXIT_NODE=1.")
	c.sayf("An admin has to allow it too: apgo set %s exit_node=on", i.str("overlay_ip"))
	return nil
}

func cliPublicExit(c *cliRun, args []string) error {
	if len(args) == 0 {
		if c.on("json") {
			return c.raw("/api/public-exit")
		}
		var s cliObj
		if err := c.get("/api/public-exit", &s); err != nil {
			return err
		}
		c.facts("Public exit", cliOnOff(s.yes("enabled")),
			"Users now", fmt.Sprintf("%d of %d", s.num("clients"), s.num("max_clients")),
			"Carried", cliBytes(s.num("bytes_carried")),
			"Upload", cliRate(s.obj("bandwidth").num("up_limit_bytes_per_sec")),
			"Download", cliRate(s.obj("bandwidth").num("down_limit_bytes_per_sec")),
			"Waiting", s.str("waiting"), "Missing", s.str("prerequisite"), "Problem", s.str("error"))
		return nil
	}
	on, err := cliSwitch(args[0])
	if err != nil {
		return err
	}
	set, err := cliSettings(args[1:])
	if err != nil {
		return err
	}
	body := map[string]any{"enabled": on}
	for k, v := range set {
		switch k {
		case "up", "down", "quota", "per_client", "blocked_ports":
			body[k] = v
		case "max_clients":
			n, err := strconv.Atoi(v)
			if err != nil {
				return cliUsage("max_clients must be a number")
			}
			body[k] = n
		default:
			return cliUsage(fmt.Sprintf("public-exit has no setting %q. See: apgo help public-exit", k))
		}
	}
	var s cliObj
	if err := c.post("/api/public-exit", body, &s); err != nil {
		return err
	}
	me := "this"
	if c.host.panel == nil {
		me = "DEVICE"
		if i, err := c.info(); err == nil && i.str("overlay_ip") != "" {
			me = cliSafe(i.str("overlay_ip"))
		}
	}
	if !on {
		c.sayf("This device is no longer a public exit node.")
		c.sayf("If an admin has allowed it, it is one again after a restart. To end that: apgo set %s public_exit=off", me)
		return nil
	}
	if why := s.str("waiting"); why != "" {
		c.sayf("Not yet: %s. This device then starts by itself.", cliSafe(why))
		c.sayf("An admin does that with: apgo set %s public_exit=on", me)
		return nil
	}
	c.sayf("Any APGO user can now use this device's internet connection.")
	if len(set) > 0 {
		c.sayf("Limits given here last until it restarts. An admin can keep them: apgo set %s public_exit_up=20mbit", me)
	}
	return nil
}

func cliBytes(n int64) string {
	f := float64(n)
	for _, u := range []string{"B", "KB", "MB", "GB"} {
		if f < 1000 {
			return strings.TrimSuffix(fmt.Sprintf("%.1f", f), ".0") + " " + u
		}
		f /= 1000
	}
	return strings.TrimSuffix(fmt.Sprintf("%.1f", f), ".0") + " TB"
}

// cliRate writes bytes per second the way rates are entered.
func cliRate(bytesPerSec int64) string {
	if bytesPerSec <= 0 {
		return "unlimited"
	}
	return strings.TrimSuffix(fmt.Sprintf("%.1f", float64(bytesPerSec)*8/1e6), ".0") + "mbit"
}

func cliDiscovery(c *cliRun, args []string) error {
	if c.on("json") {
		return c.raw("/api/discovery")
	}
	if _, err := c.ready(); err != nil {
		return err
	}
	var s cliObj
	if err := c.get("/api/discovery", &s); err != nil {
		return err
	}
	d, relay := s.obj("discovery"), s.obj("public_relay")
	if len(args) == 0 {
		by := func(k string) string {
			if d.obj("admin_set").yes(k) {
				return " (set by the network admin)"
			}
			return ""
		}
		rv := cliOnOff(d.yes("rendezvous_on"))
		if l := d.list("rendezvous_servers"); len(l) == 0 {
			rv = "no server"
		} else {
			rv += ", " + strings.Join(l, " ")
		}
		tip := ""
		if d.yes("trackers_on") && d.yes("rendezvous_working") {
			tip = "the rendezvous server answers, so trackers can go once all your devices use it: trackers=off"
		}
		pub := cliOnOff(relay.yes("enabled"))
		if relay.yes("enabled") {
			b := relay.obj("bandwidth")
			pub += fmt.Sprintf(", up %s, down %s", cliRate(b.num("up_limit_bytes_per_sec")), cliRate(b.num("down_limit_bytes_per_sec")))
		}
		c.facts("Trackers", cliOnOff(d.yes("trackers_on"))+by("trackers_on"),
			"DHT", fmt.Sprintf("%s, %d nodes known%s", cliOnOff(d.yes("dht_on")), s.obj("dht").num("nodes"), by("dht")),
			"Rendezvous", rv+by("rendezvous_on"),
			"", cliRendezvousHealth(d),
			"Public relays", cliOnOff(s.obj("relay_client").yes("enabled")),
			"Be a relay", pub,
			"Note", d.str("forced"),
			"Tip", tip)
		return nil
	}
	set, err := cliSettings(args)
	if err != nil {
		return err
	}
	// The node takes these together: start from what it does now.
	body := map[string]any{"dht": d.yes("dht_on"), "trackers_on": d.yes("trackers_on"),
		"use_public_relays": s.obj("relay_client").yes("enabled"), "public_relay": relay.yes("enabled")}
	for key, now := range map[string]string{"up_limit": "up_limit_bytes_per_sec", "down_limit": "down_limit_bytes_per_sec", "quota": "quota_bytes"} {
		body[key] = ""
		if n := relay.obj("bandwidth").num(now); n > 0 {
			body[key] = strconv.FormatInt(n, 10) + "B"
		}
	}
	names := map[string]string{"dht": "dht", "trackers": "trackers_on", "trackers_on": "trackers_on",
		"use_public_relays": "use_public_relays", "public_relay": "public_relay",
		"up": "up_limit", "down": "down_limit", "quota": "quota"}
	for k, v := range set {
		key := names[k]
		switch {
		case key == "":
			return cliUsage(fmt.Sprintf("discovery has no setting %q. See: apgo help discovery", k))
		case k == "up" || k == "down" || k == "quota":
			body[key] = v
		default:
			on, err := cliSwitch(v)
			if err != nil {
				return err
			}
			body[key] = on
		}
	}
	if err := c.post("/api/discovery", body, nil); err != nil {
		return err
	}
	return cliDiscovery(c, nil)
}

// cliRendezvousHealth is how the servers behaved when the node last asked.
func cliRendezvousHealth(d cliObj) string {
	var out []string
	list, _ := d["rendezvous_health"].([]any)
	for _, v := range list {
		m, _ := v.(map[string]any)
		switch h := cliObj(m); h.str("state") {
		case "ok":
			out = append(out, "connected, answered "+cliDuration(time.Duration(h.num("seconds_ago"))*time.Second)+" ago")
		case "error":
			out = append(out, "NOT working: "+h.str("problem"))
		default:
			out = append(out, "not asked yet")
		}
	}
	return strings.Join(out, "; ")
}

func cliTrackers(c *cliRun, args []string) error {
	if c.on("json") {
		return c.raw("/api/trackers")
	}
	var r struct {
		Trackers []string `json:"trackers"`
	}
	if err := c.get("/api/trackers", &r); err != nil {
		return err
	}
	if len(args) == 0 {
		for _, t := range r.Trackers {
			c.sayf("%s", cliSafe(t))
		}
		return nil
	}
	if len(args) < 2 || args[0] != "add" && args[0] != "remove" {
		return cliUsage("write it as: apgo trackers add URL   or   apgo trackers remove URL")
	}
	list, changed := []string{}, 0
	named := map[string]bool{}
	for _, u := range args[1:] {
		named[u] = true
	}
	for _, t := range r.Trackers {
		if args[0] == "remove" && named[t] {
			changed++
			continue
		}
		delete(named, t)
		list = append(list, t)
	}
	if args[0] == "add" {
		for _, u := range args[1:] {
			if named[u] {
				list, changed = append(list, u), changed+1
				delete(named, u)
			}
		}
	}
	if changed == 0 {
		return errors.New("the list is unchanged. See it with: apgo trackers")
	}
	if err := c.post("/api/trackers", map[string]any{"trackers": list}, nil); err != nil {
		return err
	}
	c.sayf("%d tracker(s) in the list now.", len(list))
	return nil
}

func cliRendezvous(c *cliRun, args []string) error {
	if c.on("json") {
		return c.raw("/api/rendezvous-config")
	}
	var s cliObj
	if err := c.get("/api/rendezvous-config", &s); err != nil {
		return err
	}
	show := func(s cliObj) {
		servers := strings.Join(s.list("servers"), " ")
		if servers == "" {
			servers = "none"
		}
		signIn := "none"
		if s.yes("auth_set") {
			signIn = "a token"
			if u := s.str("auth_user"); u != "" {
				signIn = "as " + u
			}
		}
		c.facts("Server", servers, "In use", cliOnOff(s.yes("rendezvous_active")), "", cliRendezvousHealth(s), "Sign-in", signIn)
	}
	if len(args) == 0 {
		show(s)
		return nil
	}
	body := map[string]any{}
	switch args[0] {
	case "test":
		servers := s.list("servers")
		if len(servers) == 0 {
			return errors.New("there is no server to test. Set one: apgo rendezvous https://...")
		}
		for _, u := range servers {
			var r cliObj
			if err := c.post("/api/rendezvous-test", map[string]any{"server": u, "use_saved": true}, &r); err != nil {
				return err
			}
			c.sayf("%s: %s", cliSafe(u), cliSafe(r.str("message")))
			if !r.yes("ok") {
				return errors.New("the test failed")
			}
		}
		return nil
	case "on", "off":
		body["enabled"] = args[0] == "on"
	case "sign-out":
		body["clear_auth"] = true
	case "sign-in":
		body["kind"], body["user"] = "token", ""
		what := "Token"
		if u := c.flags["user"]; u != "" {
			body["kind"], body["user"], what = "basic", u, "Password"
		}
		pw, err := c.secret(what)
		if err != nil {
			return err
		}
		if body["kind"] == "token" {
			body["user"] = pw // the API takes a bare token in this field
		} else {
			body["pass"] = pw
		}
	default:
		for _, u := range args {
			if p, err := url.Parse(u); err != nil || p.Host == "" {
				return cliUsage(fmt.Sprintf("%q is not on, off, test, sign-in, sign-out or an https:// address", u))
			}
		}
		body["servers"] = args
	}
	if err := c.post("/api/rendezvous-config", body, &s); err != nil {
		return err
	}
	show(s)
	return nil
}

func cliNetworks(c *cliRun, args []string) error {
	if c.on("json") {
		return c.raw("/api/networks")
	}
	if _, err := c.ready(); err != nil {
		return err
	}
	l, err := c.networks()
	if err != nil {
		return err
	}
	rows := [][]string{{"NAME", "ADDRESSES", "STATE", "NOTES"}}
	for _, n := range l {
		state := "off"
		if n.Running {
			state = "running"
		} else if n.Enabled {
			state = "starting"
		}
		var notes []string
		if n.Main {
			notes = append(notes, "main network")
		}
		if n.Origin == "shared" {
			notes = append(notes, "shared by the network admin")
		}
		if n.ExitNode {
			notes = append(notes, "exit node")
		}
		if n.UseExit {
			notes = append(notes, "internet traffic goes through it")
		}
		if n.LastError != "" {
			notes = append(notes, n.LastError)
		}
		if n.Running && !n.Main && n.ControlSocket != "" {
			var i cliObj
			code, b, err := c.host.ctl(n.ControlSocket, http.MethodGet, "/api/info", nil)
			if cliAnswer(code, b, err, &i) == nil && !i.yes("self_approved") {
				notes = append(notes, "WAITS FOR APPROVAL there, device code "+i.str("device_code"))
			}
		}
		rows = append(rows, []string{n.NetworkName, n.OverlayCIDR, state, strings.Join(notes, ", ")})
	}
	c.table(rows)
	return nil
}

func cliNetworkCmd(c *cliRun, args []string) error {
	const usage = "network create [NAME] | join [CODE] | invite NAME | on NAME | off NAME | remove NAME"
	if err := cliWant(args, 1, 2, usage); err != nil {
		return err
	}
	if _, err := c.ready(); err != nil {
		return err
	}
	what, name := args[0], ""
	if len(args) > 1 {
		name = args[1]
	}
	switch what {
	case "create", "join":
		body := map[string]any{"mode": what, "network_name": name, "overlay_cidr": c.flags["cidr"]}
		if what == "join" {
			code, err := c.joinCode(args[1:])
			if err != nil {
				return err
			}
			jp, _ := parseJoinCode(code)
			body = map[string]any{"mode": "join", "network_name": jp.NetworkName, "psk": jp.PSK, "overlay_cidr": jp.OverlayCIDR,
				"rendezvous_servers": jp.RendezvousServers, "trackers": jp.Trackers, "cipher": jp.Cipher,
				"post_quantum": jp.PostQuantum, "pq_auth": jp.PQAuth, "admin_key_fp": jp.AdminKeyFP}
		}
		var n cliNetwork
		if err := c.post("/api/network-add", body, &n); err != nil {
			return err
		}
		if what == "join" {
			c.sayf("Joined %q next to the main network.", cliSafe(n.NetworkName))
			c.sayf("Now approve this device there, on a device that manages it. Its device code is in: apgo networks")
			return nil
		}
		c.sayf("Created %q (%s). Its join code: apgo network invite %s", cliSafe(n.NetworkName), n.OverlayCIDR, cliSafe(n.NetworkName))
		return nil
	}
	if name == "" {
		return cliUsage("write it as: apgo " + usage)
	}
	n, err := c.network(name)
	if err != nil {
		return err
	}
	if n.Main {
		return errors.New("that is this device's main network")
	}
	switch what {
	case "invite":
		// What the guest network does not set itself is as on the main one, and
		// the same admin key governs both (multinet.go).
		var p joinPayload
		if err := c.get("/api/join-info", &p); err != nil {
			return err
		}
		p.Kind, p.RendezvousAuth, p.RendezvousServers = "apgo-join", "", nil
		if err := c.get("/api/network-profile?name="+url.QueryEscape(n.NetworkName), &p); err != nil {
			return err
		}
		p.ZeroTrust = p.AdminKeyFP != ""
		b, _ := json.Marshal(p)
		fmt.Fprintln(c.err, "A device needs this code to join the network, and then an admin's approval:")
		c.sayf("%s", encodeJoinCode(b))
		return nil
	case "on", "off":
		if err := c.post("/api/network-set", map[string]any{"network_name": n.NetworkName, "enabled": what == "on"}, nil); err != nil {
			return err
		}
		c.sayf("%q is %s.", cliSafe(n.NetworkName), what)
		return nil
	case "remove":
		if err := c.confirm(fmt.Sprintf("Remove the network %q and its key from this device?", n.NetworkName)); err != nil {
			return err
		}
		if err := c.post("/api/network-remove", map[string]string{"network_name": n.NetworkName}, nil); err != nil {
			return err
		}
		c.sayf("Removed %q.", cliSafe(n.NetworkName))
		return nil
	}
	return cliUsage("write it as: apgo " + usage)
}

func cliGet(c *cliRun, args []string) error {
	if err := cliWant(args, 1, 1, "get /api/..."); err != nil {
		return err
	}
	return c.raw("/" + strings.TrimPrefix(args[0], "/"))
}

func cliPost(c *cliRun, args []string) error {
	if err := cliWant(args, 1, 2, "post /api/... '{...}'"); err != nil {
		return err
	}
	var body json.RawMessage
	if len(args) > 1 {
		body = json.RawMessage(args[1])
	} else {
		b, err := io.ReadAll(io.LimitReader(c.in, 1<<20))
		if err != nil {
			return err
		}
		body = b
	}
	if !json.Valid(body) {
		return cliUsage("the body is not valid JSON")
	}
	var v json.RawMessage
	if err := c.post("/"+strings.TrimPrefix(args[0], "/"), body, &v); err != nil {
		return err
	}
	return c.printJSON(v)
}
