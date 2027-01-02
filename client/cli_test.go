package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// cliFake is a node that answers from a table and notes what it was sent.
type cliFake struct {
	get   map[string]string // path -> answer; without one, 404
	posts []string
	sock  string // of the last request
}

func (f *cliFake) ctl(sock, method, path string, body []byte) (int, []byte, error) {
	f.sock = sock
	if method == "POST" {
		f.posts = append(f.posts, path+" "+string(body))
	}
	a, ok := f.get[path]
	if !ok {
		return 404, []byte("404 page not found\n"), nil
	}
	return 200, []byte(a), nil
}

// run runs one command against the fake node, with in as standard input.
func (f *cliFake) run(in string, args ...string) (status int, out, errs string) {
	var o, e bytes.Buffer
	c := &cliRun{host: &cliHost{ctl: f.ctl, where: "fake.sock"}, in: bufio.NewReader(strings.NewReader(in)), out: &o, err: &e}
	status = c.main(args)
	return status, o.String(), e.String()
}

const (
	cliKeyA = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE="
	cliKeyB = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAI="
	cliKeyC = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM="
)

func newCLIFake() *cliFake {
	return &cliFake{get: map[string]string{
		"/api/info": `{"overlay_ip":"10.22.55.1","friendly_name":"me","public_key":"` + cliKeyC + `","device_code":"cccc-0000-0000-0000-0000",
			"admission_required":true,"self_approved":true,"data_path_verdict":"no data traffic yet","sessions":2}`,
		"/api/sessions": `[
			{"name":"laptop","overlay_ip":"10.22.55.20","pubkey":"` + cliKeyB + `","code":"bbbb-0000-0000-0000-0000","approved":true,"path":"lan"},
			{"name":"nas","overlay_ip":"10.22.55.3","pubkey":"` + cliKeyA + `","code":"aaaa-0000-0000-0000-0000","approved":true,"path":"relay","via":"10.22.55.20","exit":true}]`,
		"/api/revocations": `[]`,
		"/api/networks":    `[{"id":"main","network_name":"home","overlay_cidr":"10.22.55.0/24","main":true,"running":true},{"id":"g1","network_name":"guests","running":true,"control_socket":"/tmp/g1.sock"}]`,
	}}
}

func TestIsCLI(t *testing.T) {
	for _, c := range []struct {
		argv []string
		want bool
	}{
		{[]string{"/usr/bin/apgo"}, true},
		{[]string{"apgo", "status"}, true},
		{[]string{"/usr/bin/overlay-client"}, false},
		{[]string{"/usr/bin/overlay-client", "peers"}, true},
		{[]string{"/Applications/APGO.app/Contents/MacOS/APGO"}, false},
		{[]string{"/Applications/APGO.app/Contents/MacOS/APGO", "-psn_0_12345"}, false},
		{nil, false},
	} {
		if got := isCLI(c.argv); got != c.want {
			t.Errorf("isCLI(%q) = %v, want %v", c.argv, got, c.want)
		}
	}
}

func TestCLIExitStatus(t *testing.T) {
	f := newCLIFake()
	for _, c := range []struct {
		args []string
		want int
		say  string // in the output or the error
	}{
		{nil, 0, "This device"},
		{[]string{"status"}, 0, "home (10.22.55.0/24)"},
		{[]string{"nonsense"}, 2, "no command"},
		{[]string{"approve", "nas"}, 2, "the device that manages the network"},
		{[]string{"status", "--nonsense"}, 2, "not an option of status"},
		{[]string{"status", "extra"}, 2, "write it as"},
		{[]string{"peers", "--net"}, 2, "needs a value"},
		{[]string{"peers", "--net", "nowhere"}, 1, "not on a network called"},
		{[]string{"get", "/api/nothing"}, 1, "does not support that"},
	} {
		status, out, errs := f.run("", c.args...)
		if status != c.want || !strings.Contains(out+errs, c.say) {
			t.Errorf("apgo %v: status %d, want %d with %q; got %q %q", c.args, status, c.want, c.say, out, errs)
		}
	}
	// Every command explains itself, and no two share a name.
	seen := map[string]bool{}
	for _, cmd := range cliNodeCommands() {
		if status, out, _ := f.run("", "help", cmd.name); status != 0 || !strings.Contains(out, cmd.about) || seen[cmd.name] {
			t.Errorf("help %s: status %d, %q", cmd.name, status, out)
		}
		seen[cmd.name] = true
	}
	down := &cliRun{host: &cliHost{ctl: func(string, string, string, []byte) (int, []byte, error) { return 0, nil, io.EOF }, where: "x.sock", start: "Start it."},
		out: io.Discard, err: &bytes.Buffer{}}
	if status := down.main([]string{"status"}); status != 1 || !strings.Contains(down.err.(*bytes.Buffer).String(), "x.sock).\nStart it.") {
		t.Errorf("a node that is not running: %d %q", status, down.err)
	}
}

func TestCLINet(t *testing.T) {
	f := newCLIFake()
	if status, _, errs := f.run("", "peers", "--net", "Guests"); status != 0 || f.sock != "/tmp/g1.sock" {
		t.Fatalf("status %d, asked %q: %s", status, f.sock, errs)
	}
	if _, out, _ := f.run("", "status", "--net=guests"); !strings.Contains(out, "guests") || strings.Contains(out, "home") {
		t.Fatalf("the status is about the wrong network: %s", out)
	}
}

// A device names itself. Whatever it says must stay text, and must not make it
// pass for another device.
func TestCLIForeignNames(t *testing.T) {
	f := newCLIFake()
	f.get["/api/sessions"] = `[{"name":"nas","overlay_ip":"10.22.55.3","pubkey":"` + cliKeyA + `","code":"aaaa-1111","approved":true,"path":"lan"},
		{"claimed_name":"\u001b[2J\u001b]0;x\u0007evil\r\nnas","overlay_ip":"10.22.55.9","pubkey":"` + cliKeyB + `","code":"bbbb-2222"}]`
	_, out, _ := f.run("", "peers")
	if strings.ContainsAny(out, "\x1b\x07\r") || strings.Contains(out, "evil\n") || !strings.Contains(out, "evil") {
		t.Fatalf("control characters of a device reached the terminal: %q", out)
	}
	if !strings.Contains(out, "Waiting for approval") || !strings.Contains(out, "bbbb-2222") {
		t.Fatalf("no request to join: %s", out)
	}

	devs := []cliDevice{{Name: "nas", PubKey: "a", Code: "aaaa-1111", OverlayIP: "10.0.0.3"}, {ClaimedName: "nas", PubKey: "b", Code: "bbbb-2222", OverlayIP: "10.0.0.9"}}
	for q, want := range map[string]string{"NAS": "a", "10.0.0.9": "b", "BBBB2222": "b", "a": "a"} {
		if d, err := cliFind(devs, q); err != nil || d.PubKey != want {
			t.Errorf("%q is %q (%v), want %q", q, d.PubKey, err, want)
		}
	}
	devs[1].Name = "Nas"
	if _, err := cliFind(devs, "nas"); err == nil || !strings.Contains(err.Error(), "aaaa-1111") || !strings.Contains(err.Error(), "bbbb-2222") {
		t.Errorf("two devices with one name: %v", err)
	}
	if _, err := cliFind(devs, "other"); err != errCLINoDevice {
		t.Errorf("unknown device: %v", err)
	}
}

func TestCLILockedOutDeviceIsNotWaiting(t *testing.T) {
	f := newCLIFake()
	f.get["/api/sessions"] = `[{"claimed_name":"thief","overlay_ip":"10.22.55.9","pubkey":"` + cliKeyB + `","code":"bbbb-2222"}]`
	f.get["/api/revocations"] = `[{"pubkey":"` + cliKeyB + `","action":"revoke","signed":true}]`
	_, out, _ := f.run("", "peers")
	if strings.Contains(out, "Waiting") || !strings.Contains(out, "locked out") {
		t.Fatalf("got %q", out)
	}
	f.get["/api/revocations"] = `[{"pubkey":"` + cliKeyB + `","action":"restore","signed":true}]`
	if _, out, _ = f.run("", "peers"); !strings.Contains(out, "Waiting") {
		t.Fatalf("restored, but got %q", out)
	}
}

func TestCLIStatusShowsOnlyRealProblems(t *testing.T) {
	f := newCLIFake()
	for verdict, problem := range map[string]bool{
		"no data traffic yet":                      false,
		"data is reaching the OS tunnel normally":  false,
		"only CONTROL traffic is arriving — no pe": false,
		"OUR OWN SENDS ARE FAILING":                true,
	} {
		for _, approved := range []bool{true, false} {
			f.get["/api/info"] = fmt.Sprintf(`{"overlay_ip":"10.22.55.1","self_approved":%v,"admission_required":true,"admin_trusted":true,"data_path_verdict":%q}`, approved, verdict)
			_, out, _ := f.run("", "status")
			if strings.Contains(out, "\n! ") != (problem && approved) {
				t.Errorf("%q, approved %v: %s", verdict, approved, out)
			}
			if strings.Contains(out, "NO: approve it") == approved {
				t.Errorf("approved %v: %s", approved, out)
			}
		}
	}
}

func cliTestCode(t *testing.T) string {
	t.Helper()
	b, err := json.Marshal(joinPayload{Kind: "apgo-join", NetworkName: "home", PSK: generatePSK(), OverlayCIDR: "10.22.55.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	return encodeJoinCode(b)
}

func TestCLIJoin(t *testing.T) {
	old := cliPoll
	cliPoll = time.Millisecond
	defer func() { cliPoll = old }()
	code := cliTestCode(t)
	for name, in := range map[string]string{
		"one line":     code + "\n",
		"wrapped":      code[:40] + "\r\n" + code[40:70] + "\n" + code[70:] + "\n",
		"no line feed": code,
	} {
		f := newCLIFake()
		f.get["/api/info"], f.get["/api/setup"] = `{"needs_setup":true}`, `{"ok":true}`
		first := f.ctl
		var o, e bytes.Buffer
		c := &cliRun{host: &cliHost{ctl: func(sock, method, path string, body []byte) (int, []byte, error) {
			if method == "POST" { // the node takes the code and comes back on the network
				defer func() {
					f.get["/api/info"] = `{"overlay_ip":"10.22.55.7","device_code":"dddd-3333","zero_trust":true}`
				}()
			}
			return first(sock, method, path, body)
		}}, in: bufio.NewReader(strings.NewReader(in)), out: &o, err: &e}
		if status := c.main([]string{"join", "--name", "box"}); status != 0 {
			t.Fatalf("%s: status %d: %s", name, status, e.String())
		}
		if len(f.posts) != 1 || !strings.Contains(f.posts[0], code) || !strings.Contains(f.posts[0], `"friendly_name":"box"`) {
			t.Fatalf("%s: sent %q", name, f.posts)
		}
		if !strings.Contains(o.String(), "dddd-3333") || strings.Contains(o.String()+e.String(), code) {
			t.Fatalf("%s: output %q", name, o.String())
		}
	}

	f := newCLIFake() // on a network already
	if status, _, _ := f.run(code+"\n", "join"); status != 1 || len(f.posts) != 0 {
		t.Fatalf("joined over an existing network: %d %q", status, f.posts)
	}
	f.get["/api/info"] = `{"needs_setup":true}`
	for _, bad := range []string{"", "\n", "hello\n", code[:50] + "\n"} {
		if status, _, _ := f.run(bad, "join"); status != 1 || len(f.posts) != 0 {
			t.Fatalf("joined with %q: %d %q", bad, status, f.posts)
		}
	}
}

func TestCLIVPN(t *testing.T) {
	was := cliLinux
	defer func() { cliLinux = was }()
	cliLinux = false
	for _, c := range []struct {
		args   []string
		status int
		posts  string
	}{
		{[]string{"on"}, 0, `/api/use-exit {"exit_peer":"","use_exit":true}`},
		{[]string{"on", "nas"}, 0, `/api/use-exit {"exit_peer":"10.22.55.3","use_exit":true}`},
		{[]string{"on", "public"}, 0, `/api/use-public-exits {"use_public_exits":true}|/api/use-exit {"exit_peer":"public","use_exit":true}`},
		{[]string{"off"}, 0, `/api/use-exit {"use_exit":false}`}, // keeps the chosen exit
		{[]string{"on", "laptop"}, 1, ""},                        // no exit node
		{[]string{"on", "me"}, 1, ""},
		{[]string{"off", "nas"}, 2, ""},
		{[]string{"maybe"}, 2, ""},
	} {
		f := newCLIFake()
		f.get["/api/use-exit"], f.get["/api/use-public-exits"] = `{}`, `{}`
		status, _, errs := f.run("", append([]string{"vpn"}, c.args...)...)
		if got := strings.Join(f.posts, "|"); status != c.status || got != c.posts {
			t.Errorf("vpn %v: status %d, sent %q (%s)", c.args, status, got, errs)
		}
	}
}

// On Linux "vpn on" has to ask for the machine's routes too, and only there.
func TestCLIVPNOnLinux(t *testing.T) {
	was := cliLinux
	defer func() { cliLinux = was }()
	cliLinux = true
	for arg, want := range map[string]string{
		"on":  `/api/use-exit {"exit_peer":"","use_exit":true,"vpn_routes":true}`,
		"off": `/api/use-exit {"use_exit":false}`,
	} {
		f := newCLIFake()
		f.get["/api/use-exit"] = `{}`
		status, out, errs := f.run("", "vpn", arg)
		if got := strings.Join(f.posts, "|"); status != 0 || got != want {
			t.Errorf("vpn %s: status %d, sent %q (%s)", arg, status, got, errs)
		}
		if arg == "on" && !strings.Contains(out, "USE_EXIT=1, VPN_ROUTES=1") {
			t.Errorf("vpn on does not say how to keep it: %q", out)
		}
	}
}

// "vpn" must not promise more than the machine's routes keep.
func TestCLIVPNSaysWhereTrafficGoes(t *testing.T) {
	const nas = `"use_exit":true,"exit_pin":"nas","interface":"ovl0","current_exit":{"name":"nas","overlay_ip":"10.22.55.3"}`
	for info, want := range map[string]string{
		`"use_exit":false`:                                             "Off: internet traffic uses this device's own connection.",
		nas + `,"internet_uses_tunnel":true`:                           "On: internet traffic goes through nas (10.22.55.3).",
		nas + `,"internet_uses_tunnel":false`:                          "On, but internet traffic goes out directly. nas (10.22.55.3) is ready, but gets only what this machine routes into ovl0.",
		`"use_exit":true,"exit_pin":"nas","internet_uses_tunnel":true`: "On: internet traffic goes through nas, which cannot be reached now; until then it is held back.",
		`"use_exit":true`:                                              "On: internet traffic goes through the fastest exit node, which cannot be reached now; until then it goes out directly.",
	} {
		f := newCLIFake()
		f.get["/api/info"] = `{"overlay_ip":"10.22.55.1",` + info + `}`
		f.get["/api/networks"] = `[{"network_name":"home","main":true,"running":true}]`
		if status, out, errs := f.run("", "vpn"); status != 0 || strings.TrimSpace(out) != want {
			t.Errorf("%s: status %d, said %q (%s)", info, status, out, errs)
		}
	}
}

// Changing one discovery setting must not change the others.
func TestCLIDiscoveryKeepsTheRest(t *testing.T) {
	f := newCLIFake()
	f.get["/api/discovery"] = `{"discovery":{"dht_on":true,"trackers_on":false},"relay_client":{"enabled":true},
		"public_relay":{"enabled":true,"bandwidth":{"up_limit_bytes_per_sec":2500000,"quota_bytes":200000000000}},"dht":{"nodes":5}}`
	if status, _, errs := f.run("", "discovery", "trackers=on"); status != 0 {
		t.Fatal(errs)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(strings.TrimPrefix(f.posts[0], "/api/discovery ")), &got); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"dht": true, "trackers_on": true, "use_public_relays": true, "public_relay": true, "up_limit": "2500000B", "down_limit": "", "quota": "200000000000B"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("sent %v, want %v", got, want)
	}
	if up := parseRate("2500000B"); up != 2500000 {
		t.Fatalf("the limit was changed on the way: %v", up)
	}
}

func TestCLIConfirmAndSecrets(t *testing.T) {
	f := newCLIFake()
	f.get["/api/network-remove"] = `{}`
	if status, _, errs := f.run("y\n", "network", "remove", "guests"); status != 2 || !strings.Contains(errs, "--yes") || len(f.posts) != 0 {
		t.Fatalf("a script removed a network without --yes: %d %q", status, errs)
	}
	if status, _, _ := f.run("", "network", "remove", "guests", "-y"); status != 0 || len(f.posts) != 1 {
		t.Fatalf("--yes: %d %q", status, f.posts)
	}
	c := &cliRun{in: bufio.NewReader(strings.NewReader("first\r\nsecond\n"))}
	for _, want := range []string{"first", "second"} {
		if got, err := c.newSecret("Password"); err != nil || got != want {
			t.Fatalf("got %q (%v), want %q", got, err, want)
		}
	}
	if _, err := c.secret("Password"); err == nil {
		t.Fatal("no error without a password")
	}
}

func TestCLITail(t *testing.T) {
	long := strings.Repeat("0123456789012345678901234567890123456789\n", 5000) // several reads
	for _, c := range []struct {
		text string
		n    int
		want string
	}{
		{"a\nb\nc\n", 2, "b\nc\n"},
		{"a\nb\nc", 2, "b\nc"},
		{"a\n", 5, "a\n"},
		{"", 5, ""},
		{"a\nb\n", 0, ""},
		{long + "end\n", 1, "end\n"},
		{long, 4999, long[41:]},
	} {
		r, w := strings.NewReader(c.text), &bytes.Buffer{}
		if err := cliTail(r, w, c.n); err != nil || w.String() != c.want {
			t.Errorf("last %d of %d bytes: %d bytes, want %d (%v)", c.n, len(c.text), w.Len(), len(c.want), err)
		}
		if r.Len() != 0 {
			t.Errorf("the file is not at its end; following it would repeat lines")
		}
	}
	p := filepath.Join(t.TempDir(), "log")
	if err := os.WriteFile(p, []byte("one\ntwo\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var o bytes.Buffer
	c := &cliRun{host: &cliHost{logFile: p}, out: &o, err: io.Discard}
	if status := c.main([]string{"log", "1"}); status != 0 || o.String() != "two\n" {
		t.Errorf("log 1: %d %q", status, o.String())
	}
}

func TestCLIRates(t *testing.T) {
	for n, want := range map[int64]string{0: "unlimited", 2_500_000: "20mbit", 187_500: "1.5mbit"} {
		if got := cliRate(n); got != want {
			t.Errorf("cliRate(%d) = %q, want %q", n, got, want)
		}
	}
	for n, want := range map[int64]string{0: "0 B", 1500: "1.5 KB", 200_000_000_000: "200 GB", 3e12: "3 TB"} {
		if got := cliBytes(n); got != want {
			t.Errorf("cliBytes(%d) = %q, want %q", n, got, want)
		}
	}
}
