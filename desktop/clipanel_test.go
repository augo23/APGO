package main

import (
	"bufio"
	"bytes"
	"regexp"
	"strings"
	"testing"
)

// A node without a dashboard names these commands when somebody tries one, so its
// list has to be the real one.
func TestCLIPanelOnlyListsEveryCommand(t *testing.T) {
	have := map[string]bool{}
	for _, cmd := range cliPanelCommands() {
		have[cmd.name] = true
	}
	for _, n := range cliPanelOnly {
		if !have[n] {
			t.Errorf("cliPanelOnly has %q, which is no command", n)
		}
		delete(have, n)
	}
	for n := range have {
		t.Errorf("cliPanelOnly lacks %q", n)
	}
	for _, cmd := range cliNodeCommands() {
		for _, p := range cliPanelCommands() {
			if cmd.name == p.name {
				t.Errorf("two commands are called %q", p.name)
			}
		}
	}
}

func TestCLISetHelpNamesEverySetting(t *testing.T) {
	short := strings.NewReplacer("(relay_up= relay_down= relay_quota=)", "relay_up= relay_down= relay_quota=",
		"(public_exit_up= _down= _quota= _max_clients=)", "public_exit_up= public_exit_down= public_exit_quota= public_exit_max_clients=")
	named := map[string]bool{}
	_, list, _ := strings.Cut(short.Replace(cliSetHelp), "\n\n") // after the examples
	for _, m := range regexp.MustCompile(`([a-z0-9_]+)=`).FindAllStringSubmatch(list, -1) {
		named[m[1]] = true
		if cliSetKinds[m[1]] == "" {
			t.Errorf("the help names %q, which cannot be set", m[1])
		}
	}
	for k := range cliSetKinds {
		if !named[k] {
			t.Errorf("the help does not name %q", k)
		}
	}
}

func cliPanelRun(in string, answers map[string]string, args ...string) (status int, out string, sent []string) {
	node := func(_, method, path string, body []byte) (int, []byte, error) {
		if method == "POST" {
			sent = append(sent, path+" "+string(body))
		}
		if a, ok := answers[path]; ok {
			return 200, []byte(a), nil
		}
		return 404, nil, nil
	}
	var o bytes.Buffer
	c := &cliRun{host: &cliHost{ctl: node, panel: func(method, path string, body []byte) (int, []byte, error) { return node("", method, path, body) },
		commands: cliPanelCommands()}, in: bufio.NewReader(strings.NewReader(in)), out: &o, err: &o}
	status = c.main(args)
	return status, o.String(), sent
}

// Without the admin key nothing may be signed, and a locked-out device must not
// come back with everyone who waits.
func TestCLIApproveLimits(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	const thief, new = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAI="
	answers := map[string]string{
		"/api/info":        `{"overlay_ip":"10.22.55.1","public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAM="}`,
		"/api/revocations": `[{"pubkey":"` + thief + `","action":"revoke","signed":true,"name":"thief"}]`,
		"/api/sessions":    `[{"claimed_name":"thief","overlay_ip":"10.22.55.9","pubkey":"` + thief + `","code":"aaaa"}]`,
	}
	if status, out, sent := cliPanelRun("", answers, "approve", "--all", "--yes"); status != 0 || !strings.Contains(out, "No device is waiting") || len(sent) != 0 {
		t.Fatalf("approve --all with only a locked-out device: %d %q %q", status, out, sent)
	}
	if status, out, sent := cliPanelRun("", answers, "approve", "10.22.55.9", "--yes"); status != 1 || !strings.Contains(out, "apgo restore") || len(sent) != 0 {
		t.Fatalf("approved a locked-out device: %d %q %q", status, out, sent)
	}
	answers["/api/sessions"] = `[{"claimed_name":"new","overlay_ip":"10.22.55.8","pubkey":"` + new + `","code":"bbbb"}]`
	if status, out, sent := cliPanelRun("password\n", answers, "approve", "new", "--yes"); status != 1 || !strings.Contains(out, "holds no admin key") || len(sent) != 0 {
		t.Fatalf("approved without an admin key: %d %q %q", status, out, sent)
	}
	if status, _, sent := cliPanelRun("", answers, "approve"); status != 2 || len(sent) != 0 {
		t.Fatalf("approve without a device: %d %q", status, sent)
	}
}

func TestCLICreateChecksFirst(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	for _, c := range []struct {
		in   string
		args []string
	}{
		{"short\n", []string{"create", "home"}},
		{"", []string{"create", "home"}},
		{"long-enough-password\n", []string{"create", "home", "--cidr", "nonsense"}},
		{"long-enough-password\n", []string{"create"}},
	} {
		if status, out, sent := cliPanelRun(c.in, map[string]string{"/api/info": `{"needs_setup":true}`}, c.args...); status == 0 || len(sent) != 0 {
			t.Errorf("%v: %d %q %q", c.args, status, out, sent)
		}
	}
}
