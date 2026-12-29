package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func cliDesktopRun(in string, args ...string) (int, string) {
	var o bytes.Buffer
	c := &cliRun{host: desktopCLI(), in: bufio.NewReader(strings.NewReader(in)), out: &o, err: &o}
	defer func() { cliMode = false }()
	return c.main(args), o.String()
}

// The command line saves settings through the Settings page. Whatever the page
// has must survive that, or changing one setting would reset another.
func TestSettingsFormRoundTrip(t *testing.T) {
	joinTestHome(t)
	yes, no := true, false
	c := mConfig{NetworkName: "home", PSK: "base64:eA==", FriendlyName: "laptop", OverlayCIDR: "10.50.0.0/16", UDPListenPort: 7001,
		Cipher: "aesgcm", PostQuantum: true, PQAuth: &yes, IPv6: true, ExitNode: true, PublicExit: true, PublicExitUpLimit: "20mbit",
		PublicExitDownLimit: "30mbit", PublicExitQuota: "200GB", PublicExitMaxClients: 7, PublicExitPerClientLimit: "2mbit",
		UsePublicExits: true, UseExit: true, ExitPeer: "10.50.0.9", DHT: &yes, UseRelays: &yes, PublicRelay: true,
		RendezvousServers: []string{"https://a.example.com", "https://b.example.com"}, RendezvousAuth: "alice:pa:ss",
		TrackersEnabled: &no, RendezvousEnabled: &yes, AdminKeyFP: testJoinFP, ZeroTrust: true}
	c.Tun.AddressCIDR = "10.50.3.4/16"
	other := mConfig{NetworkName: "home", PSK: "base64:eA==", OverlayCIDR: "10.22.55.0/24", RendezvousAuth: "a-token", DHT: &no, UseRelays: &no,
		TrackersEnabled: &yes, RendezvousEnabled: &no}
	for _, want := range []mConfig{c, other} {
		if err := saveConfig(want); err != nil {
			t.Fatal(err)
		}
		want = loadConfig() // with the defaults
		if _, err := saveSettings(settingsForm(want)); err != nil {
			t.Fatal(err)
		}
		got := loadConfig()
		applyDefaults(&want)
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("saving unchanged settings changed them:\n got %+v\nwant %+v", got, want)
		}
	}
}

func TestCLIConfig(t *testing.T) {
	joinTestHome(t)
	if status, out := cliDesktopRun("", "config"); status != 1 || !strings.Contains(out, "apgo join") {
		t.Fatalf("without a network: %d %q", status, out)
	}
	if err := saveConfig(mConfig{NetworkName: "home", PSK: "base64:c2VjcmV0", OverlayCIDR: "10.50.0.0/24", RendezvousAuth: "alice:hunter2"}); err != nil {
		t.Fatal(err)
	}
	if status, out := cliDesktopRun("", "config", "name=box", "port=7001", "dht=on", "address=10.50.0.9"); status != 0 {
		t.Fatalf("%d %q", status, out)
	}
	c := loadConfig()
	if c.FriendlyName != "box" || c.UDPListenPort != 7001 || c.DHT == nil || !*c.DHT || !strings.HasPrefix(c.Tun.AddressCIDR, "10.50.0.9") || c.PSK != "base64:c2VjcmV0" {
		t.Fatalf("saved %+v", c)
	}
	status, out := cliDesktopRun("", "config")
	if status != 0 || !strings.Contains(out, "name=box\n") || !strings.Contains(out, "dht=on\n") {
		t.Fatalf("%d %q", status, out)
	}
	if strings.Contains(out, "c2VjcmV0") || strings.Contains(out, "hunter2") {
		t.Fatalf("the settings show a secret: %q", out)
	}
	for _, bad := range []string{"port=70000", "port=x", "cidr=x", "dht=perhaps", "psk=base64:eA==", "nonsense=1", "name"} {
		if status, out := cliDesktopRun("", "config", bad); status != 2 {
			t.Errorf("config %s: %d %q", bad, status, out)
		}
	}
	if after := loadConfig(); !reflect.DeepEqual(after, c) {
		t.Fatalf("a refused setting changed something: %+v", after)
	}
}

func TestCLINewNetworkKeepsTheOldOne(t *testing.T) {
	joinTestHome(t)
	if err := saveConfig(mConfig{NetworkName: "old", PSK: "base64:b2xk", FriendlyName: "laptop", ExitNode: true, UseExit: true, ExitPeer: "10.1.1.1", RendezvousAuth: "old:secret"}); err != nil {
		t.Fatal(err)
	}
	if err := cliSaveNew(cliNewNetwork{Name: "new", Password: "long-enough-password", CIDR: "10.60.0.0/24"}); err != nil {
		t.Fatal(err)
	}
	c := loadConfig()
	if c.NetworkName != "new" || !c.ZeroTrust || c.AdminKeyFP == "" || c.OverlayCIDR != "10.60.0.0/24" || c.FriendlyName != "laptop" {
		t.Fatalf("saved %+v", c)
	}
	if c.PSK == "base64:b2xk" || c.ExitNode || c.UseExit || c.ExitPeer != "" || c.RendezvousAuth != "" {
		t.Fatalf("the new network took something over from the old one: %+v", c)
	}
	if status, out := cliDesktopRun("", "profiles"); status != 0 || out != "new   (in use)\nold\n" {
		t.Fatalf("profiles: %d %q", status, out)
	}

	payload, _ := json.Marshal(joinPayload{Kind: "apgo-join", NetworkName: "third", PSK: "base64:eA==", OverlayCIDR: "10.70.0.0/24", AdminKeyFP: testJoinFP, ZeroTrust: true})
	run := &cliRun{host: &cliHost{}, in: bufio.NewReader(strings.NewReader("")), flags: map[string]string{}}
	if err := cliSaveJoin(run, encodeJoinCode(payload)); err == nil || loadConfig().NetworkName != "new" {
		t.Fatal("switched networks without asking")
	}
	run.flags = map[string]string{"yes": "1", "name": "box"}
	if err := cliSaveJoin(run, encodeJoinCode(payload)); err != nil {
		t.Fatal(err)
	}
	if c = loadConfig(); c.NetworkName != "third" || !c.ZeroTrust || c.AdminKeyFP != testJoinFP || c.FriendlyName != "box" || c.OverlayCIDR != "10.70.0.0/24" {
		t.Fatalf("saved %+v", c)
	}
	if status, _ := cliDesktopRun("", "profiles", "forget", "third", "-y"); status != 1 {
		t.Fatal("forgot the network that is in use")
	}
	if status, _ := cliDesktopRun("", "profiles", "forget", "old", "-y"); status != 0 {
		t.Fatal("cannot forget a network")
	}
	if status, out := cliDesktopRun("", "profiles"); status != 0 || out != "new\nthird   (in use)\n" {
		t.Fatalf("profiles: %d %q", status, out)
	}
}

func TestCLIDesktopHelp(t *testing.T) {
	status, out := cliDesktopRun("", "help")
	for _, want := range []string{"connect", "autostart", "approve", "For scripts"} {
		if status != 0 || !strings.Contains(out, want) {
			t.Errorf("the help lacks %q: %d", want, status)
		}
	}
}
