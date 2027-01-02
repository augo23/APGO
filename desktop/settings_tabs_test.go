package main

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// Full VPN moved from the Settings form to the dashboard's main page. Saving
// the form must therefore leave the saved Full VPN choice alone; before, the
// form's (now absent) use_exit box would have read as "off" and silently
// turned Full VPN off on every Save.
func TestSettingsSaveKeepsFullVPNChoice(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	c := blankConfig()
	c.NetworkName = "home"
	c.PSK = "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	c.UseExit, c.ExitPeer, c.UsePublicExits = true, "9af9a5e5cf4a", true
	if err := saveConfig(c); err != nil {
		t.Fatal(err)
	}

	form := url.Values{"network_name": {"home"}, "psk": {c.PSK}, "friendly_name": {"mac"}, "dht": {"on"}}
	r := httptest.NewRequest("POST", "/settings", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if _, err := saveSettingsForm(r); err != nil {
		t.Fatal(err)
	}
	got := loadConfig()
	if !got.UseExit || got.ExitPeer != "9af9a5e5cf4a" || !got.UsePublicExits {
		t.Fatalf("Settings save changed Full VPN: use_exit=%v exit_peer=%q use_public=%v",
			got.UseExit, got.ExitPeer, got.UsePublicExits)
	}
	if got.FriendlyName != "mac" {
		t.Fatalf("form field not saved: %q", got.FriendlyName)
	}

	// Switching to a different network drops the old network's exit choice.
	form.Set("network_name", "work")
	r = httptest.NewRequest("POST", "/settings", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if _, err := saveSettingsForm(r); err != nil {
		t.Fatal(err)
	}
	if got := loadConfig(); got.UseExit || got.ExitPeer != "" {
		t.Fatalf("new network inherited Full VPN: use_exit=%v exit_peer=%q", got.UseExit, got.ExitPeer)
	}
}

func TestSettingsPageHasTabsAndNoFullVPN(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	page := settingsPage(blankConfig())
	for _, id := range []string{"tab-device", "tab-network", "tab-discovery", "tab-sharing", "tab-admin",
		"pane-device", "pane-network", "pane-discovery", "pane-sharing", "pane-admin"} {
		if !strings.Contains(page, `id="`+id+`"`) {
			t.Errorf("settings page is missing #%s", id)
		}
	}
	for _, gone := range []string{`name="use_exit"`, `name="exit_peer"`, `name="use_public_exits"`, "{{"} {
		if strings.Contains(page, gone) {
			t.Errorf("settings page still contains %s", gone)
		}
	}
}

// The tracker and rendezvous switches save as explicit choices, and a save
// that would leave no way to find the other devices is refused.
func TestSettingsDiscoverySwitches(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	c := blankConfig()
	c.NetworkName = "home"
	c.PSK = "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	if err := saveConfig(c); err != nil {
		t.Fatal(err)
	}
	post := func(form url.Values) error {
		r := httptest.NewRequest("POST", "/settings", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		_, err := saveSettingsForm(r)
		return err
	}
	base := func() url.Values {
		return url.Values{"network_name": {"home"}, "psk": {c.PSK}, "discovery_switches": {"1"}}
	}

	// Rendezvous only: trackers and DHT off, a server and credential set.
	f := base()
	f.Set("rendezvous_enabled", "on")
	f.Set("rendezvous", "https://rv.example.net")
	f.Set("rendezvous_user", "u")
	f.Set("rendezvous_pass", "p")
	oldProbe := probeRendezvousServer
	defer func() { probeRendezvousServer = oldProbe }()
	answer, asked := probeFail("Connection refused."), ""
	probeRendezvousServer = func(server, cred string) rendezvousProbeResult { asked = server + " " + cred; return answer }
	if err := post(f); err == nil || !strings.Contains(err.Error(), "Connection refused.") || asked != "https://rv.example.net u:p" {
		t.Fatalf("trackers went off although the server (%s) does not answer: %v", asked, err)
	}
	if got := loadConfig(); got.TrackersEnabled != nil && !*got.TrackersEnabled {
		t.Fatal("refused, but saved")
	}
	answer = probeOK("Working.", 0)
	if err := post(f); err != nil {
		t.Fatalf("rendezvous-only save refused: %v", err)
	}
	// Once it is so, other changes are saved without asking again.
	asked = ""
	if err := post(f); err != nil || asked != "" {
		t.Fatalf("asked %q again without a change: %v", asked, err)
	}
	got := loadConfig()
	if got.TrackersEnabled == nil || *got.TrackersEnabled || got.RendezvousEnabled == nil || !*got.RendezvousEnabled {
		t.Fatalf("switches not saved as explicit choices: trackers=%v rendezvous=%v", got.TrackersEnabled, got.RendezvousEnabled)
	}
	if got.DHT == nil || *got.DHT {
		t.Fatalf("dht should be saved off: %v", got.DHT)
	}

	// Everything off: refused, and nothing saved.
	f = base()
	f.Set("rendezvous", "https://rv.example.net")
	if err := post(f); err == nil {
		t.Fatal("save with trackers, DHT and rendezvous all off was accepted")
	}
	if got := loadConfig(); got.RendezvousEnabled == nil || !*got.RendezvousEnabled {
		t.Fatal("a refused save still changed the saved config")
	}

	// Rendezvous on but no server: also refused.
	f = base()
	f.Set("rendezvous_enabled", "on")
	if err := post(f); err == nil {
		t.Fatal("rendezvous-only save without a server address was accepted")
	}

	// Rendezvous off, DHT on: fine.
	f = base()
	f.Set("dht", "on")
	f.Set("rendezvous", "https://rv.example.net")
	if err := post(f); err != nil {
		t.Fatalf("DHT-only save refused: %v", err)
	}

	// A form without the marker (rendered by an older build) leaves the
	// switches alone instead of reading them as off.
	f = url.Values{"network_name": {"home"}, "psk": {c.PSK}, "dht": {"on"}}
	if err := post(f); err != nil {
		t.Fatal(err)
	}
	if got := loadConfig(); got.RendezvousEnabled == nil || *got.RendezvousEnabled {
		t.Fatalf("marker-less form changed the rendezvous switch: %v", got.RendezvousEnabled)
	}
}

func TestSettingsPageRendersDiscoverySwitches(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	c := blankConfig()
	page := settingsPage(c)
	for _, want := range []string{`name="trackers_enabled" id="trackers_enabled" checked`, `name="rendezvous_enabled" id="rendezvous_enabled" checked`, `name="discovery_switches"`} {
		if !strings.Contains(page, want) {
			t.Errorf("unset switches should render ticked (client default on); missing %s", want)
		}
	}
	off := false
	c.TrackersEnabled, c.RendezvousEnabled = &off, &off
	page = settingsPage(c)
	if strings.Contains(page, `id="trackers_enabled" checked`) || strings.Contains(page, `id="rendezvous_enabled" checked`) {
		t.Error("switches saved off still render ticked")
	}
}

func TestRendezvousAuthFromForm(t *testing.T) {
	for _, c := range []struct {
		kind, user, pass, token, want string
		bad                           bool
	}{
		{"basic", "alice", "pw:x", "", "alice:pw:x", false},
		{"basic", "", "", "leftover", "", false}, // the hidden token box is ignored
		{"basic", "alice", "", "", "", true},
		{"basic", "", "pw", "", "", true},
		{"basic", "a:b", "pw", "", "", true},
		{"token", "alice", "pw", "tok", "tok", false}, // the hidden basic boxes are ignored
		{"token", "", "", "", "", false},
		{"token", "", "", "a:b", "", true},
		{"", "tok", "", "", "tok", false}, // a form from before the selector
		{"", "alice", "pw", "", "alice:pw", false},
	} {
		got, err := rendezvousAuthFromForm(c.kind, c.user, c.pass, c.token)
		if (err != nil) != c.bad || got != c.want {
			t.Errorf("%+v: got %q err=%v", c, got, err)
		}
	}
}
