package main

// cliglue.go is what the `apgo` command line (cli.go, clipanel.go) needs to know
// about the desktop app. The app's own program runs a command when it is started
// with arguments, or as apgo. It works with or without the app's menu open: both
// use the same settings in ~/.apgo and the same running client.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

// cliMode: there is no menu, no dialog and no window; messages go to the
// terminal.
var cliMode bool

// cliSaid prints a message that the app would show as a notification.
func cliSaid(msg string) bool {
	if cliMode {
		fmt.Fprintln(os.Stderr, cliSafe(msg))
	}
	return cliMode
}

func desktopCLI() *cliHost {
	cliMode = true
	mux := panelMux()
	return &cliHost{
		ctl: func(sock, method, path string, body []byte) (int, []byte, error) {
			if sock == "" {
				return ctlDo(method, path, body)
			}
			return ctlDoOn(sock, method, path, body)
		},
		panel: cliPanel(mux, func(r *http.Request) {
			r.AddCookie(&http.Cookie{Name: "sid", Value: newAdminSession()})
		}),
		where:    controlSocket(),
		start:    "Start it with: apgo connect",
		logFile:  logPath(),
		commands: append(append(cliPanelCommands(), cliDesktopCommands()...), cliOSCommands()...),
		finish:   background.Wait,
		join:     cliDesktopJoin,
		vpn:      cliDesktopVPN,
		exitNode: cliDesktopExitNode,
		trust: func(c *cliRun, fp string) error {
			c.sayf("%s", trustOfferedKey(fp))
			return nil
		},
	}
}

func cliDesktopCommands() []cliCommand {
	return []cliCommand{
		{"This computer", "connect", "", "start APGO on this computer", "", "", cliConnect},
		{"This computer", "disconnect", "", "stop it", "", "", cliDisconnect},
		{"This computer", "config", "[NAME=VALUE...]", "this computer's settings: show or change", "", `
  name=            how this computer is called on the network
  address=         a fixed address, empty for the automatic one
  port=            the UDP port, empty for an automatic one
  cidr=            the addresses of the network; the same on every device
  ipv6=on|off      dht=on|off      trackers=on|off
  rendezvous=URL   rendezvous_on=on|off
  use_public_relays=on|off         public_relay=on|off
  public_exit=on|off               public_exit_up=20mbit  public_exit_down=20mbit
  public_exit_quota=200GB          public_exit_max_clients=16
They apply when you connect next.`, cliConfig},
		{"This computer", "autostart", "[login|boot on|off]", "connect when you log in, or when the computer starts", "", "", cliAutostart},
		{"This computer", "profiles", "[use NAME|forget NAME]", "networks this computer can switch between", "yes", "", cliProfiles},
	}
}

// cliNoNetwork is the answer when the settings name no network.
func cliNoNetwork(c *cliRun) error {
	if settingsLocked() { // loadConfig has said what to do
		return errors.New("the settings cannot be read, so nothing was done")
	}
	return errors.New(c.noNetwork())
}

func cliConnect(c *cliRun, args []string) error {
	if err := cliWant(args, 0, 0, "connect"); err != nil {
		return err
	}
	if !canConnect() {
		return cliNoNetwork(c)
	}
	doConnect() // says what happened
	if i, ok := fetchInfo(); !ok || i["needs_setup"] == true {
		return errors.New("not connected. See: apgo log")
	}
	return nil
}

func cliDisconnect(c *cliRun, args []string) error {
	if err := cliWant(args, 0, 0, "disconnect"); err != nil {
		return err
	}
	if _, ok := fetchInfo(); !ok && !clientLocked.Load() {
		c.sayf("Not connected.")
		return nil
	}
	doDisconnect()
	if _, ok := fetchInfo(); ok {
		return errors.New("APGO is still running")
	}
	c.sayf("Disconnected.")
	return nil
}

// settingsForm is the Settings page filled in with c, as a browser would send
// it, so that the command line saves settings exactly the way the page does.
func settingsForm(c mConfig) url.Values {
	f := url.Values{}
	on := func(k string, v bool) {
		if v {
			f.Set(k, "on")
		}
	}
	unlessFalse := func(p *bool) bool { return p == nil || *p }
	f.Set("network_name", c.NetworkName)
	f.Set("psk", c.PSK)
	f.Set("friendly_name", c.FriendlyName)
	f.Set("overlay_cidr", c.OverlayCIDR)
	f.Set("last_octet", c.Tun.AddressCIDR)
	f.Set("admin_key_fp", c.AdminKeyFP)
	on("ipv6", c.IPv6)
	if c.UDPListenPort > 0 {
		f.Set("port", strconv.Itoa(c.UDPListenPort))
	}
	exitOn := c.ExitNode
	if v, ok := runningExitNode(); ok {
		exitOn = v
	}
	on("exit_node", exitOn)
	f.Set("exit_node_was", cliOnOff(exitOn))
	pxOn := c.PublicExit
	if st, ok := runningPublicExit(); ok {
		pxOn = pxOn || st.Enabled
	}
	on("public_exit", pxOn)
	f.Set("public_exit_was", cliOnOff(pxOn))
	f.Set("public_exit_up", c.PublicExitUpLimit)
	f.Set("public_exit_down", c.PublicExitDownLimit)
	f.Set("public_exit_quota", c.PublicExitQuota)
	f.Set("public_exit_per_client", c.PublicExitPerClientLimit)
	if c.PublicExitMaxClients > 0 {
		f.Set("public_exit_max_clients", strconv.Itoa(c.PublicExitMaxClients))
	}
	on("dht", c.DHT != nil && *c.DHT)
	on("use_public_relays", c.UseRelays != nil && *c.UseRelays)
	on("public_relay", c.PublicRelay)
	f.Set("discovery_switches", "1")
	on("trackers_enabled", unlessFalse(c.TrackersEnabled))
	on("rendezvous_enabled", unlessFalse(c.RendezvousEnabled))
	f.Set("rendezvous", strings.Join(c.RendezvousServers, ","))
	f.Set("rendezvous_kind", "token")
	if u, p, ok := strings.Cut(c.RendezvousAuth, ":"); ok {
		f.Set("rendezvous_kind", "basic")
		f.Set("rendezvous_user", u)
		f.Set("rendezvous_pass", p)
	} else {
		f.Set("rendezvous_token", c.RendezvousAuth)
	}
	return f
}

func saveSettings(f url.Values) (string, error) {
	return saveSettingsForm(&http.Request{Method: http.MethodPost, Form: f, PostForm: f})
}

// newNetworkForm is the page for a network this computer is not on yet. The one
// it is on now stays as a profile.
func newNetworkForm(name string) url.Values {
	c := blankConfig()
	if c.FriendlyName = name; name == "" {
		c.FriendlyName = loadConfig().FriendlyName
	}
	f := settingsForm(c)
	f.Del("exit_node") // that is about the network the client runs now
	f.Set("exit_node_was", "off")
	return f
}

func cliDesktopJoin(c *cliRun, code string) error {
	if err := cliSaveJoin(c, code); err != nil {
		return err
	}
	if err := cliReconnect(c); err != nil {
		return err
	}
	return c.joined()
}

func cliSaveJoin(c *cliRun, code string) error {
	jp, err := parseJoinCode(code)
	if err != nil {
		return err
	}
	cur := loadConfig()
	f := newNetworkForm(c.flags["name"])
	switch {
	case cur.NetworkName == jp.NetworkName: // the code can bring a new key
		if f = settingsForm(cur); c.flags["name"] != "" {
			f.Set("friendly_name", c.flags["name"])
		}
	case cur.NetworkName != "":
		if err := c.confirm(fmt.Sprintf("This computer is on %q. Switch it to %q? (To go back: apgo profiles)", cur.NetworkName, jp.NetworkName)); err != nil {
			return err
		}
		_, _ = registerCurrentProfile()
	}
	f.Set("net_action", "join")
	f.Set("join_code", code)
	_, err = saveSettings(f)
	return err
}

func cliReconnect(c *cliRun) error {
	if _, ok := fetchInfo(); ok {
		doDisconnect()
		time.Sleep(time.Second)
	}
	return cliConnect(c, nil)
}

func cliCanCreate(c *cliRun) error {
	if cur := loadConfig().NetworkName; cur != "" {
		return c.confirm(fmt.Sprintf("This computer is on %q. Switch it to a new network? (To go back: apgo profiles)", cur))
	}
	return nil
}

func cliCreateNetwork(c *cliRun, n cliNewNetwork) error {
	if err := cliSaveNew(n); err != nil {
		return err
	}
	return cliReconnect(c)
}

func cliSaveNew(n cliNewNetwork) error {
	if loadConfig().NetworkName != "" {
		_, _ = registerCurrentProfile()
	}
	f := newNetworkForm(n.DeviceName)
	f.Set("net_action", "create")
	f.Set("new_network_name", n.Name)
	f.Set("new_admin_password", n.Password)
	f.Set("new_admin_password_confirm", n.Password)
	if n.CIDR != "" {
		f.Set("overlay_cidr", n.CIDR)
	}
	_, err := saveSettings(f)
	return err
}

// cliDesktopVPN is the Full VPN panel: it saves the choice, and applies it at
// once if the client runs.
func cliDesktopVPN(c *cliRun, on *bool, exit *string, public *bool) error {
	b, _ := json.Marshal(map[string]any{"use_exit": on, "exit_peer": exit, "use_public_exits": public})
	code, resp, err := c.host.panel(http.MethodPost, "/api/full-vpn", b)
	var r cliObj
	if err := cliAnswer(code, resp, err, &r); err != nil {
		return err
	}
	if n := r.str("note"); n != "" {
		c.sayf("%s", cliSafe(n))
	} else {
		c.sayf("Full VPN: %s.", cliOnOff(*on))
	}
	return nil
}

func cliDesktopExitNode(c *cliRun, on bool) error {
	cfg := loadConfig()
	if cfg.NetworkName == "" {
		return cliNoNetwork(c)
	}
	f := settingsForm(cfg)
	f.Set("exit_node", cliOnOff(on))
	if _, running := runningExitNode(); running && canSignAdmin() && passwordNeeded(false) {
		pw, err := c.secret("Network admin password")
		if err != nil {
			return err
		}
		f.Set("exit_admin_password", pw)
	}
	note, err := saveSettings(f)
	if err != nil {
		return err
	}
	if note == "" {
		note = "Exit node: " + cliOnOff(on) + "."
	}
	c.sayf("%s", cliSafe(note))
	return nil
}

// cliConfigNames maps a setting to its field on the Settings page. The value
// says whether it is a switch.
var cliConfigNames = map[string]struct {
	field string
	onOff bool
}{
	"name": {"friendly_name", false}, "address": {"last_octet", false}, "port": {"port", false}, "cidr": {"overlay_cidr", false},
	"ipv6": {"ipv6", true}, "dht": {"dht", true}, "trackers": {"trackers_enabled", true},
	"rendezvous": {"rendezvous", false}, "rendezvous_on": {"rendezvous_enabled", true},
	"use_public_relays": {"use_public_relays", true}, "public_relay": {"public_relay", true},
	"public_exit": {"public_exit", true}, "public_exit_up": {"public_exit_up", false}, "public_exit_down": {"public_exit_down", false},
	"public_exit_quota": {"public_exit_quota", false}, "public_exit_max_clients": {"public_exit_max_clients", false},
}

func cliConfig(c *cliRun, args []string) error {
	cfg := loadConfig()
	if cfg.NetworkName == "" {
		return cliNoNetwork(c)
	}
	f := settingsForm(cfg)
	if len(args) == 0 {
		c.sayf("network=%s", cliSafe(cfg.NetworkName))
		names := make([]string, 0, len(cliConfigNames))
		for n := range cliConfigNames {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			v := f.Get(cliConfigNames[n].field)
			if cliConfigNames[n].onOff {
				v = cliOnOff(v == "on")
			}
			if v != "" {
				c.sayf("%s=%s", n, cliSafe(v))
			}
		}
		return nil
	}
	set, err := cliSettings(args)
	if err != nil {
		return err
	}
	for k, v := range set {
		n, ok := cliConfigNames[k]
		if !ok {
			return cliUsage(fmt.Sprintf("there is no setting %q. All of them: apgo help config", k))
		}
		if n.onOff {
			on, err := cliSwitch(v)
			if err != nil {
				return err
			}
			v = cliOnOff(on)
		}
		if k == "port" && v != "" { // the page treats a bad port as "automatic"
			if p, err := strconv.Atoi(v); err != nil || p < 1 || p > 65535 {
				return cliUsage("port must be a number from 1 to 65535, or empty")
			}
		}
		if k == "cidr" {
			if err := cliCheckCIDR(v); err != nil {
				return err
			}
		}
		f.Set(n.field, v)
	}
	note, err := saveSettings(f)
	if err != nil {
		return err
	}
	c.sayf("Saved.")
	if note != "" {
		c.sayf("%s", cliSafe(note))
	}
	if _, ok := fetchInfo(); ok {
		c.sayf("To apply everything now: apgo disconnect, then apgo connect")
	}
	return nil
}

func cliAutostart(c *cliRun, args []string) error {
	if len(args) == 0 {
		c.sayf("login=%s\nboot=%s", cliOnOff(loginStartEnabled()), cliOnOff(bootStartEnabled()))
		return nil
	}
	if err := cliWant(args, 2, 2, "autostart login|boot on|off"); err != nil {
		return err
	}
	on, err := cliSwitch(args[1])
	if err != nil {
		return err
	}
	switch args[0] {
	case "login":
		if err = setLoginStart(on); err == nil {
			c.sayf("Connect when you log in: %s", cliOnOff(on))
		}
	case "boot":
		if on && !canConnect() {
			return cliNoNetwork(c)
		}
		if err = setBootStart(on); err == nil {
			c.sayf("Connect when the computer starts, before anyone logs in: %s", cliOnOff(on))
		}
	default:
		err = cliUsage("write it as: apgo autostart login|boot on|off")
	}
	return err
}

func cliProfiles(c *cliRun, args []string) error {
	cur, all := loadConfig().NetworkName, listProfiles()
	if len(args) == 0 {
		if len(all) == 0 && cur == "" {
			return cliNoNetwork(c)
		}
		for _, n := range all {
			note := ""
			if n == cur {
				note = "   (in use)"
			}
			c.sayf("%s%s", cliSafe(n), note)
		}
		return nil
	}
	if err := cliWant(args, 2, 2, "profiles use NAME   or   apgo profiles forget NAME"); err != nil {
		return err
	}
	name := ""
	for _, n := range all {
		if strings.EqualFold(n, args[1]) {
			name = n
		}
	}
	if name == "" {
		return fmt.Errorf("there is no saved network %q. See: apgo profiles", args[1])
	}
	switch args[0] {
	case "use":
		if name == cur {
			c.sayf("%q is in use already.", cliSafe(name))
			return nil
		}
		_, running := fetchInfo()
		switchToProfile(name) // connects again if it was connected
		if loadConfig().NetworkName != name {
			return errors.New("the network was not switched")
		}
		if !running {
			c.sayf("Connect with: apgo connect")
		}
		return nil
	case "forget":
		if name == cur {
			return errors.New("that network is in use; switch to another one first")
		}
		if err := c.confirm(fmt.Sprintf("Forget the network %q and its key on this computer?", name)); err != nil {
			return err
		}
		if err := os.Remove(profileFile(name)); err != nil {
			return err
		}
		c.sayf("Forgot %q.", cliSafe(name))
		return nil
	}
	return cliUsage("write it as: apgo profiles use NAME   or   apgo profiles forget NAME")
}
