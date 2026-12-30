package main

// Linux platform layer: the password question through polkit (sudo in a
// terminal), and notifications through D-Bus.

import (
	"bytes"
	"errors"
	"fmt"
	"html"
	"log"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
)

func doConnect() {
	// One at a time, and a second click is dropped instead of asking twice.
	if !opMu.TryLock() {
		return
	}
	defer opMu.Unlock()

	step := []string{"connect"}
	if !onlyClientHasKey() { // else it can read its settings, and this app learns the key again from it
		c := loadConfig()
		if c.NetworkName == "" || c.PSK == "" {
			notify("Set the network name and PSK in Settings first.")
			doSettings()
			return
		}
		applyDefaults(&c)
		_ = saveConfig(c)
		step = append(step, "--admin-key="+c.AdminPublicKey)
	}

	info, up := fetchInfo()
	if clientLocked.Load() {
		notify(lockedHelp())
		doSettings()
		return
	}
	if up && info["needs_setup"] != true {
		refreshStatus()
		notify("Already connected.")
		return
	}
	// One that waits for its settings notices them by itself.
	if up && connected(5*time.Second) {
		return
	}
	if err := asRoot(step...); err != nil {
		notify("Connect failed: " + err.Error())
		return
	}
	if !connected(10 * time.Second) {
		refreshStatus()
		notify("Client didn't come up — " + controlSocketDiagnosis() + " | log says: " + lastClientError())
	}
}

// connected waits until the client runs with its settings, and says so.
func connected(wait time.Duration) bool {
	for end := time.Now().Add(wait); time.Now().Before(end); time.Sleep(500 * time.Millisecond) {
		if info, ok := fetchInfo(); ok && info["needs_setup"] != true {
			refreshStatus()
			notify("Connected.")
			return true
		}
	}
	return false
}

func doDisconnect() {
	opMu.Lock()
	defer opMu.Unlock()
	if err := asRoot("disconnect"); err != nil {
		notify("Disconnect failed: " + err.Error())
		return
	}
	for i := 0; i < 20; i++ {
		if _, ok := fetchInfo(); !ok {
			refreshStatus()
			return
		}
		time.Sleep(250 * time.Millisecond)
	}
	refreshStatus()
	notify("The overlay client is still running after Disconnect. Something else started it: is APGO also in a container here?")
}

// asRoot runs one step of system_linux.go as root.
func asRoot(step ...string) error {
	exe, err := appExe()
	if err != nil {
		return err
	}
	argv := append([]string{exe, "system"}, step...)
	if os.Geteuid() != 0 {
		// By their fixed places only: whatever started this app chose its PATH, and
		// could put a program there that keeps the password.
		tools := []string{"/usr/bin/pkexec", "/run/wrappers/bin/pkexec"}
		if cliMode {
			tools = append([]string{"/usr/bin/sudo", "/run/wrappers/bin/sudo"}, tools...)
		}
		tool := firstExisting(tools)
		if tool == "" {
			return errors.New("this needs pkexec, which is not installed (package polkit or pkexec)")
		}
		argv = append([]string{tool}, argv...)
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	var said bytes.Buffer
	cmd.Stdin, cmd.Stderr = os.Stdin, &said
	err = cmd.Run()
	if err == nil {
		return nil
	}
	var ee *exec.ExitError
	if strings.HasSuffix(argv[0], "pkexec") && errors.As(err, &ee) {
		switch ee.ExitCode() {
		case 126:
			return errors.New("the password was not given")
		case 127:
			log.Printf("[app] pkexec: %s", said.String())
			return errors.New("this desktop did not ask for a password. Start a polkit agent, or run in a terminal: apgo connect")
		}
	}
	if s := strings.TrimSpace(said.String()); s != "" {
		return errors.New(s)
	}
	return err
}

func firstExisting(paths []string) string {
	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

func notify(msg string) {
	if cliSaid(msg) {
		return
	}
	log.Printf("[notify] %s", msg)
	conn, err := sessionBus()
	if err != nil {
		return
	}
	o := conn.Object("org.freedesktop.Notifications", "/org/freedesktop/Notifications")
	const call = "org.freedesktop.Notifications."
	var can []string
	_ = o.Call(call+"GetCapabilities", 0).Store(&can)
	for _, c := range can {
		if c == "body-markup" {
			msg = html.EscapeString(msg)
		}
	}
	err = o.Call(call+"Notify", 0, "APGO", uint32(0), appID, "APGO", msg, []string{},
		map[string]dbus.Variant{"desktop-entry": dbus.MakeVariant(appID)}, int32(-1)).Err
	if err != nil {
		log.Printf("[notify] %v", err)
	}
}

// sessionBus is the desktop's D-Bus. Without one the library would start its own,
// which nobody listens to.
func sessionBus() (*dbus.Conn, error) {
	if os.Getenv("DBUS_SESSION_BUS_ADDRESS") == "" {
		if _, err := os.Stat(fmt.Sprintf("/run/user/%d/bus", os.Getuid())); err != nil {
			return nil, errors.New("there is no D-Bus session")
		}
	}
	return dbus.SessionBus()
}
