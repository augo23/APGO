package main

// Start at login is an entry in ~/.config/autostart, which every full desktop
// honours. Connecting at system startup is the package's systemd service
// (linux/apgo.service), enabled.

import (
	"os"
	"path/filepath"
	"strings"
)

func bootStartSupported() bool {
	if !hasSystemd() {
		return false
	}
	_, err := os.Stat("/usr/lib/systemd/system/" + unitName)
	return err == nil
}

func bootStartEnabled() bool {
	_, err := os.Lstat("/etc/systemd/system/multi-user.target.wants/" + unitName)
	return err == nil
}

func setBootStart(enable bool) error {
	if !enable {
		return asRoot("boot-off")
	}
	if onlyClientHasKey() {
		return asRoot("boot-on") // with the admin key it had
	}
	return asRoot("boot-on", "--admin-key="+loadConfig().AdminPublicKey)
}

func loginStartSupported() bool { return true }

func loginEntryPath() string {
	d := os.Getenv("XDG_CONFIG_HOME")
	if !filepath.IsAbs(d) {
		h, _ := os.UserHomeDir()
		d = filepath.Join(h, ".config")
	}
	return filepath.Join(d, "autostart", appID+".desktop")
}

func loginStartEnabled() bool {
	b, err := os.ReadFile(loginEntryPath())
	// The desktop's own settings switch an entry off with one of these.
	return err == nil && !strings.Contains(string(b), "Hidden=true") &&
		!strings.Contains(string(b), "X-GNOME-Autostart-enabled=false")
}

func setLoginStart(enable bool) error {
	p := loginEntryPath()
	if !enable {
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	exe, err := appExe()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	return os.WriteFile(p, []byte(`[Desktop Entry]
Type=Application
Name=APGO
Comment=Private network
Exec=`+desktopQuote(exe)+` --tray
Icon=`+appID+`
Terminal=false
X-GNOME-Autostart-enabled=true
`), 0o644)
}

// desktopQuote quotes an argument for an Exec line.
func desktopQuote(s string) string {
	s = strings.NewReplacer(`\`, `\\\\`, `"`, `\\"`, "`", "\\\\`", `$`, `\\$`, `%`, `%%`).Replace(s)
	return `"` + s + `"`
}
