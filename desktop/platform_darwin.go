//go:build darwin

package main

// macOS platform layer: elevation via osascript ("with administrator
// privileges"), native dialogs/notifications, and opening URLs with `open`.

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

const clientExeName = "overlay-client"

func doConnect() {
	// Only one privileged connect/disconnect at a time. TryLock (not Lock) so a
	// stray double-click is dropped rather than queuing a second osascript
	// prompt behind the first.
	if !opMu.TryLock() {
		return
	}
	defer opMu.Unlock()

	c := loadConfig()
	if c.NetworkName == "" || c.PSK == "" {
		notify("Set the network name and PSK in Settings first.")
		doSettings()
		return
	}
	applyDefaults(&c)
	_ = saveConfig(c)

	// Already running? Do nothing.
	//
	// The boot LaunchDaemon starts the client too, so Connect is not the only
	// starter — and after an install that restores the daemon, it has usually
	// won the race. Launching a second one produced two clients fighting over
	// one overlay identity: the newcomer generated a fresh node key and a utun
	// before noticing the conflict and dying.
	//
	// EXCEPT when what's running is a client PARKED IN SETUP MODE (it started
	// before the network was configured — e.g. the boot daemon right after an
	// install wiped ~/.apgo). Its setup server answers /api/info too, so this
	// check used to report "Already connected." and return — deadlock: the
	// config we just saved above was never read by anyone. A parked client
	// polls its config file and restarts itself once valid details appear, so
	// wait for that handoff instead.
	info, ok := fetchInfo()
	if clientLocked.Load() {
		notify(lockedHelp)
		doSettings()
		return
	}
	if ok {
		if ns, _ := info["needs_setup"].(bool); !ns {
			refreshStatus()
			notify("Already connected.")
			return
		}
		notify("Applying configuration…")
		for i := 0; i < 24; i++ { // parked client notices the config within ~2s
			time.Sleep(500 * time.Millisecond)
			info, ok = fetchInfo()
			if !ok {
				break // setup instance exited — safe to start the real one
			}
			if ns, _ := info["needs_setup"].(bool); !ns {
				refreshStatus()
				notify("Connected.")
				return
			}
		}
		if ok {
			// Still parked after 12s — likely an old client build that
			// doesn't poll its config. Don't stack a second instance on it.
			notify("The client is stuck waiting for setup — quit it (Disconnect) and Connect again, or reinstall.")
			return
		}
		// The parked instance exited. If a KeepAlive boot daemon exists it
		// relaunches the (now configured) client itself — give it a moment
		// before racing it with our own copy.
		for i := 0; i < 10; i++ {
			time.Sleep(500 * time.Millisecond)
			if info, ok := fetchInfo(); ok {
				if ns, _ := info["needs_setup"].(bool); !ns {
					refreshStatus()
					notify("Connected.")
					return
				}
			}
		}
	}

	env := fmt.Sprintf("CLIENT_CONFIG=%s CONTROL_SOCKET=%s ADMIN_PUBKEY_FILE=%s PROVISIONS_FILE=%s REVOCATIONS_FILE=%s SEALED_ADMIN_KEY_FILE=%s APPROVALS_FILE=%s NETCONFIG_FILE=%s TRACKERS_FILE=%s POLICY_FILE=%s NETSHARES_FILE=%s APGO_NETWORKS_DIR=%s NODE_CONFIG_FILE=%s NODE_SETTINGS_IN_CONFIG=1",
		q(configPath()), q(controlSocket()), q(adminPubKeyPath()), q(provisionsPath()), q(revocationsPath()), q(sealedKeyPath()), q(approvalsPath()), q(netConfigPath()), q(trackersPath()), q(policyPath()), q(netSharesPath()), q(networksStateDir()), q(nodeConfigPath()))
	if c.AdminPublicKey != "" {
		env += " ADMIN_PUBLIC_KEY=" + q(c.AdminPublicKey)
	}
	// The socket now lives in the root-owned system dir; tell the client which
	// user to hand it to (see client/ctlsock_unix.go).
	env += " CONTROL_SOCKET_OWNER=" + q(socketOwnerEnv())
	// Zero trust: where the client keeps its trust anchors, root-owned, instead
	// of in ~/.apgo (trustdir.go).
	env += " APGO_TRUST_BASE=" + q(trustBasePath())
	// Hand ~/.apgo back to the user before launching anything as root.
	//
	// The client runs privileged, so any file or directory it creates here is
	// root-owned. If root gets there first — a boot LaunchDaemon, or simply the
	// first Connect after a fresh install — ~/.apgo ends up owned by root with
	// mode 0700, and THIS app, which runs as the logged-in user, can no longer
	// write in it:
	//
	//     Could not save: open ~/.apgo/webui-credentials.json.tmp: permission denied
	//
	// Only the directory matters: creating a temp file and renaming it needs
	// write permission on the directory, not on the file being replaced. Doing
	// it on every Connect means an already-broken install repairs itself the
	// next time the user clicks the button, with no reinstall.
	//
	// Root keeps full access regardless, so the client is unaffected.
	//
	// Only ever on a REAL directory, and with -h: ~/.apgo is under the user's
	// control, and a plain `chown` run as root on a symlink named ~/.apgo would
	// hand the link's target (/etc, say) to the user.
	fixOwn := fmt.Sprintf("if [ -d %[3]s ] && [ ! -L %[3]s ]; then chown -h %[1]d:%[2]d %[3]s 2>/dev/null; chmod 700 %[3]s 2>/dev/null; fi; ",
		os.Getuid(), os.Getgid(), q(appDir()))

	// Root-owned state dir + root-owned client copy. Same single admin prompt.
	prep := prepareSysDirScript() + trustBaseScript()

	// Launch detached: redirect all std fds (no controlling terminal — no nohup,
	// which fails under privileged exec) and background it; the child reparents
	// to launchd and keeps running after the privileged shell returns.
	sh := prep + fixOwn + fmt.Sprintf("%s %s >> %s 2>&1 </dev/null & echo $! > %s",
		env, q(installedClient()), q(logPath()), q(pidPath()))
	if bootStartEnabled() {
		// A boot daemon is installed: (re)write it — which also migrates one
		// left by an older version that ran from, and logged into, user-writable
		// paths — and let launchd start the client. Starting our own copy as
		// well would put two instances on the network.
		sh = prep + fixOwn + bootDaemonInstallScript()
	}
	if err := runAdmin(sh); err != nil {
		notify("Connect failed: " + err.Error())
		return
	}
	for i := 0; i < 12; i++ {
		time.Sleep(500 * time.Millisecond)
		if _, ok := fetchInfo(); ok {
			refreshStatus()
			notify("Connected.")
			return
		}
	}
	refreshStatus()
	// Say WHY, not just that it failed. Two independent sources: the socket
	// itself (is the client there, and may we talk to it?) and the client's
	// own log (did it refuse to start, and why?). A bare "open the log" turns
	// every failure into a scavenger hunt.
	notify("Client didn't come up — " + controlSocketDiagnosis() + " | log says: " + lastClientError())
}

func doDisconnect() {
	opMu.Lock()
	defer opMu.Unlock()

	// THREE different things can be running the client, and stopping only one
	// of them is why Disconnect appeared to do nothing at all:
	//
	//  1. the boot LaunchDaemon (com.apgo.client), installed with
	//     KeepAlive=true — killing its process just makes launchd start a new
	//     one within a second, so the client never actually goes away;
	//  2. a client this tray app started, which writes a pid file;
	//  3. a client started some other way, which writes nothing.
	//
	// The old implementation was `kill $(cat client.pid)` and nothing else.
	// When the boot daemon is what's running there IS no pid file: `cat`
	// failed, `kill` got no argument, stderr went to /dev/null, and the shell
	// still exited 0. So the admin prompt appeared, the password was accepted,
	// runAdmin returned success — and the client kept running, with no error
	// to show for it. That is exactly the "asks for my password then does
	// nothing" report, and it also silently blocked every settings change that
	// needs a restart to take effect (a new overlay address, most visibly).
	//
	// Order matters: bootout FIRST so KeepAlive cannot undo the kills below.
	var sh strings.Builder
	sh.WriteString("/bin/launchctl bootout system/" + bootDaemonLabel + " 2>/dev/null || true; ")
	// Older macOS (and older installs) only understand `unload`.
	sh.WriteString("/bin/launchctl unload " + q(bootDaemonPath()) + " 2>/dev/null || true; ")
	// pidPath is in the root-owned system dir, so its contents can be trusted;
	// still refuse anything that is not a plain number.
	sh.WriteString("if [ -f " + q(pidPath()) + " ] && [ ! -L " + q(pidPath()) + " ]; then " +
		"pid=$(cat " + q(pidPath()) + "); case \"$pid\" in ''|*[!0-9]*) ;; *) kill \"$pid\" 2>/dev/null ;; esac; fi; ")
	sh.WriteString("rm -f " + q(pidPath()) + "; ")
	sh.WriteString("/usr/bin/pkill -x overlay-client 2>/dev/null || true")
	if err := runAdmin(sh.String()); err != nil {
		notify("Disconnect failed: " + err.Error())
		return
	}

	// VERIFY, rather than assuming. Reporting success without checking is what
	// let this stay broken: the UI said "disconnected" while the tunnel was up.
	for i := 0; i < 20; i++ {
		time.Sleep(250 * time.Millisecond)
		if _, ok := fetchInfo(); !ok {
			refreshStatus()
			return
		}
	}
	refreshStatus()
	notify("The overlay client is STILL RUNNING after Disconnect. Something is restarting it — " +
		"check for a boot daemon with: sudo launchctl print system/" + bootDaemonLabel)
}

// runAdmin runs a shell command as root via the macOS authentication prompt.
func runAdmin(cmd string) error {
	if cliMode { // on a terminal, which can be an SSH session without a screen
		// Closing the terminal must not stop the client this starts.
		sh := exec.Command("/usr/bin/sudo", "/bin/sh", "-c", "trap '' HUP; "+cmd)
		sh.Stdin, sh.Stdout, sh.Stderr = os.Stdin, os.Stderr, os.Stderr
		return sh.Run()
	}
	esc := strings.ReplaceAll(cmd, "\\", "\\\\")
	esc = strings.ReplaceAll(esc, "\"", "\\\"")
	script := "do shell script \"" + esc + "\" with administrator privileges"
	return exec.Command("/usr/bin/osascript", "-e", script).Run()
}

// notify lives in notify_darwin.go: it posts through the app's OWN bundled
// process (NSUserNotification) so the alert carries the APGO icon, instead of
// osascript's generic Script-Editor identity.

// promptPassword shows a native hidden-answer dialog; "" if cancelled.
func promptPassword(title string) string {
	as := fmt.Sprintf(`try
	set r to text returned of (display dialog %q default answer "" with hidden answer buttons {"Cancel","OK"} default button "OK")
	return r
on error number -128
	return "__CANCEL__"
end try`, title)
	out, err := exec.Command("/usr/bin/osascript", "-e", as).Output()
	if err != nil {
		return ""
	}
	s := strings.TrimRight(string(out), "\n")
	if s == "__CANCEL__" {
		return ""
	}
	return s
}

func openBrowser(url string) { _ = exec.Command("/usr/bin/open", url).Start() }

// q single-quotes a string for safe use in a /bin/sh command.
func q(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
