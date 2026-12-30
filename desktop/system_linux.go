package main

// system_linux.go is the part of the app that runs as root, for one step at a
// time: `APGO system connect`. The desktop asks for the password first (polkit,
// linux/org.apgo.desktop.policy), or sudo does in a terminal.
//
// Whoever may do that can only start and stop the installed client for their own
// account. The user's home comes from the system's user list, never from the
// caller, and the client and this program must be files that only root can
// change.

import (
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func runSystem(args []string) int {
	if err := system(args); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

func system(args []string) error {
	if os.Geteuid() != 0 {
		return errors.New("this needs root")
	}
	// Nothing below may find another program first.
	_ = os.Setenv("PATH", "/usr/sbin:/usr/bin:/sbin:/bin:/run/current-system/sw/bin")
	if len(args) == 0 {
		return errors.New("nothing to do")
	}
	switch args[0] {
	case "connect", "boot-on":
		f := flag.NewFlagSet(args[0], flag.ContinueOnError)
		adminKey := f.String("admin-key", formerAdminKey(), "")
		if err := f.Parse(args[1:]); err != nil {
			return err
		}
		u, err := askingUser()
		if err != nil {
			return err
		}
		env, err := clientEnv(u, *adminKey)
		if err != nil {
			return err
		}
		if err := prepareSystem(u, env); err != nil {
			return err
		}
		if args[0] == "boot-on" {
			if !hasSystemd() {
				return errors.New("this system does not use systemd, so APGO cannot start with the computer")
			}
			return systemctl("enable", "--now", unitName)
		}
		if hasSystemd() {
			return systemctl("restart", unitName)
		}
		if err := stopClient(); err != nil {
			return err
		}
		return startClient(env)
	case "disconnect":
		if hasSystemd() {
			return systemctl("stop", unitName)
		}
		return stopClient()
	case "boot-off":
		return systemctl("disable", unitName)
	}
	return fmt.Errorf("unknown step %q", args[0])
}

// account is a user of this computer.
type account struct {
	uid, gid int
	home     string
}

// askingUser is who typed the password: pkexec and sudo say so.
func askingUser() (account, error) {
	id := "0"
	for _, e := range []string{"PKEXEC_UID", "SUDO_UID"} {
		if v := os.Getenv(e); v != "" {
			id = v
			break
		}
	}
	uid, err := strconv.ParseUint(id, 10, 31)
	if err != nil {
		return account{}, fmt.Errorf("unknown user %q", id)
	}
	return lookupAccount(int(uid))
}

func lookupAccount(uid int) (account, error) {
	// getent knows the users that are not in /etc/passwd (LDAP, systemd-homed).
	out, err := exec.Command("getent", "passwd", strconv.Itoa(uid)).Output()
	if err != nil {
		if out, err = os.ReadFile("/etc/passwd"); err != nil {
			return account{}, err
		}
	}
	return parseAccount(string(out), uid)
}

func parseAccount(passwd string, uid int) (account, error) {
	for _, l := range strings.Split(passwd, "\n") {
		v := strings.Split(l, ":") // name:x:uid:gid:gecos:home:shell
		if len(v) < 7 || v[2] != strconv.Itoa(uid) {
			continue
		}
		gid, err := strconv.Atoi(v[3])
		if err != nil || !filepath.IsAbs(v[5]) || v[5] == "/" {
			break
		}
		return account{uid: uid, gid: gid, home: filepath.Clean(v[5])}, nil
	}
	return account{}, fmt.Errorf("user %d has no home folder", uid)
}

// What a value in the service's environment file may contain.
var plainValueRE = regexp.MustCompile(`^[^\x00-\x1f\x7f'"\\$` + "`" + `]*$`)

// clientEnv is what the client is started with for u.
func clientEnv(u account, adminKey string) ([]string, error) {
	if b, err := base64.StdEncoding.Strict().DecodeString(adminKey); err != nil || len(b) > 8192 || strings.ContainsAny(adminKey, "\r\n") {
		return nil, errors.New("that is not an admin key")
	}
	dir := filepath.Join(u.home, ".apgo")
	in := func(name string) string { return filepath.Join(dir, name) }
	env := []string{
		"HOME=" + u.home,
		"CLIENT_CONFIG=" + in("client.yaml"),
		"CONTROL_SOCKET=" + defaultControlSocket(),
		fmt.Sprintf("CONTROL_SOCKET_OWNER=%d:%d", u.uid, u.gid),
		"ADMIN_PUBKEY_FILE=" + in("admin-pubkey"),
		"PROVISIONS_FILE=" + in("provisions.json"),
		"REVOCATIONS_FILE=" + in("revocations.json"),
		"SEALED_ADMIN_KEY_FILE=" + in("admin-key-sealed.json"),
		"APPROVALS_FILE=" + in("approvals.json"),
		"NETCONFIG_FILE=" + in("netconfig.json"),
		"TRACKERS_FILE=" + in("trackers.txt"),
		"POLICY_FILE=" + in("policy.json"),
		"NETSHARES_FILE=" + in("netshares.json"),
		"APGO_NETWORKS_DIR=" + in("netstate"),
		"NODE_CONFIG_FILE=" + in("nodeconfig.json"),
		"NODE_SETTINGS_IN_CONFIG=1", // client/nodesettings.go
		// Root's own: what decides whom this node trusts (trustdir.go), and the
		// key its files are encrypted with (client/statekey_linux.go).
		"APGO_TRUST_BASE=" + trustBasePath(),
		"APGO_KEY_DIR=" + sysDir(),
		// Full VPN carries this computer's own traffic once it is switched on, as
		// on a Mac or a PC. On a server that is a separate choice.
		"VPN_ROUTES=1",
	}
	if adminKey != "" {
		env = append(env, "ADMIN_PUBLIC_KEY="+adminKey)
	}
	for _, kv := range env {
		if !plainValueRE.MatchString(kv) {
			return nil, fmt.Errorf("%q has a character that cannot be used here", kv)
		}
	}
	return env, nil
}

// formerAdminKey is the admin key of the last connect, for a caller that cannot
// read its settings (onlyClientHasKey).
func formerAdminKey() string {
	b, _ := os.ReadFile(clientEnvPath())
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "ADMIN_PUBLIC_KEY='"); ok {
			return strings.TrimSuffix(v, "'")
		}
	}
	return ""
}

// prepareSystem creates root's folders and tells the service whom it is for.
func prepareSystem(u account, env []string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	for _, p := range []string{filepath.Dir(exe), exe, installedClient()} {
		if err := onlyRootChanges(p); err != nil {
			return fmt.Errorf("APGO is not installed properly: %w", err)
		}
	}
	for _, d := range []string{sysDir(), trustBasePath(), filepath.Dir(logPath())} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return err
		}
		if err := onlyRootChanges(d); err != nil {
			return err
		}
	}
	// The user reads the log in the panel; nobody else needs to.
	l, err := os.OpenFile(logPath(), os.O_CREATE|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	err = errors.Join(l.Chown(u.uid, u.gid), l.Chmod(0o600), l.Close())
	if err != nil {
		return err
	}
	if err := reclaimAppDir(u); err != nil {
		return err
	}
	tmp := clientEnvPath() + ".new"
	_ = os.Remove(tmp)
	var b strings.Builder
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		b.WriteString(k + "='" + v + "'\n")
	}
	if err := os.WriteFile(tmp, []byte(b.String()), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, clientEnvPath())
}

// installedClient is the client the package put next to this program.
func installedClient() string { return clientBinary() }

// onlyRootChanges fails unless path is root's and nobody else can write to it.
func onlyRootChanges(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 || fi.Mode()&os.ModeSymlink != 0 || fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s can be changed by others than root", path)
	}
	return nil
}

// reclaimAppDir gives ~/.apgo back to its user, who cannot save settings there if
// the client, as root, had to create it.
func reclaimAppDir(u account) error {
	d, err := os.OpenFile(filepath.Join(u.home, ".apgo"), os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if errors.Is(err, os.ErrNotExist) {
		return errors.New("set up a network first")
	}
	if err != nil {
		return err
	}
	defer d.Close()
	return errors.Join(d.Chown(u.uid, u.gid), d.Chmod(0o700))
}

// --- systemd, or not ---------------------------------------------------------

func hasSystemd() bool {
	_, err := os.Stat("/run/systemd/system")
	return err == nil
}

func systemctl(args ...string) error {
	out, err := exec.Command("systemctl", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl %s: %s", strings.Join(args, " "), strings.TrimSpace(string(out)))
	}
	return nil
}

// startClient starts the client by itself, for systems without systemd.
func startClient(env []string) error {
	if err := os.MkdirAll(runDir(), 0o755); err != nil {
		return err
	}
	if err := onlyRootChanges(runDir()); err != nil {
		return err
	}
	out, err := os.OpenFile(logPath(), os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer out.Close()
	c := exec.Command(installedClient())
	c.Env = append([]string{"PATH=" + os.Getenv("PATH")}, env...)
	c.Dir, c.Stdout, c.Stderr = "/", out, out
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true} // outlives the terminal
	if err := c.Start(); err != nil {
		return err
	}
	return os.WriteFile(pidPath(), []byte(strconv.Itoa(c.Process.Pid)+"\n"), 0o644)
}

func stopClient() error {
	b, err := os.ReadFile(pidPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || pid < 2 {
		return fmt.Errorf("%s is damaged", pidPath())
	}
	for i := 0; i < 100; i++ {
		exe, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
		if err != nil || strings.TrimSuffix(exe, " (deleted)") != installedClient() {
			return os.Remove(pidPath()) // gone, and the number may be another program's
		}
		sig := syscall.SIGTERM
		if i > 70 {
			sig = syscall.SIGKILL
		}
		_ = syscall.Kill(pid, sig)
		time.Sleep(100 * time.Millisecond)
	}
	return errors.New("the client does not stop")
}
