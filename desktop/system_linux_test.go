package main

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestClientEnvBelongsToTheUser(t *testing.T) {
	passwd := "root:x:0:0:root:/root:/bin/sh\nann:x:1000:1001:Ann,,,:/home/ann:/bin/bash\nbad:x:1002:1002::/:/bin/sh\n"
	u, err := parseAccount(passwd, 1000)
	if err != nil || u != (account{1000, 1001, "/home/ann"}) {
		t.Fatalf("%+v %v", u, err)
	}
	for _, uid := range []int{1, 100, 1002} {
		if u, err := parseAccount(passwd, uid); err == nil {
			t.Fatalf("user %d: %+v", uid, u)
		}
	}
	key := base64.StdEncoding.EncodeToString(make([]byte, 1952)) // as long as the real ones
	env, err := clientEnv(u, key)
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(env, "\n") + "\n"
	for _, want := range []string{"CLIENT_CONFIG=/home/ann/.apgo/client.yaml\n", "CONTROL_SOCKET=/run/apgo/control.sock\n",
		"CONTROL_SOCKET_OWNER=1000:1001\n", "APGO_TRUST_BASE=/var/lib/apgo/trust\n", "APGO_KEY_DIR=/var/lib/apgo\n",
		"ADMIN_PUBLIC_KEY=" + key + "\n"} {
		if !strings.Contains(all, want) {
			t.Errorf("no %q in\n%s", want, all)
		}
	}
	// Neither the key nor the home folder can add a line, or end the quotes.
	for _, bad := range []string{"AAAA\nLD_PRELOAD=/tmp/x", "AAAA'", "é", "AAA"} {
		if _, err := clientEnv(u, bad); err == nil {
			t.Errorf("took %q as an admin key", bad)
		}
	}
	for _, home := range []string{"/home/a'b", "/home/a\nb", `/home/a\b`, "/home/$x"} {
		if _, err := clientEnv(account{1000, 1000, home}, ""); err == nil {
			t.Errorf("took the home folder %q", home)
		}
	}
}

func TestOnlyRootChanges(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "client")
	if err := os.WriteFile(p, nil, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink("/bin/sh", link); err != nil {
		t.Fatal(err)
	}
	if err := onlyRootChanges("/etc"); err != nil {
		t.Errorf("/etc: %v", err)
	}
	if onlyRootChanges(link) == nil || onlyRootChanges(filepath.Join(dir, "none")) == nil {
		t.Error("took a link, or a file that does not exist")
	}
	if os.Getuid() != 0 {
		if onlyRootChanges(p) == nil {
			t.Error("took a file of the user's")
		}
		return
	}
	if err := onlyRootChanges(p); err != nil {
		t.Error(err)
	}
	for _, change := range []func() error{func() error { return os.Chmod(p, 0o775) }, func() error { return os.Chown(p, 1000, 0) }} {
		if err := change(); err != nil {
			t.Fatal(err)
		}
		if onlyRootChanges(p) == nil {
			t.Error("took a file others can change")
		}
		_ = os.Chmod(p, 0o755)
	}
}

// Setting the panel's login needs a program of this user at the other end.
func TestSetupKnowsItsUser(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	srv := httptest.NewServer(http.HandlerFunc(handleSetup))
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/setup")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("this user's own request: %d", resp.StatusCode)
	}

	c, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	local, remote := netip.MustParseAddrPort(c.LocalAddr().String()), netip.MustParseAddrPort(c.RemoteAddr().String())
	if uid, ok := socketOwner(local, remote); !ok || uid != os.Getuid() {
		t.Fatalf("owner %d %v", uid, ok)
	}
	if _, ok := socketOwner(netip.AddrPortFrom(local.Addr(), 1), remote); ok {
		t.Fatal("found an owner for a connection that does not exist")
	}
	// A request whose connection is not in the table, as from another machine.
	r := httptest.NewRequest("GET", "/setup", nil)
	r.RemoteAddr = "192.0.2.7:4000"
	r = r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, srv.Listener.Addr()))
	if peerIsMe(r) {
		t.Fatal("took a stranger for this user")
	}
}

func TestSecondStartPassesItsWish(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	sock := filepath.Join(t.TempDir(), "a.sock")
	if err := os.WriteFile(sock, []byte("left by a crash"), 0o600); err != nil {
		t.Fatal(err)
	}
	ln, err := claimInstance(sock)
	if err != nil {
		t.Fatal(err)
	}
	defer instanceLock.Close()
	defer ln.Close()
	if _, err := claimInstance(sock); !errors.Is(err, errAppRuns) {
		t.Fatalf("a second app started: %v", err)
	}
	go answerStarts(ln)
	was := adminAddr
	adminAddr = "127.0.0.1:1"
	defer func() { adminAddr = was }()
	if u, err := passWish(sock, "--settings"); err != nil || u != "http://127.0.0.1:1/setup" {
		t.Fatalf("%q %v", u, err)
	}
	if u, err := passWish(sock, "--tray"); err != nil || u != "" {
		t.Fatalf("%q %v", u, err)
	}

	for _, argv := range [][]string{{"/usr/bin/apgo"}, {"apgo", "status"}, {"/usr/libexec/apgo/APGO", "status"}, {"APGO", "--open", "x"}} {
		if rest, done := startedOtherwise(argv); done || !isCLI(rest) {
			t.Errorf("%q is a command", argv)
		}
	}
}

// The start at login and the menu entry's actions come with an argument. That
// must open the app, running or not.
func TestStartWithAWishIsTheApp(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	was := startWish
	defer func() { startWish, appInstance = was, nil }()
	for _, dir := range []string{t.TempDir(), "/nonexistent"} { // with a lock, and where there can be none
		t.Setenv("XDG_RUNTIME_DIR", dir)
		for _, argv := range [][]string{{"/usr/libexec/apgo/APGO"}, {"/usr/libexec/apgo/APGO", "--tray"}, {"/usr/libexec/apgo/APGO", "--connect"}} {
			rest, done := startedOtherwise(argv)
			if done || isCLI(rest) {
				t.Errorf("%s: %q did not start the app", dir, argv)
			}
			if len(argv) > 1 && startWish != argv[1] {
				t.Errorf("%q: forgot what was asked", argv)
			}
			if appInstance != nil {
				appInstance.Close()
				instanceLock.Close()
				appInstance = nil
			}
		}
	}
	if _, done := startedOtherwise([]string{"/usr/libexec/apgo/APGO", "--quit"}); !done {
		t.Error("started the app to quit it")
	}
}

func TestLoginEntry(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", "")
	if loginStartEnabled() {
		t.Fatal("on without an entry")
	}
	if err := setLoginStart(true); err != nil || !loginStartEnabled() {
		t.Fatalf("not switched on: %v", err)
	}
	b, _ := os.ReadFile(loginEntryPath())
	if !strings.Contains(string(b), `" --tray`+"\n") || !strings.Contains(string(b), "Icon=org.apgo.desktop\n") {
		t.Fatalf("%s", b)
	}
	// The desktop's settings switched it off.
	if err := os.WriteFile(loginEntryPath(), append(b, "Hidden=true\n"...), 0o644); err != nil || loginStartEnabled() {
		t.Fatal("still on")
	}
	if err := setLoginStart(false); err != nil || loginStartEnabled() {
		t.Fatal(err)
	}
	if got := desktopQuote("/opt/a b/$x%"); got != `"/opt/a b/\\$x%%"` {
		t.Fatal(got)
	}
}

// memRing is a keyring in memory.
type memRing struct {
	k   *sealKey
	err error
}

func (r *memRing) load() (*sealKey, error) {
	if r.err == nil && r.k == nil {
		return nil, os.ErrNotExist
	}
	return r.k, r.err
}

func (r *memRing) save(k *sealKey) error {
	if r.err == nil {
		r.k = k
	}
	return r.err
}

func TestKeyWithAndWithoutAKeyring(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	one, _ := generateSealKey()
	two, _ := generateSealKey()
	ring := &memRing{}
	s := linuxKeyStore{ring: ring, file: filepath.Join(t.TempDir(), "apgo", "state.key")}
	onDisk := func() bool { _, err := os.Stat(s.file); return err == nil }

	if _, err := s.load(); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("empty: %v", err)
	}
	if err := s.save(one); err != nil || onDisk() {
		t.Fatalf("with a keyring the key must not be on disk: %v", err)
	}
	if k, err := s.load(); err != nil || !k.same(one) {
		t.Fatal(err)
	}

	// Out of reach, with settings that were encrypted by the key in there: no
	// second key may appear.
	ring.k, ring.err = nil, errNoKeyring
	sealed, err := one.seal(configPath(), []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath(), sealed, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.save(two); err == nil || onDisk() {
		t.Fatal("made a second key beside the one in the keyring")
	}
	// The right one, as the client gives it, is kept.
	if err := s.save(one); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(s.file); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", fi, err)
	}
	if k, err := s.load(); err != nil || !k.same(one) {
		t.Fatal(err)
	}

	// Locked: the file still serves. Then there is a keyring, and the key moves.
	ring.err = errKeyringLocked
	if k, err := s.load(); err != nil || !k.same(one) {
		t.Fatal(err)
	}
	ring.err = nil
	if k, err := s.load(); err != nil || !k.same(one) || onDisk() || !ring.k.same(one) {
		t.Fatalf("the key did not move to the keyring: %v", err)
	}
	ring.k, ring.err = nil, errKeyringLocked
	if _, err := s.load(); !errors.Is(err, errKeyringLocked) {
		t.Fatalf("a locked keyring is not an empty one: %v", err)
	}
	if err := s.save(two); err == nil || onDisk() {
		t.Fatal("made a second key beside the one in the locked keyring")
	}

	// Set up again while the keyring was locked: the new key is the one in the
	// file, and the old one stays where it is.
	if err := os.Remove(configPath()); err != nil {
		t.Fatal(err)
	}
	if err := s.save(two); err != nil {
		t.Fatal(err)
	}
	ring.k, ring.err = one, nil
	if k, err := s.load(); err != nil || !k.same(two) || !onDisk() || !ring.k.same(one) {
		t.Fatalf("took the old key for the new one: %v", err)
	}
}

func TestSettingsOnlyTheClientCanOpen(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	theirs, _ := generateSealKey()
	idFile := filepath.Join(t.TempDir(), "id")
	wasPath, wasStore := clientKeyIDPath, openUserKeyStore
	clientKeyIDPath = func() string { return idFile }
	openUserKeyStore = func() userKeyStore { return &memRing{} }
	appKey, appKeyRead = nil, false
	clientLocked.Store(false)
	defer func() {
		clientKeyIDPath, openUserKeyStore = wasPath, wasStore
		appKey, appKeyRead = nil, false
	}()
	sealed, _ := theirs.seal(configPath(), []byte("x"))
	if err := os.WriteFile(configPath(), sealed, 0o600); err != nil {
		t.Fatal(err)
	}
	if onlyClientHasKey() {
		t.Fatal("nobody has that key")
	}
	if err := os.WriteFile(idFile, []byte(theirs.ID()+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !onlyClientHasKey() {
		t.Fatal("the client has that key")
	}
	if !settingsLocked() || !canConnect() || !strings.Contains(lockedHelp(), "Connect works") {
		t.Fatalf("the client can connect with them: %s", lockedHelp())
	}
	_ = os.Remove(idFile)
	if canConnect() || strings.Contains(lockedHelp(), "Connect works") {
		t.Fatalf("nobody can open them: %s", lockedHelp())
	}
}
