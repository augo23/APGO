package main

// statekey_linux.go keeps the app's key in the desktop's keyring: GNOME Keyring,
// KWallet, KeePassXC, whatever answers to the Secret Service API. The keyring is
// encrypted with the login password, so a copy or a backup of the home folder is
// useless without it.
//
// A bare window manager often has none. Then the key is a file only this user can
// read, outside ~/.apgo: that protects a copy of ~/.apgo, not of the whole home
// folder. It moves to the keyring once there is one.

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
)

func newUserKeyStore() userKeyStore {
	d := os.Getenv("XDG_DATA_HOME")
	if !filepath.IsAbs(d) {
		h, _ := os.UserHomeDir()
		d = filepath.Join(h, ".local", "share")
	}
	return linuxKeyStore{ring: secretService{}, file: filepath.Join(d, "apgo", "state.key")}
}

type linuxKeyStore struct {
	ring userKeyStore
	file string
}

func (s linuxKeyStore) load() (*sealKey, error) {
	inRing, ringErr := s.ring.load()
	b, err := os.ReadFile(s.file)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && errors.Is(ringErr, errNoKeyring) {
			return nil, os.ErrNotExist
		}
		return inRing, ringErr
	}
	// The key in the file is the newer one: the keyring did not take it.
	k, err := parseSealKey(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", s.file, err)
	}
	if errors.Is(ringErr, os.ErrNotExist) && s.ring.save(k) == nil {
		inRing, ringErr = s.ring.load()
	}
	if ringErr == nil && inRing.same(k) {
		_ = os.Remove(s.file)
	}
	return k, nil
}

func (s linuxKeyStore) save(k *sealKey) error {
	ringErr := s.ring.save(k)
	if ringErr == nil {
		_ = os.Remove(s.file)
		return nil
	}
	if _, err := os.Stat(s.file); err != nil {
		// Locked, or out of reach over SSH, the keyring may hold the key that the
		// settings are encrypted with. A second key would lock them out.
		if b, err := os.ReadFile(configPath()); err == nil && isSealed(b) && sealedWith(b) != k.ID() {
			return ringErr
		}
	}
	log.Printf("[seal] the keyring did not take the key (%v): keeping it in %s", ringErr, s.file)
	if err := os.MkdirAll(filepath.Dir(s.file), 0o700); err != nil {
		return err
	}
	return putAppFile(s.file, []byte(k.String()+"\n"), 0o600, nil)
}

// --- the keyring -------------------------------------------------------------

var (
	errNoKeyring     = errors.New("this session has no keyring")
	errKeyringLocked = errors.New("the keyring is locked")

	// Under appKeyMu.
	keyringRefused time.Time // when the user last closed its question
	keyringSilent  time.Time // when it last did not answer at all
)

const (
	ssName  = "org.freedesktop.secrets"
	ssPath  = "/org/freedesktop/secrets"
	ssIface = "org.freedesktop.Secret."
	ssNone  = dbus.ObjectPath("/")
)

var ssAttributes = map[string]string{"xdg:schema": "org.apgo.StateKey", "application": "apgo"}

type secretService struct{}

type ssSecret struct {
	Session dbus.ObjectPath
	Params  []byte
	Value   []byte
	Type    string
}

func (secretService) load() (*sealKey, error) {
	conn, session, err := openSecretService()
	if err != nil {
		return nil, err
	}
	var open, locked []dbus.ObjectPath
	if err := ssCall(conn, ssPath, "Service.SearchItems", ssAttributes).Store(&open, &locked); err != nil {
		return nil, fmt.Errorf("the keyring did not answer: %w", err)
	}
	if len(open) == 0 && len(locked) > 0 {
		if err := ssUnlock(conn, locked[:1]); err != nil {
			return nil, err
		}
		open = locked[:1]
	}
	if len(open) == 0 {
		return nil, os.ErrNotExist
	}
	var v ssSecret
	if err := ssCall(conn, open[0], "Item.GetSecret", session).Store(&v); err != nil {
		return nil, fmt.Errorf("the keyring did not give the key: %w", err)
	}
	return parseSealKey(v.Value)
}

func (secretService) save(k *sealKey) error {
	conn, session, err := openSecretService()
	if err != nil {
		return err
	}
	var ring dbus.ObjectPath
	if err := ssCall(conn, ssPath, "Service.ReadAlias", "default").Store(&ring); err != nil {
		return fmt.Errorf("the keyring did not answer: %w", err)
	}
	if ring == ssNone {
		return errNoKeyring // installed, but this user has none set up
	}
	if v, err := conn.Object(ssName, ring).GetProperty(ssIface + "Collection.Locked"); err == nil && v.Value() == true {
		if err := ssUnlock(conn, []dbus.ObjectPath{ring}); err != nil {
			return err
		}
	}
	var item, prompt dbus.ObjectPath
	err = ssCall(conn, ring, "Collection.CreateItem", map[string]dbus.Variant{
		ssIface + "Item.Label":      dbus.MakeVariant("APGO file encryption key"),
		ssIface + "Item.Attributes": dbus.MakeVariant(ssAttributes),
	}, ssSecret{Session: session, Value: []byte(k.String()), Type: "text/plain"}, true).Store(&item, &prompt)
	if err != nil {
		return fmt.Errorf("the keyring refused the key: %w", err)
	}
	return ssAsk(conn, prompt)
}

// openSecretService connects to the keyring. The key then crosses the session bus
// as it is: only this user's programs can listen there, and the keyring would
// give it to them anyway.
func openSecretService() (*dbus.Conn, dbus.ObjectPath, error) {
	if time.Since(keyringSilent) < time.Minute {
		return nil, "", errKeyringLocked
	}
	conn, err := sessionBus()
	if err != nil {
		return nil, "", errNoKeyring
	}
	var out dbus.Variant
	var session dbus.ObjectPath
	err = ssCall(conn, ssPath, "Service.OpenSession", "plain", dbus.MakeVariant("")).Store(&out, &session)
	var de dbus.Error
	if errors.As(err, &de) && (strings.HasSuffix(de.Name, ".ServiceUnknown") || strings.HasSuffix(de.Name, ".NameHasNoOwner") ||
		strings.Contains(de.Name, ".Spawn.")) {
		return nil, "", errNoKeyring
	}
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			keyringSilent = time.Now()
		}
		return nil, "", fmt.Errorf("the keyring did not answer: %w", err)
	}
	return conn, session, nil
}

func ssCall(conn *dbus.Conn, path dbus.ObjectPath, method string, args ...any) *dbus.Call {
	wait := 10 * time.Second
	if !hasDisplay() {
		wait = 3 * time.Second // a keyring that is not open yet waits for one
	}
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	return conn.Object(ssName, path).CallWithContext(ctx, ssIface+method, 0, args...)
}

func hasDisplay() bool { return os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "" }

func ssUnlock(conn *dbus.Conn, what []dbus.ObjectPath) error {
	if time.Since(keyringRefused) < 10*time.Minute {
		return errKeyringLocked // asked a moment ago
	}
	var done []dbus.ObjectPath
	var prompt dbus.ObjectPath
	if err := ssCall(conn, ssPath, "Service.Unlock", what).Store(&done, &prompt); err != nil {
		return fmt.Errorf("%w: %w", errKeyringLocked, err)
	}
	return ssAsk(conn, prompt)
}

// ssAsk lets the keyring ask the user, for its password as a rule.
func ssAsk(conn *dbus.Conn, prompt dbus.ObjectPath) error {
	if prompt == ssNone || prompt == "" {
		return nil
	}
	if !hasDisplay() {
		return errKeyringLocked // nowhere to ask
	}
	match := []dbus.MatchOption{dbus.WithMatchObjectPath(prompt), dbus.WithMatchInterface(ssIface + "Prompt"),
		dbus.WithMatchMember("Completed")}
	if err := conn.AddMatchSignal(match...); err != nil {
		return err
	}
	defer conn.RemoveMatchSignal(match...)
	answers := make(chan *dbus.Signal, 16)
	conn.Signal(answers)
	defer conn.RemoveSignal(answers)
	if err := ssCall(conn, prompt, "Prompt.Prompt", "").Err; err != nil {
		return err
	}
	for end := time.After(2 * time.Minute); ; {
		select {
		case s := <-answers:
			if s == nil {
				return errKeyringLocked
			}
			if s.Path != prompt || len(s.Body) == 0 {
				continue
			}
			if s.Body[0] == true { // dismissed
				keyringRefused = time.Now()
				return errKeyringLocked
			}
			return nil
		case <-end:
			keyringRefused = time.Now()
			_ = ssCall(conn, prompt, "Prompt.Dismiss").Err
			return errKeyringLocked
		}
	}
}
