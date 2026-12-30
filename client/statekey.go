package main

// statekey.go finds the key that encrypts this node's files (sealfile.go) and
// makes sure it is the right one before anything reads them.
//
// Where the key comes from, first match wins:
//
//   - APGO_STATE_KEY_FILE: a mounted Kubernetes or Docker secret;
//   - $CREDENTIALS_DIRECTORY/apgo-state-key: a systemd credential, which
//     systemd can bind to the machine's TPM;
//   - on macOS and Windows, and with the app for Linux desktops, this computer's
//     own store (statekey_<os>.go), readable by root / SYSTEM only. The client
//     creates the key on its first start. The app keeps a copy in the login
//     Keychain (DPAPI on Windows, the keyring on Linux), because it edits
//     client.yaml while the client may be stopped.
//
// With none of these the files stay as they were, protected by their
// permissions alone, and the log says so: a key stored next to the files it
// protects would only look like encryption.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
)

var (
	stateSeal atomic.Pointer[sealKey]
	// stateKeyShared: the key is this computer's own and the desktop app may
	// have it. A key an operator mounted is never handed out.
	stateKeyShared atomic.Bool
)

// keyStore is a place on this computer only root / SYSTEM can read. load
// returns os.ErrNotExist when there is no key yet.
type keyStore interface {
	load() (*sealKey, error)
	save(*sealKey) error
}

var openKeyStore = systemKeyStore // changed in tests

// statePaths are the files this node reads at startup. One of them being
// encrypted with a key we do not have must stop the client: read as "missing",
// it would start with a new identity or without its revocations.
func statePaths() []string {
	paths := []string{clientConfigPath(), netConfigFilePath(), nodeConfigFilePath(), policyFilePath(),
		setupFilePath(), trackerFilePath(), nodeSettingsPath()}
	for _, e := range []string{"NODE_KEY_FILE", "PROVISIONS_FILE", "REVOCATIONS_FILE", "APPROVALS_FILE",
		"SEALED_ADMIN_KEY_FILE", "NETSHARES_FILE", "ZT_STATE_FILE"} {
		paths = append(paths, os.Getenv(e))
	}
	// The desktop app's node key, named only inside client.yaml.
	paths = append(paths, filepath.Join(filepath.Dir(clientConfigPath()), "node.key"))
	paths = append(paths, "/state/node.key", "/state/approvals.json", "/state/netshares.json")
	out, seen := paths[:0], map[string]bool{"": true}
	for _, p := range paths {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// foreignSealed returns the first state file that needs another key than have,
// and that key's id.
func foreignSealed(have *sealKey, paths []string) (path, id string) {
	for _, p := range paths {
		b, err := readFileHead(p, sealHeadLen)
		if err != nil || !isSealed(b) {
			continue
		}
		if need := sealedWith(b); have == nil || need != have.ID() {
			return p, need
		}
	}
	return "", ""
}

// initStateKey runs before the first state file is read. It ends the process
// rather than continue with files it cannot open.
func initStateKey() {
	paths := statePaths()
	key, from, err := operatorStateKey()
	if err != nil {
		log.Fatalf("[seal] %v", err)
	}
	if key != nil {
		if p, id := foreignSealed(key, paths); p != "" {
			log.Fatalf("[seal] %s is encrypted with key %s, but %s holds key %s. Restore the original key; "+
				"starting without it would give this node a new identity.", p, id, from, key.ID())
		}
		stateSeal.Store(key)
		log.Printf("[seal] files on disk are encrypted (key %s from %s)", key.ID(), from)
		return
	}

	store := openKeyStore()
	if store == nil {
		if p, id := foreignSealed(nil, paths); p != "" {
			log.Fatalf("[seal] %s is encrypted with key %s and this node has no key. Set APGO_STATE_KEY_FILE.", p, id)
		}
		log.Printf("[seal] files on disk are NOT encrypted, only protected by their permissions. " +
			"To encrypt them, give this node a key: APGO_STATE_KEY_FILE (docs/encryption-at-rest.md)")
		return
	}
	key, err = store.load()
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			log.Printf("[seal] this computer's key could not be read: %v", err)
		}
		key = nil
	}
	if p, id := foreignSealed(key, paths); p != "" {
		// The desktop app encrypted its settings before the client ever ran, or
		// this computer's copy of the key was lost. The app has the key.
		if isNetChild() || os.Getenv("CONTROL_SOCKET") == "" {
			log.Fatalf("[seal] %s is encrypted with key %s, which this computer does not have", p, id)
		}
		got := waitForStateKey(os.Getenv("CONTROL_SOCKET"), key, paths, id)
		if got != nil {
			if key != nil {
				resealAll(paths, key, got)
			}
			if err := store.save(got); err != nil {
				log.Fatalf("[seal] could not store this computer's key: %v", err)
			}
			key = got
		}
	}
	if key == nil {
		if isNetChild() {
			log.Printf("[seal] no key yet; files stay unencrypted until the main client has made one")
			return
		}
		if key, err = generateSealKey(); err == nil {
			err = store.save(key)
		}
		if err != nil {
			// Not fatal: a VPN that will not start is no safer than one whose
			// files are as they were yesterday.
			log.Printf("[seal] could not create this computer's key, files stay unencrypted: %v", err)
			return
		}
		log.Printf("[seal] created this computer's key %s", key.ID())
	}
	stateSeal.Store(key)
	stateKeyShared.Store(true)
	log.Printf("[seal] files on disk are encrypted (key %s)", key.ID())
}

func operatorStateKey() (*sealKey, string, error) {
	p := os.Getenv("APGO_STATE_KEY_FILE")
	if p == "" {
		d := os.Getenv("CREDENTIALS_DIRECTORY")
		if d == "" {
			return nil, "", nil
		}
		p = filepath.Join(d, "apgo-state-key")
		if _, err := os.Stat(p); err != nil {
			return nil, "", nil
		}
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, "", fmt.Errorf("cannot read the state key: %v", err)
	}
	k, err := parseSealKey(b)
	if err != nil {
		return nil, "", fmt.Errorf("%s: %v", p, err)
	}
	return k, p, nil
}

// resealAll moves this node's files from one key to another.
func resealAll(paths []string, from, to *sealKey) {
	for _, p := range paths {
		b, err := readPlainStateFile(p)
		if err != nil || sealedWith(b) != from.ID() {
			continue
		}
		plain, err := from.open(p, b)
		if err == nil {
			err = replaceSealed(p, plain, to)
		}
		if err != nil {
			log.Printf("[seal] could not re-encrypt %s: %v", p, err)
		}
	}
}

func handleStateKeyGet(w http.ResponseWriter, r *http.Request) {
	k := stateSeal.Load()
	if k == nil || !stateKeyShared.Load() {
		http.Error(w, "this node's key is not shared", http.StatusNotFound)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"id": k.ID(), "key": k.String()})
}

// waitForStateKey asks the desktop app for the key that opens this node's
// files, over the control socket, and blocks until it has it. Only the socket's
// owner can answer, and only with a key that really opens a file here.
//
// The owner can also say the key is gone ("forget"): the files nobody can open
// are then set aside, not deleted, and the node starts over. That returns nil.
func waitForStateKey(sock string, have *sealKey, paths []string, wanted string) *sealKey {
	_ = os.Remove(sock)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		log.Fatalf("[seal] cannot listen on %s: %v", sock, err)
	}
	secureControlSocket(sock)
	got := make(chan *sealKey, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/api/info", func(w http.ResponseWriter, r *http.Request) {
		_, id := foreignSealed(have, paths) // the app may have written a new file since
		writeJSON(w, http.StatusOK, map[string]any{"needs_state_key": id})
	})
	mux.HandleFunc("/api/state-key", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "this node is waiting for its key", http.StatusNotFound)
			return
		}
		var req struct {
			Key    string `json:"key"`
			Forget bool   `json:"forget"`
		}
		if json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req) != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if req.Forget {
			setAsideForeign(have, paths)
			writeJSON(w, http.StatusOK, map[string]any{"ok": true})
			select {
			case got <- nil:
			default:
			}
			return
		}
		k, err := parseSealKey([]byte(req.Key))
		if err != nil || !opensOne(k, paths) {
			http.Error(w, "that key does not open this node's files", http.StatusBadRequest)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": k.ID()})
		select {
		case got <- k:
		default:
		}
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second}
	log.Printf("[seal] this node's files are encrypted with key %s, which only the APGO app has — open APGO to unlock them (waiting)…", wanted)
	go srv.Serve(ln)
	var k *sealKey
	for waiting := true; waiting; {
		select {
		case k = <-got:
			waiting = false
		case <-time.After(2 * time.Second):
			// Someone put readable files back, by hand or from a backup.
			if p, _ := foreignSealed(have, paths); p == "" {
				waiting = false
			}
		}
	}
	time.Sleep(200 * time.Millisecond) // let the answer out
	_ = srv.Close()
	_ = os.Remove(sock)
	if k == nil {
		log.Printf("[seal] going on without the missing key")
		return nil
	}
	log.Printf("[seal] unlocked by the APGO app")
	return k
}

// setAsideForeign renames the files that need a key we do not have.
func setAsideForeign(have *sealKey, paths []string) {
	for {
		p, id := foreignSealed(have, paths)
		if p == "" {
			return
		}
		aside := fmt.Sprintf("%s.unreadable-%d", p, time.Now().Unix())
		if err := os.Rename(p, aside); err != nil {
			log.Printf("[seal] could not set %s aside: %v", p, err)
			return
		}
		log.Printf("[seal] set %s aside as %s: its key (%s) is gone", p, aside, id)
	}
}

// opensOne reports whether k opens a file here that is sealed with its id.
func opensOne(k *sealKey, paths []string) bool {
	for _, p := range paths {
		b, err := readPlainStateFile(p)
		if err != nil || sealedWith(b) != k.ID() {
			continue
		}
		_, err = k.open(p, b)
		return err == nil
	}
	return false
}

// --- the files themselves ----------------------------------------------------

// writeFileNoFollow writes a state file: encrypted when this node has a key,
// and never through a link (fsafe.go).
func writeFileNoFollow(name string, data []byte, perm os.FileMode) error {
	k := stateSeal.Load()
	if p, _ := foreignSealed(k, []string{strings.TrimSuffix(name, ".tmp")}); p != "" {
		return fmt.Errorf("not overwriting %s: %w with a key this node does not have", p, errSealed)
	}
	if k != nil {
		var err error
		if data, err = sealForWrite(k, name, data); err != nil {
			return err
		}
	}
	return writePlainNoFollow(name, data, perm)
}

// sealForWrite encrypts data for name. When the file already holds exactly this
// data it returns the bytes on disk: encrypting again would change every byte,
// and whatever copies state by content (a snapshot job) would copy it again.
func sealForWrite(k *sealKey, name string, data []byte) ([]byte, error) {
	if old, err := readPlainStateFile(strings.TrimSuffix(name, ".tmp")); err == nil && isSealed(old) {
		if plain, err := k.open(name, old); err == nil && bytes.Equal(plain, data) {
			return old, nil
		}
	}
	return k.seal(name, data)
}

// readStateFile reads a state file, opening it if it is encrypted. One written
// before encryption is encrypted on the way.
func readStateFile(name string) ([]byte, error) {
	b, err := readPlainStateFile(name)
	if err != nil {
		return nil, err
	}
	k := stateSeal.Load()
	if !isSealed(b) {
		if k != nil && len(b) > 0 {
			if err := replaceSealed(name, b, k); err != nil {
				log.Printf("[seal] could not encrypt %s: %v", name, err)
			}
		}
		return b, nil
	}
	return openSealedState(k, name, b)
}

// readConfigFile reads the config the operator or the desktop app maintains.
// It opens an encrypted one but never rewrites it: on a server that file
// belongs to whoever deploys it.
func readConfigFile(name string) ([]byte, error) {
	b, err := readPlainStateFile(name)
	if err != nil || !isSealed(b) {
		return b, err
	}
	return openSealedState(stateSeal.Load(), name, b)
}

func openSealedState(k *sealKey, name string, b []byte) ([]byte, error) {
	if k == nil {
		return nil, fmt.Errorf("%s: %w and this node has no key", name, errSealed)
	}
	plain, err := k.open(name, b)
	if err != nil {
		log.Printf("[seal] ignoring a file that cannot be trusted: %v", err)
	}
	return plain, err
}

// replaceSealed swaps a file for its encrypted form, keeping its owner and
// permissions, after checking that the new copy opens again.
func replaceSealed(name string, plain []byte, k *sealKey) error {
	fi, err := os.Lstat(name)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return errors.New("not a regular file") // a mounted secret is a link
	}
	sealed, err := k.seal(name, plain)
	if err != nil {
		return err
	}
	tmp := name + ".tmp"
	if err := writePlainNoFollow(tmp, sealed, fi.Mode().Perm()); err != nil {
		return err
	}
	keepOwner(tmp, fi)
	back, err := readPlainStateFile(tmp)
	if err == nil {
		_, err = k.open(name, back)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, name)
}

// readFileHead reads the first n bytes of a file that may be large.
func readFileHead(name string, n int) ([]byte, error) {
	fi, err := os.Stat(name)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b := make([]byte, n)
	got, err := io.ReadFull(f, b)
	if err != nil && got == 0 {
		return nil, err
	}
	return b[:got], nil
}
