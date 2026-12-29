package main

// securestart.go creates a network that is zero trust from its first packet.
// Shared verbatim by the container admin panel (admin/) and the desktop app
// (desktop/).
//
// A new network used to start open: its first node ran with nothing but the
// network key, and the admin key came later, if anyone thought of it. Here the
// admin key is made FIRST, before the node has ever connected. Its fingerprint
// goes into the node's configuration together with "zero trust", so the node
// admits nobody from the start. The network key is always generated: one that
// somebody typed might belong to a network that already has an admin.
//
// Once the client runs on the new network it gets the admin key, its own
// certificate and the signed zero-trust setting (finishWhenConnected). That
// needs the password, which is kept in memory for the purpose and nowhere else.
// If the panel is stopped before, the network stays closed, and the Zero trust
// page asks for the password to finish.

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

// secureStartWait is how long the password is kept for a client that has not
// connected yet.
const secureStartWait = 30 * time.Minute

var secureStartPoll = 2 * time.Second // shorter in tests

// newNetwork is a network that was just created.
type newNetwork struct {
	Name, PSK, AdminPub string

	// The key file that was here before, and the network it was bound to.
	aside, asideBinding string
}

func (n newNetwork) adminFP() string { return adminKeyFingerprintB64(n.AdminPub) }

// networkIDOf identifies a network by its name and key (adminkeybind.go).
func networkIDOf(name, psk string) string {
	h := sha256.Sum256([]byte("OVLYNETID1|" + name + "|" + psk))
	return hex.EncodeToString(h[:16])
}

// checkNewNetwork checks what the person typed, before anything is written.
func checkNewNetwork(name, password, confirm string) error {
	switch {
	case strings.TrimSpace(name) == "":
		return errors.New("give the network a name")
	case password != confirm:
		return errors.New("the network admin passwords don't match: type the same one in both boxes")
	case len(password) < minAdminPasswordLen:
		return fmt.Errorf("the network admin password needs at least %d characters", minAdminPasswordLen)
	}
	return nil
}

// createNetwork makes the network key and the admin key. Nothing is running on
// the network yet, and nobody else knows either of them.
func createNetwork(name, password, confirm string) (newNetwork, error) {
	if err := checkNewNetwork(name, password, confirm); err != nil {
		return newNetwork{}, err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return newNetwork{}, err
	}
	n := newNetwork{Name: strings.TrimSpace(name), PSK: "base64:" + base64.StdEncoding.EncodeToString(raw)}
	akf, err := makeAdminKey(password)
	if err != nil {
		return newNetwork{}, err
	}
	n.AdminPub = akf.PublicKey
	adminKeyFileMu.Lock()
	defer adminKeyFileMu.Unlock()
	n.asideBinding = readAdminKeyBinding()
	if n.aside, err = setAsideAdminKey(); err != nil { // another network's, if there is one
		return newNetwork{}, err
	}
	if err = saveAdminKeyFile(akf); err == nil {
		err = writeAdminKeyBinding(networkIDOf(n.Name, n.PSK))
	}
	if err != nil {
		n.putBack()
		return newNetwork{}, err
	}
	return n, nil
}

// discard undoes createNetwork when the configuration could not be saved. No
// device has heard of this key, so nothing is lost with it.
func (n newNetwork) discard() {
	adminKeyFileMu.Lock()
	defer adminKeyFileMu.Unlock()
	n.putBack()
}

func (n newNetwork) putBack() {
	if localAdminKeyIs(n.AdminPub) {
		_ = os.Remove(adminKeyPath())
		_ = os.Remove(adminKeyBindPath())
	}
	if n.aside == "" || os.Rename(n.aside, adminKeyPath()) != nil {
		return
	}
	if n.asideBinding != "" {
		_ = writeAdminKeyBinding(n.asideBinding)
	}
}

// makeAdminKey makes a new admin key, sealed with password. A random seed, from
// which the ML-DSA-65 key pair is derived; only the seed is stored, encrypted.
func makeAdminKey(password string) (adminKeyFile, error) {
	var none adminKeyFile
	seed := make([]byte, adminSignSeedSize())
	defer zero(seed)
	if _, err := rand.Read(seed); err != nil {
		return none, err
	}
	pub, err := adminPubFromSeed(seed)
	if err != nil {
		return none, err
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return none, err
	}
	nonce, sealed, err := aesgcmSeal(pbkdf2SHA256([]byte(password), salt, pbkdfIter, 32), seed)
	if err != nil {
		return none, err
	}
	akf := adminKeyFile{
		Version:   1,
		PublicKey: base64.StdEncoding.EncodeToString(pub),
		Salt:      base64.StdEncoding.EncodeToString(salt),
		Iter:      pbkdfIter,
		Nonce:     base64.StdEncoding.EncodeToString(nonce),
		Sealed:    base64.StdEncoding.EncodeToString(sealed),
		Epoch:     time.Now().UnixNano(),
	}
	signSealedBlob(&akf, seed)
	return akf, nil
}

// secureStartLatest is the network finishWhenConnected is waiting for; creating
// another one ends the wait for this one.
var secureStartLatest atomic.Pointer[newNetwork]

// finishWhenConnected signs what the new network needs as soon as the local
// client runs on it.
func (n newNetwork) finishWhenConnected(password string) {
	mine := &n
	secureStartLatest.Store(mine)
	go func() {
		id, said := networkIDOf(n.Name, n.PSK), ""
		for end := time.Now().Add(secureStartWait); time.Now().Before(end); time.Sleep(secureStartPoll) {
			if secureStartLatest.Load() != mine {
				return
			}
			if now, err := currentNetworkID(); err != nil || now != id {
				continue
			}
			err := finishSecureStart(password)
			if err == nil {
				msg := "Your network " + n.Name + " is ready. Only devices you approve get in: add them with the join QR."
				log.Printf("[zt] %s", msg)
				ztAlert(msg)
				return
			}
			if err.Error() != said {
				said = err.Error()
				log.Printf("[zt] the new network is closed, but not finished yet: %s", said)
			}
		}
		log.Printf("[zt] the new network is closed, but not finished: open Zero trust in this panel and enter the network admin password")
	}()
}

// finishSecureStart hands the client the admin key, certifies this node and
// switches the mode on. It can be repeated until it works.
func finishSecureStart(password string) error {
	if err := handOverAdminKey(); err != nil {
		return err
	}
	z, err := fetchZT()
	if err != nil {
		return err
	}
	if z.Mode != nil {
		return nil // done, here or on the Zero trust page
	}
	_, _, _, err = ztSwitchOn(password, 0)
	return err
}

// handOverAdminKey gives the client this machine's admin key if it has none. A
// client that was started with the fingerprint only cannot check a signature
// before it has the key itself.
func handOverAdminKey() error {
	akf, err := loadAdminKeyFile()
	if err != nil || akf.PublicKey == "" {
		return nil // the client's own copy is all there is
	}
	if g, ok := gossipedAdminKeyFile(); ok && g.PublicKey == akf.PublicKey {
		return nil
	}
	return distributeSealedKey(akf)
}
