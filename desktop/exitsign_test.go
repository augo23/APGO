package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeSigningClient serves the sealed admin key and this node's identity, and
// records any node-config record posted to it.
type fakeSigningClient struct {
	mu     sync.Mutex
	posted []SignedNodeConfig
}

func startFakeSigningClient(t *testing.T, akf adminKeyFile, selfPub string) *fakeSigningClient {
	t.Helper()
	isolateControlSocket(t)
	ln, err := net.Listen("unix", controlSocket())
	if err != nil {
		t.Fatal(err)
	}
	fc := &fakeSigningClient{}
	sealed, _ := json.Marshal(akf)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/admin-key-sealed":
			_, _ = w.Write(sealed)
		case "/api/info":
			_, _ = w.Write([]byte(`{"public_key":"` + selfPub + `","exit_node":false}`))
		case "/api/node-config":
			b, _ := io.ReadAll(r.Body)
			var c SignedNodeConfig
			_ = json.Unmarshal(b, &c)
			fc.mu.Lock()
			fc.posted = append(fc.posted, c)
			fc.mu.Unlock()
			_, _ = w.Write([]byte(`{"ok":true}`))
		default:
			http.NotFound(w, r)
		}
	})}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close(); _ = os.Remove(controlSocket()) })
	return fc
}

// sealedTestAdminKey builds an admin key blob sealed with password.
func sealedTestAdminKey(t *testing.T, password string) (adminKeyFile, []byte) {
	t.Helper()
	seed := make([]byte, adminSignSeedSize())
	_, _ = rand.Read(seed)
	pub, err := adminPubFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	const iter = 1000 // decryptSeed honours the blob's own count; keep the test fast
	dk := pbkdf2SHA256([]byte(password), salt, iter, 32)
	nonce, sealed, err := aesgcmSeal(dk, seed)
	if err != nil {
		t.Fatal(err)
	}
	return adminKeyFile{
		Version:   1,
		PublicKey: base64.StdEncoding.EncodeToString(pub),
		Salt:      base64.StdEncoding.EncodeToString(salt),
		Iter:      iter,
		Nonce:     base64.StdEncoding.EncodeToString(nonce),
		Sealed:    base64.StdEncoding.EncodeToString(sealed),
		Epoch:     time.Now().UnixNano(),
	}, pub
}

// Switching Internal exit node on publishes an admin-signed record for this
// computer, and only with the right password.
func TestExitNodeSettingIsSignedByAdmin(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	const pw = "correct horse battery staple"
	akf, pub := sealedTestAdminKey(t, pw)
	self := base64.StdEncoding.EncodeToString(make([]byte, 32))
	fc := startFakeSigningClient(t, akf, self)

	if err := publishExitNodeSetting(true, ""); err != errExitPasswordNeeded {
		t.Fatalf("no password: want errExitPasswordNeeded, got %v", err)
	}
	if err := publishExitNodeSetting(true, "wrong password"); err == nil || !strings.Contains(err.Error(), "incorrect admin password") {
		t.Fatalf("wrong password: got %v", err)
	}
	if len(fc.posted) != 0 {
		t.Fatal("nothing may be published without the right password")
	}

	if err := publishExitNodeSetting(true, pw); err != nil {
		t.Fatal(err)
	}
	if len(fc.posted) != 1 {
		t.Fatalf("want one published record, got %d", len(fc.posted))
	}
	rec := fc.posted[0]
	if rec.PubKey != self || rec.ExitNode == nil || !*rec.ExitNode {
		t.Fatalf("record is not exit_node=true for this computer: %+v", rec)
	}
	pk, err := adminSig.UnmarshalBinaryPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	sig, _ := base64.StdEncoding.DecodeString(rec.Sig)
	if !adminSig.Verify(pk, []byte(canonicalNodeConfig(rec)), sig, nil) {
		t.Fatal("the published record does not verify against the admin key")
	}
}
