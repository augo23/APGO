package main

import (
	"encoding/json"
	"net"
	"net/http"
	"os"
	"sync"
	"testing"
)

// sealedStore is a local client that stores the sealed admin key by epoch,
// as the real one does, and can be told to fail.
type sealedStore struct {
	mu        sync.Mutex
	held      adminKeyFile
	refuse    bool // reject the new blob
	loseReply bool // store it, but answer with an error
}

func (s *sealedStore) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch r.URL.Path {
	case "/api/join-info":
		_, _ = w.Write([]byte(`{"network_name":"n","psk":"base64:AAAA"}`))
	case "/api/info":
		_ = json.NewEncoder(w).Encode(map[string]string{"admin_key_fp": adminKeyFingerprintB64(s.held.PublicKey)})
	case "/api/admin-key-sealed":
		if r.Method != http.MethodPost {
			_ = json.NewEncoder(w).Encode(s.held)
			return
		}
		var akf adminKeyFile
		_ = json.NewDecoder(r.Body).Decode(&akf)
		if s.refuse || akf.Epoch < s.held.Epoch {
			http.Error(w, "no", http.StatusConflict)
			return
		}
		s.held = akf
		if s.loseReply {
			http.Error(w, "lost", http.StatusBadGateway)
		}
	default:
		_, _ = w.Write([]byte("{}"))
	}
}

// A password change either happens everywhere or nowhere: a failed one must
// leave the old password usable for the retry, not split the network in two.
func TestAdminPasswordChangeIsAllOrNothing(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "rot") // short: unix socket path limit
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	old := controlSocket
	controlSocket = dir + "/c.sock"
	t.Cleanup(func() { controlSocket = old })
	t.Setenv("ADMIN_KEY_FILE", dir+"/admin.key")
	ln, err := net.Listen("unix", controlSocket)
	if err != nil {
		t.Fatal(err)
	}
	st := &sealedStore{}
	srv := &http.Server{Handler: st}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	netIDCache.Lock()
	netIDCache.id = ""
	netIDCache.Unlock()
	t.Cleanup(func() { netIDCache.Lock(); netIDCache.id = ""; netIDCache.Unlock() })

	const pw1, pw2, pw3 = "first-password", "second-password", "third-password"
	if _, err := genAdminKey(pw1); err != nil {
		t.Fatal(err)
	}
	opens := func(akf adminKeyFile, pw string) bool { _, err := openSeed(akf, pw); return err == nil }
	set := func(refuse, lose bool) { st.mu.Lock(); st.refuse, st.loseReply = refuse, lose; st.mu.Unlock() }
	onDisk := func() adminKeyFile { akf, _ := loadAdminKeyFileRaw(); return akf }

	set(true, false)
	if err := changeAdminPassword(pw1, pw2); err == nil {
		t.Fatal("a refused change was reported as done")
	}
	if !opens(onDisk(), pw1) || !opens(st.held, pw1) {
		t.Fatal("a failed change left the two copies on different passwords")
	}
	set(false, false)
	if err := changeAdminPassword(pw1, pw2); err != nil {
		t.Fatalf("retry with the old password: %v", err)
	}
	if !opens(onDisk(), pw2) || !opens(st.held, pw2) || opens(st.held, pw1) {
		t.Fatal("the change did not reach both copies")
	}
	set(false, true)
	if err := changeAdminPassword(pw2, pw3); err != nil {
		t.Fatalf("stored, but only the reply was lost: %v", err)
	}
	if !opens(onDisk(), pw3) || !opens(st.held, pw3) {
		t.Fatal("copies differ after a lost reply")
	}

	// Left over from an older version: the change was saved on this machine
	// only. Using the key brings the network up to date.
	set(false, false)
	older := onDisk()
	if err := changeAdminPassword(pw3, pw1); err != nil {
		t.Fatal(err)
	}
	st.mu.Lock()
	st.held = older
	st.mu.Unlock()
	if akf, ok := currentAdminKeyFile(); !ok || !opens(akf, pw1) || !opens(st.held, pw1) {
		t.Fatal("the newer local copy was not distributed")
	}
}
