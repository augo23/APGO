package main

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// The "Test" button's proxy hands the request to the node unchanged and
// returns its answer; a node without the endpoint gets a readable message.
func TestRendezvousTestProxy(t *testing.T) {
	dir, err := os.MkdirTemp("", "rvt")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "c.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var gotBody string
	var olderClient atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("/api/rendezvous-test", func(w http.ResponseWriter, r *http.Request) {
		if olderClient.Load() {
			http.NotFound(w, r)
			return
		}
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"level":"ok","message":"Working."}`))
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	old := controlSocket
	controlSocket = sock
	defer func() { controlSocket = old }()

	post := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/api/rendezvous-test",
			strings.NewReader(`{"server":"https://rv.example.com","kind":"basic","use_saved":true}`))
		r.Header.Set("X-Requested-With", "overlay-admin")
		w := httptest.NewRecorder()
		handleAPIRendezvousTest(w, r)
		return w
	}

	w := post()
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"level":"ok"`) {
		t.Fatalf("proxied answer: %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(gotBody, `"use_saved":true`) || !strings.Contains(gotBody, "rv.example.com") {
		t.Fatalf("node got %q", gotBody)
	}

	// An older client: no such endpoint.
	olderClient.Store(true)
	w = post()
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "too old") {
		t.Fatalf("older client: %d %s", w.Code, w.Body.String())
	}

	// No X-Requested-With: refused.
	r := httptest.NewRequest(http.MethodPost, "/api/rendezvous-test", strings.NewReader(`{}`))
	w = httptest.NewRecorder()
	handleAPIRendezvousTest(w, r)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("missing header: got %d", w.Code)
	}
}
