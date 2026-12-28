package main

import (
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// The panel polls the control socket every few seconds, so a call that leaves
// its connection open leaks thousands of them in an afternoon.
func TestControlCallsCloseTheirConnection(t *testing.T) {
	dir, err := os.MkdirTemp("", "ctl") // t.TempDir is too long for a unix socket on macOS
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "c.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var open atomic.Int64
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("{}")) }),
		ConnState: func(_ net.Conn, s http.ConnState) {
			switch s {
			case http.StateNew:
				open.Add(1)
			case http.StateClosed:
				open.Add(-1)
			}
		},
	}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	for i := 0; i < 20; i++ {
		if code, _, err := ctlDoOn(sock, "GET", "/api/info", nil); err != nil || code != http.StatusOK {
			t.Fatalf("call %d: code %d, err %v", i, code, err)
		}
	}
	for end := time.Now().Add(3 * time.Second); open.Load() != 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("%d of 20 connections still open", open.Load())
		}
	}
}
