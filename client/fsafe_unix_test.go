//go:build !windows

package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// A state file replaced by a link (symbolic or hard) must never pass a write
// on to the file it leads to.
func TestWriteStateFileNeverWritesThroughLinks(t *testing.T) {
	for name, link := range map[string]func(old, new string) error{"symlink": os.Symlink, "hard link": os.Link} {
		dir := t.TempDir()
		victim, planted := filepath.Join(dir, "victim"), filepath.Join(dir, "state.json.tmp")
		if err := os.WriteFile(victim, []byte("system file"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := link(victim, planted); err != nil {
			t.Fatal(err)
		}
		if err := writeFileNoFollow(planted, []byte("state"), 0o600); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if b, _ := os.ReadFile(victim); string(b) != "system file" {
			t.Errorf("%s: the linked file was overwritten with %q", name, b)
		}
		if b, _ := os.ReadFile(planted); string(b) != "state" {
			t.Errorf("%s: state = %q", name, b)
		}
	}
	// Plain rewrite: shorter content must not leave the old tail behind.
	p := filepath.Join(t.TempDir(), "s")
	for _, v := range []string{"a long first version", "short"} {
		if err := writeFileNoFollow(p, []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
		if b, _ := os.ReadFile(p); string(b) != v {
			t.Errorf("got %q, want %q", b, v)
		}
	}
	// A FIFO must be refused, not waited on.
	fifo := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skip(err)
	}
	if err := writeFileNoFollow(fifo, []byte("x"), 0o600); err == nil {
		t.Error("wrote to a FIFO")
	}
}

// Read as root (euid 0 is passed in) from a directory a user owns: the user's
// own files and links to them are fine, links to somebody else's are not.
func TestReadStateFileRefusesForeignLinks(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("needs a directory that is not root's")
	}
	dir := t.TempDir()
	own := filepath.Join(dir, "own")
	if err := os.WriteFile(own, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	ownLink, foreign := filepath.Join(dir, "own-link"), filepath.Join(dir, "foreign")
	_ = os.Symlink(own, ownLink)
	_ = os.Symlink("/etc/hosts", foreign) // root's, readable, so only the check can refuse it
	for _, p := range []string{own, ownLink} {
		if b, err := readStateFileAs(p, 0); err != nil || string(b) != "mine" {
			t.Errorf("%s: %q, %v", p, b, err)
		}
	}
	if b, err := readStateFileAs(foreign, 0); err == nil {
		t.Errorf("read %d bytes of another user's file through a link", len(b))
	}
	if _, err := readStateFileAs(foreign, os.Getuid()); err != nil {
		t.Errorf("an unprivileged client gains nothing, so it may follow links: %v", err)
	}
	if _, err := readStateFileAs(filepath.Join(dir, "missing"), 0); !os.IsNotExist(err) {
		t.Errorf("missing file: %v", err)
	}
}

func TestTrackerFileShowsOnlyTrackerURLs(t *testing.T) {
	old := gTrackerFile
	defer func() { gTrackerFile = old }()
	gTrackerFile = filepath.Join(t.TempDir(), "trackers.txt")
	_ = os.WriteFile(gTrackerFile, []byte("root:$6$hash:0:0\nudp://t.example:80/announce\nsecret = x\n"), 0o600)
	got := loadTrackerList(&ClientConfig{})
	if len(got) != 1 || got[0] != "udp://t.example:80/announce" {
		t.Fatalf("got %q", got)
	}
}
