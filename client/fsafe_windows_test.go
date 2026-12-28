//go:build windows

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestStateFilesAndReparsePoints(t *testing.T) {
	root := t.TempDir()
	dir, target := filepath.Join(root, "state"), filepath.Join(root, "target")
	for _, d := range []string{dir, target} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// Plain files: create, then rewrite shorter, then read back.
	p := filepath.Join(dir, "s.json")
	for _, v := range []string{"a long first version", "short"} {
		if err := writeFileNoFollow(p, []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
		if b, err := readStateFile(p); err != nil || string(b) != v {
			t.Fatalf("got %q, %v; want %q", b, err, v)
		}
	}
	if _, err := readStateFile(filepath.Join(dir, "missing")); !os.IsNotExist(err) {
		t.Fatalf("missing file: %v", err)
	}
	if _, err := readStateFile(filepath.Join(root, "nodir", "missing")); !os.IsNotExist(err) {
		t.Fatalf("missing directory: %v", err)
	}

	// Hard link: the other file keeps its content.
	victim := filepath.Join(target, "victim")
	_ = os.WriteFile(victim, []byte("system file"), 0o600)
	hard := filepath.Join(dir, "hard.tmp")
	if err := os.Link(victim, hard); err != nil {
		t.Fatal(err)
	}
	if _, err := readStateFile(hard); err == nil {
		t.Error("read through a hard link")
	}
	if err := writeFileNoFollow(hard, []byte("state"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "system file" {
		t.Errorf("hard link target overwritten with %q", b)
	}

	// Junction as the state directory (needs no privilege to create).
	junction := filepath.Join(root, "junction")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", junction, target).CombinedOutput(); err != nil {
		t.Skipf("mklink /J: %v %s", err, out)
	}
	if err := writeFileNoFollow(filepath.Join(junction, "victim"), []byte("x"), 0o600); err == nil {
		t.Error("wrote through a junction")
	}
	if b, _ := os.ReadFile(victim); string(b) != "system file" {
		t.Errorf("junction target overwritten with %q", b)
	}
}
