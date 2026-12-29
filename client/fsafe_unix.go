//go:build !windows

package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// openStateFileForWrite opens name for writing without following a link in
// its last component. A name that is a hard link to another file is removed
// (only that name goes, not the file) and created afresh. The caller truncates.
func openStateFileForWrite(name string, perm os.FileMode) (*os.File, error) {
	// O_NONBLOCK: a planted FIFO must fail, not hang the client.
	const flags = os.O_WRONLY | os.O_CREATE | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	f, err := os.OpenFile(name, flags, perm)
	if err != nil {
		return nil, err
	}
	st, err := fileStat(f)
	if err != nil {
		f.Close()
		return nil, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		f.Close()
		return nil, fmt.Errorf("%s is not a regular file — refusing to write to it", name)
	}
	if st.Nlink <= 1 {
		return f, nil
	}
	f.Close()
	if err := os.Remove(name); err != nil {
		return nil, fmt.Errorf("%s is a hard link and could not be removed: %w", name, err)
	}
	return os.OpenFile(name, flags|os.O_EXCL, perm)
}

func fileStat(f *os.File) (syscall.Stat_t, error) {
	var st syscall.Stat_t
	fi, err := f.Stat()
	if err != nil {
		return st, err
	}
	p, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return st, errors.New("no file ownership information")
	}
	return *p, nil
}

// readPlainStateFile is os.ReadFile for a file in the state or config directory.
// When root reads from a directory that belongs to somebody else, the file
// must be one that person could have read anyway, or a file that really lives
// there (root's own state). Symlinks stay allowed under that rule, and
// everywhere root owns the directory: Kubernetes mounts are made of them.
func readPlainStateFile(name string) ([]byte, error) { return readStateFileAs(name, os.Geteuid()) }

// keepOwner gives a file root rewrote back to whoever owned it.
func keepOwner(name string, was os.FileInfo) {
	if st, ok := was.Sys().(*syscall.Stat_t); ok && os.Geteuid() == 0 {
		_ = os.Lchown(name, int(st.Uid), int(st.Gid))
	}
}

func readStateFileAs(name string, euid int) ([]byte, error) {
	if euid != 0 {
		return os.ReadFile(name)
	}
	var dir syscall.Stat_t
	if err := syscall.Lstat(filepath.Dir(name), &dir); err != nil {
		return nil, &os.PathError{Op: "lstat", Path: filepath.Dir(name), Err: err}
	}
	if dir.Uid == 0 {
		return os.ReadFile(name)
	}
	linked := false
	f, err := os.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.EMLINK) { // EMLINK: FreeBSD
		linked = true
		f, err = os.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := fileStat(f)
	if err != nil {
		return nil, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return nil, fmt.Errorf("%s is not a regular file — refusing to read it", name)
	}
	if st.Uid != dir.Uid && (linked || st.Nlink > 1) {
		return nil, fmt.Errorf("%s is a link to a file that belongs to another user — refusing to read it", name)
	}
	return io.ReadAll(f)
}

// pathOwnedSecurely reports an error unless path is owned by root or by this
// process's user, and is not writable by group or others. A symlink is never
// accepted. Used for the zero-trust trust directory (zttrust.go).
func pathOwnedSecurely(path string) error {
	var st syscall.Stat_t
	if err := syscall.Lstat(path, &st); err != nil {
		return err
	}
	if st.Mode&syscall.S_IFMT == syscall.S_IFLNK {
		return fmt.Errorf("%s is a symlink", path)
	}
	if st.Uid != 0 && int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("%s is owned by uid %d, not root", path, st.Uid)
	}
	if st.Mode&0o022 != 0 {
		return fmt.Errorf("%s is writable by group or others (mode %o)", path, st.Mode&0o777)
	}
	return nil
}
