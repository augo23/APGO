//go:build windows

package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// openVerified opens name itself, never what a link at name points to, and
// checks on the open handles that this is what happened:
//
//   - neither the file nor its directory is a reparse point (symlink,
//     junction or mount point);
//   - the file has no other name (a hard link would change that file too);
//   - the file really sits in that directory. A junction swapped in between
//     the two opens, or anywhere above, makes the final paths differ.
//
// Checking the path before opening it (removeIfLink) is not enough: the
// directory's owner can swap the file for a link in between.
func openVerified(name string, access, disposition uint32) (*os.File, error) {
	abs, err := filepath.Abs(name)
	if err != nil {
		return nil, err
	}
	// Holding the directory without FILE_SHARE_DELETE also keeps it from being
	// renamed or removed while the file is opened.
	// (An attributes-only handle would not: sharing is not enforced for those.)
	dir, err := createFile(filepath.Dir(abs), windows.FILE_LIST_DIRECTORY|windows.FILE_READ_ATTRIBUTES, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(dir)
	if _, err := handleInfo(dir, filepath.Dir(abs)); err != nil {
		return nil, err
	}
	h, err := createFile(abs, access, disposition, 0)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			windows.CloseHandle(h)
		}
	}()
	info, err := handleInfo(h, abs)
	if err != nil {
		return nil, err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		return nil, fmt.Errorf("%s is a directory", abs)
	}
	if info.NumberOfLinks > 1 {
		return nil, &hardLinkError{abs}
	}
	dirPath, err := finalPath(dir)
	if err != nil {
		return nil, err
	}
	filePath, err := finalPath(h)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(filepath.Clean(filepath.Dir(filePath)), filepath.Clean(dirPath)) {
		return nil, fmt.Errorf("%s leads to %s — refusing to use it", abs, filePath)
	}
	ok = true
	return os.NewFile(uintptr(h), name), nil
}

type hardLinkError struct{ path string }

func (e *hardLinkError) Error() string {
	return e.path + " is a hard link to another file — refusing to use it"
}

func createFile(path string, access, disposition, flags uint32) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	h, err := windows.CreateFile(p, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil,
		disposition, windows.FILE_ATTRIBUTE_NORMAL|windows.FILE_FLAG_OPEN_REPARSE_POINT|flags, 0)
	if err != nil {
		return 0, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return h, nil
}

// handleInfo returns the attributes of an open handle, or an error if it is a
// reparse point.
func handleInfo(h windows.Handle, path string) (windows.ByHandleFileInformation, error) {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return info, &os.PathError{Op: "stat", Path: path, Err: err}
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return info, fmt.Errorf("%s is a link or junction — refusing to use it", path)
	}
	return info, nil
}

func finalPath(h windows.Handle) (string, error) {
	buf := make([]uint16, windows.MAX_PATH)
	for {
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
		if err != nil {
			return "", err
		}
		if int(n) < len(buf) {
			return windows.UTF16ToString(buf[:n]), nil
		}
		buf = make([]uint16, n+1) // too small: n is the size needed
	}
}

// openStateFileForWrite opens name for writing, creating it if needed. A name
// that is a hard link is removed (the other file is untouched) and created
// afresh. The caller truncates.
func openStateFileForWrite(name string, _ os.FileMode) (*os.File, error) {
	f, err := openVerified(name, windows.GENERIC_WRITE, windows.OPEN_ALWAYS)
	if _, hard := err.(*hardLinkError); hard {
		if rerr := os.Remove(name); rerr != nil {
			return nil, fmt.Errorf("%w, and could not remove it: %v", err, rerr)
		}
		return openVerified(name, windows.GENERIC_WRITE, windows.CREATE_NEW)
	}
	return f, err
}

// readPlainStateFile is os.ReadFile for a file in the state or config directory.
// The client runs as SYSTEM there and the directory belongs to the user, so a
// link is refused: it could name a file the user may not read.
// keepOwner does nothing here: access follows the folder's permissions.
func keepOwner(string, os.FileInfo) {}

func readPlainStateFile(name string) ([]byte, error) {
	f, err := openVerified(name, windows.GENERIC_READ, windows.OPEN_EXISTING)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(f)
}

// pathOwnedSecurely on Windows only refuses links: the trust directory's
// protection is the SYSTEM/Administrators-only ACL the desktop installer sets
// on it (desktop/platform_windows.go), which this does not re-derive.
func pathOwnedSecurely(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if fi.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return fmt.Errorf("%s is a link or junction", path)
	}
	return nil
}
