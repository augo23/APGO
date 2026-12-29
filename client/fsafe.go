package main

// Link-safe access to state files.
//
// On macOS and Windows desktops the client runs as root / SYSTEM but keeps its
// state in the logged-in user's ~/.apgo, a directory that any program running
// as that user can modify. Plain os.WriteFile and os.ReadFile follow links
// there, so a user-level process could plant
// `~/.apgo/provisions.json.tmp -> /etc/...` and have the privileged client
// overwrite an arbitrary system file, or plant `trackers.txt` as a link to a
// file only root can read and get its contents back through the panel.
//
// Writes never go through a link: openStateFileForWrite (one per platform)
// opens the file itself, checks what it really opened, and only then lets it
// be truncated. Hard links count too. They are not links to Lstat or
// O_NOFOLLOW, but writing to one changes the other file.
//
// Reads go through readPlainStateFile, which refuses a file the directory's owner
// could not have read themselves.

import (
	"fmt"
	"os"
	"path/filepath"
)

// writePlainNoFollow is os.WriteFile that never writes through a link. State
// files go through writeFileNoFollow (statekey.go), which encrypts first.
func writePlainNoFollow(name string, data []byte, perm os.FileMode) error {
	if err := removeIfLink(name); err != nil {
		return err
	}
	f, err := openStateFileForWrite(name, perm)
	if err != nil {
		return err
	}
	werr := f.Truncate(0)
	if werr == nil {
		_, werr = f.Write(data)
	}
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	return werr
}

// mkdirAllNoLink is os.MkdirAll that refuses a result (or parent) that is a
// symlink or junction, so files are never created inside a redirected dir.
func mkdirAllNoLink(dir string, perm os.FileMode) error {
	if err := os.MkdirAll(dir, perm); err != nil {
		return err
	}
	for _, d := range []string{dir, filepath.Dir(dir)} {
		fi, err := os.Lstat(d)
		if err != nil {
			return err
		}
		if !fi.IsDir() || fi.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
			return fmt.Errorf("%s is not a plain directory (symlink or junction?) — refusing to write into it", d)
		}
	}
	return nil
}

// removeIfLink deletes name if it is a symlink (or, on Windows, a junction or
// other reparse point, which Go reports as ModeIrregular). Removing a link
// deletes the link itself, never its target.
func removeIfLink(name string) error {
	fi, err := os.Lstat(name)
	if err != nil || fi.Mode()&(os.ModeSymlink|os.ModeIrregular) == 0 {
		return nil
	}
	if err := os.Remove(name); err != nil {
		return fmt.Errorf("%s is a link and could not be removed: %w", name, err)
	}
	return nil
}
