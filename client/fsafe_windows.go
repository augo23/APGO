//go:build windows

package main

import (
	"fmt"
	"os"
)

// Windows has no O_NOFOLLOW; removeIfLink (which sees symlinks and
// junctions via Lstat) is the protection there.
const oNoFollow = 0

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
