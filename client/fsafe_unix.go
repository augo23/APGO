//go:build !windows

package main

import (
	"fmt"
	"os"
	"syscall"
)

const oNoFollow = syscall.O_NOFOLLOW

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
