//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// cliOSCommands: the installers use "path add" and "path remove".
func cliOSCommands() []cliCommand {
	return []cliCommand{{"This computer", "path", "add|remove", "let every new terminal find the apgo command", "", `
For all users if it runs as administrator, for you otherwise.`, cliPath}}
}

func cliPath(c *cliRun, args []string) error {
	if len(args) != 1 || args[0] != "add" && args[0] != "remove" {
		return cliUsage("write it as: apgo path add   or   apgo path remove")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	add, dir := args[0] == "add", filepath.Dir(exe)
	machine, user := pathKey{registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Session Manager\Environment`}, pathKey{registry.CURRENT_USER, `Environment`}
	if err = machine.set(dir, add); errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		err = user.set(dir, add)
	} else if err == nil && !add {
		err = user.set(dir, false)
	}
	if err != nil {
		return fmt.Errorf("PATH was not changed: %w", err)
	}
	// Explorer then gives the new PATH to the terminals it starts.
	name, _ := windows.UTF16PtrFromString("Environment")
	const hwndBroadcast, wmSettingChange, abortIfHung, waitMs = 0xffff, 0x1a, 2, 3000
	_, _, _ = windows.NewLazySystemDLL("user32.dll").NewProc("SendMessageTimeoutW").
		Call(hwndBroadcast, wmSettingChange, 0, uintptr(unsafe.Pointer(name)), abortIfHung, waitMs, 0)
	c.sayf("Done. It counts in terminals that are opened from now on.")
	return nil
}

type pathKey struct {
	root registry.Key
	path string
}

func (k pathKey) set(dir string, add bool) error {
	key, err := registry.OpenKey(k.root, k.path, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer key.Close()
	old, kind, err := key.GetStringValue("Path")
	if err != nil && !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	path, changed := withPathEntry(old, dir, add)
	if !changed {
		return nil
	}
	if kind == registry.SZ {
		return key.SetStringValue("Path", path)
	}
	return key.SetExpandStringValue("Path", path)
}
