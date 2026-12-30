//go:build !linux

package main

import "github.com/getlantern/systray"

// The tray icon and its menu. Linux has its own version (tray_linux.go).
type trayItem = systray.MenuItem

func runTray(onReady func()) {
	systray.Run(func() {
		systray.SetTemplateIcon(iconPNG(), iconPNG())
		systray.SetTooltip("APGO overlay")
		onReady()
	}, func() {})
}

func quitTray()         { systray.Quit() }
func addTraySeparator() { systray.AddSeparator() }

func addTrayItem(title, tip string) *trayItem { return systray.AddMenuItem(title, tip) }

func addTrayCheckbox(title, tip string, on bool) *trayItem {
	return systray.AddMenuItemCheckbox(title, tip, on)
}

// startedOtherwise is about Linux only (tray_linux.go).
func startedOtherwise(argv []string) ([]string, bool) { return argv, false }
