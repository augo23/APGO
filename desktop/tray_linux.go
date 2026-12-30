package main

// tray_linux.go is how the app shows itself on a Linux desktop.
//
// The icon goes through D-Bus (StatusNotifierItem), without any toolkit, so one
// program serves every desktop. KDE, XFCE, Cinnamon, MATE, LXQt and Budgie show
// such icons. GNOME does only with the AppIndicator extension, which Ubuntu
// ships, and a bare window manager needs a bar that has a tray.
//
// So nothing depends on the icon. Opening APGO from the applications menu opens
// the panel in the browser, and the panel can do what the menu does. The menu
// entry also carries the most used actions (linux/org.apgo.desktop.desktop).

import (
	"bufio"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"fyne.io/systray"
)

type trayItem = systray.MenuItem

func addTraySeparator() { systray.AddSeparator() }

func addTrayItem(title, tip string) *trayItem { return systray.AddMenuItem(title, tip) }

func addTrayCheckbox(title, tip string, on bool) *trayItem {
	return systray.AddMenuItemCheckbox(title, tip, on)
}

func runTray(onReady func()) {
	systray.Run(func() {
		systray.SetIcon(iconColourPNG())
		systray.SetTitle("APGO") // the name in the desktop's tray settings
		systray.SetTooltip("APGO overlay")
		onReady()
		go answerStarts(appInstance)
		safeGo("start", func() {
			if u := doWish(startWish); u != "" {
				openBrowser(u)
			}
		})
	}, func() {})
}

// quitTray ends the app. systray.Quit would crash where there is no D-Bus.
func quitTray() {
	if appInstance != nil {
		_ = appInstance.Close() // removes the socket
	}
	os.Exit(0)
}

// --- started again -----------------------------------------------------------

// What a start of the app asks for. "--tray" is the start at login: no window.
var wishes = map[string]bool{"--open": true, "--settings": true, "--connect": true,
	"--disconnect": true, "--quit": true, "--tray": true}

var (
	startWish   = "--open"
	appInstance net.Listener
)

// startedOtherwise handles the starts that are not the app itself: the part that
// runs as root (system_linux.go), and a second start, which passes its wish on to
// the app that runs already. Otherwise it returns the arguments without the wish,
// which is no command.
func startedOtherwise(argv []string) (rest []string, done bool) {
	if len(argv) == 0 || filepath.Base(argv[0]) == "apgo" {
		return argv, false
	}
	if len(argv) > 1 && argv[1] == "system" {
		os.Exit(runSystem(argv[2:]))
	}
	if len(argv) > 2 || len(argv) == 2 && !wishes[argv[1]] {
		return argv, false // a command
	}
	if len(argv) == 2 {
		startWish = argv[1]
	}
	ln, err := claimInstance(instanceSocket())
	if err == nil {
		appInstance = ln
		return argv[:1], startWish == "--quit"
	}
	if !errors.Is(err, errAppRuns) {
		log.Printf("[app] cannot tell whether APGO runs already: %v", err)
		return argv[:1], startWish == "--quit"
	}
	u, err := passWish(instanceSocket(), startWish)
	if err != nil {
		notify("APGO is running but does not answer. End it (pkill -x APGO) and open it again.")
	} else if u != "" {
		openBrowserWait(u)
	}
	return nil, true
}

func instanceSocket() string {
	if d := os.Getenv("XDG_RUNTIME_DIR"); d != "" {
		return filepath.Join(d, "apgo-app.sock")
	}
	return filepath.Join(appDir(), "app.sock")
}

var errAppRuns = errors.New("APGO runs already")

// claimInstance makes this process the app. The lock decides: it goes with the
// process, so a socket left by a crash is known to be stale.
func claimInstance(sock string) (net.Listener, error) {
	l, err := os.OpenFile(sock+".lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(l.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		l.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, errAppRuns
		}
		return nil, err
	}
	instanceLock = l // open for as long as the app runs
	_ = os.Remove(sock)
	return net.Listen("unix", sock)
}

var instanceLock *os.File

// passWish hands wish to the running app. The answer is a page to open: this
// process opens it, because the desktop lets the program the user just clicked
// put a window in front.
func passWish(sock, wish string) (string, error) {
	var c net.Conn
	var err error
	for i := 0; i < 25; i++ { // the other one may just be starting
		if c, err = net.Dial("unix", sock); err == nil {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err != nil {
		return "", err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := fmt.Fprintln(c, wish); err != nil {
		return "", err
	}
	s, err := bufio.NewReader(c).ReadString('\n')
	return strings.TrimSpace(s), err
}

func answerStarts(ln net.Listener) {
	if ln == nil {
		return
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		safeGo("second start", func() {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			s, err := bufio.NewReader(c).ReadString('\n')
			if err != nil {
				return
			}
			fmt.Fprintln(c, doWish(strings.TrimSpace(s)))
		})
	}
}

// doWish starts what a start of the app asked for, and returns the page to open.
func doWish(wish string) string {
	switch wish {
	case "--open":
		return panelURL("/")
	case "--settings":
		return panelURL("/settings")
	case "--connect":
		safeGo("connect", doConnect)
	case "--disconnect":
		safeGo("disconnect", doDisconnect)
	case "--quit":
		time.AfterFunc(200*time.Millisecond, quitTray)
	}
	return ""
}

// --- the browser -------------------------------------------------------------

func openBrowser(url string) { safeGo("open browser", func() { openBrowserWait(url) }) }

func openBrowserWait(url string) {
	if url == "" {
		return
	}
	if err := exec.Command("xdg-open", url).Run(); err != nil {
		log.Printf("[app] xdg-open: %v", err)
		notify("Open this address in your browser: " + url)
	}
}
