package main

// cliglue.go is what the `apgo` command line (cli.go) needs to know about this
// program: overlay-client is the node itself when it is started without
// arguments, and the command that talks to a running node otherwise. A router
// or a container has it as /usr/bin/apgo, a link to the same file.

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

// Where the node's control socket and log are on the systems APGO is packaged
// for: container, OpenWrt, pfSense, macOS.
var (
	cliSockets = []string{"/shared/control.sock", "/var/run/apgo/control.sock", "/Library/Application Support/APGO/control.sock"}
	cliLogs    = []string{"/shared/overlay-client.log", "/var/log/apgo.log", "/Library/Application Support/APGO/overlay-client.log"}
)

// cliFile is the file named by the environment variable, or the first of the
// usual ones that is there.
func cliFile(env string, usual []string) string {
	if v := os.Getenv(env); v != "" {
		return v
	}
	if home, err := os.UserHomeDir(); err == nil {
		usual = append(usual, filepath.Join(home, ".apgo", filepath.Base(usual[0])))
	}
	for _, p := range usual {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return usual[0]
}

func clientCLI() *cliHost {
	sock := cliFile("CONTROL_SOCKET", cliSockets)
	return &cliHost{
		ctl: func(other, method, path string, body []byte) (int, []byte, error) {
			if other == "" {
				other = sock
			}
			return ctlRequest(other, method, path, body)
		},
		where:   sock,
		start:   "Start it first (easy-deploy.sh, or the apgo service), or name its socket in CONTROL_SOCKET.",
		logFile: cliFile("LOG_FILE", cliLogs),
		logHelp: "On OpenWrt the log is in the system log: logread -e overlay-client",
	}
}

// ctlRequest makes one request to a node's control socket.
func ctlRequest(sock, method, path string, body []byte) (int, []byte, error) {
	cl := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "unix", sock)
		},
	}}
	req, err := http.NewRequest(method, "http://unix"+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := cl.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return resp.StatusCode, b, err
}
