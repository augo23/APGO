package main

// cliglue.go is what the `apgo` command line (cli.go, clipanel.go) needs to know
// about this program: in the container the dashboard runs as overlay-admin, and
// apgo is a link to the same file.

import (
	"errors"
	"io"
	"log"
	"net/http"
	"strings"
)

func panelCLI() *cliHost {
	log.SetOutput(io.Discard) // the handlers' notes for the container log
	mux := panelMux()
	return &cliHost{
		ctl: func(sock, method, path string, body []byte) (int, []byte, error) {
			if sock == "" {
				sock = controlSocket
			}
			return ctlOn(sock, method, path, body)
		},
		panel: cliPanel(mux, func(r *http.Request) {
			r.AddCookie(&http.Cookie{Name: "sid", Value: sessions.create()})
		}),
		where:    controlSocket,
		start:    "Is the overlay-client container running? See: podman ps (or docker ps)",
		logFile:  logFile,
		commands: cliPanelCommands(),
		exitNode: cliSignedOrLocalExitNode,
		finish:   background.Wait,
	}
}

func cliCanCreate(c *cliRun) error {
	i, err := c.info()
	if err == nil && !i.yes("needs_setup") {
		err = errors.New("this device is on a network already. For a second one next to it: apgo network create")
	}
	return err
}

func cliCreateNetwork(c *cliRun, n cliNewNetwork) error {
	created, err := createNetwork(n.Name, n.Password, n.Password)
	if err != nil {
		return err
	}
	if err := setUpNode(map[string]any{
		"network_name": created.Name, "psk": created.PSK, "admin_key_fp": created.adminFP(), "zero_trust": true,
		"overlay_cidr": strings.TrimSpace(n.CIDR), "friendly_name": strings.TrimSpace(n.DeviceName), "post_quantum": true,
	}); err != nil {
		created.discard()
		return err
	}
	created.finishWhenConnected(n.Password)
	return nil
}

// cliSignedOrLocalExitNode uses the admin's setting where this device can sign
// it. Without an admin key on the network, the switch on the node itself is all
// there is.
func cliSignedOrLocalExitNode(c *cliRun, on bool) error {
	if canSignAdmin() {
		return cliSignedExitNode(c, on)
	}
	if err := c.post("/api/exit-node", map[string]bool{"exit_node": on}, nil); err != nil {
		return err
	}
	c.sayf("Exit node: %s, until this device restarts. To keep it, set EXIT_NODE=1.", cliOnOff(on))
	return nil
}
