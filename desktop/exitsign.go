package main

// exitsign.go makes "Internal exit node" and "Public exit node" in Settings
// ADMIN settings.
//
// Whether a computer carries other devices' internet traffic is a network
// decision, so the switch is published the same way the dashboard's per-node
// settings are: as an admin-signed record for this computer, which every node
// stores and gossips. Changing it asks for the network admin password (or uses
// this computer's admin-device key under zero trust, ztsign.go). A plain local
// switch was overridden by any older admin record for this computer, so the
// exit turned itself off seconds after every start.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

var errExitPasswordNeeded = errors.New("this is a network admin setting: enter the network admin password to change it")

// publishExitNodeSetting signs exit_node=on for this computer.
func publishExitNodeSetting(on bool, password string) error {
	pub, err := publishOwnSetting("Internal exit node", SignedNodeConfig{ExitNode: &on}, password)
	if err == nil {
		ztFollowExit(password, pub, &on) // zero trust: the certificate has to allow it
	}
	return err
}

// publishPublicExitSetting signs public_exit=on for this computer. Under zero
// trust that signature is what allows it to serve strangers.
func publishPublicExitSetting(on bool, password string) error {
	_, err := publishOwnSetting("Public exit node", SignedNodeConfig{PublicExit: &on}, password)
	return err
}

// publishOwnSetting signs c for this computer, keeping every other field of its
// existing record, and hands it to the running client, which applies it and
// floods it to the network. name is the setting's name on the page.
func publishOwnSetting(name string, c SignedNodeConfig, password string) (pub string, err error) {
	if !canSignAdmin() {
		return "", errors.New(name + " is a network admin setting, and this computer holds no admin key. " +
			"Change it from an admin panel, or create or import the admin key in Settings")
	}
	if password == "" && passwordNeeded(false) {
		return "", fmt.Errorf("%s: %w", name, errExitPasswordNeeded)
	}
	if pub, err = runningNodePubKey(); err != nil {
		return "", err
	}
	c.PubKey = pub
	if code, b, err := ctlDo("GET", "/api/node-config-record?pubkey="+url.QueryEscape(pub), nil); err == nil && code == http.StatusOK {
		var prev SignedNodeConfig
		if json.Unmarshal(b, &prev) == nil && prev.PubKey == pub {
			c = mergeNodeConfig(prev, c)
		}
	}
	rec, err := signNodeConfig(password, c)
	if err == errWrongPassword {
		return "", errors.New("incorrect admin password — " + name + " was not changed")
	}
	if err != nil {
		return "", fmt.Errorf("signing the exit node setting failed: %v", err)
	}
	body, _ := json.Marshal(rec)
	code, resp, err := ctlDo("POST", "/api/node-config", body)
	if err != nil {
		return "", fmt.Errorf("the client is not running, so the exit node setting could not be published: %v", err)
	}
	if code != http.StatusOK {
		return "", fmt.Errorf("the client refused the exit node setting: %s", strings.TrimSpace(string(resp)))
	}
	return pub, nil
}

// runningNodePubKey is this computer's node key, as the running client
// reports it.
func runningNodePubKey() (string, error) {
	code, b, err := ctlDo("GET", "/api/info", nil)
	if err != nil || code != http.StatusOK {
		return "", errors.New("connect first: the exit node setting is signed for this computer's node key, which the running client provides")
	}
	var info struct {
		PublicKey string `json:"public_key"`
	}
	if json.Unmarshal(b, &info) != nil || info.PublicKey == "" {
		return "", errors.New("the running client did not report its node key")
	}
	return info.PublicKey, nil
}

// runningExitNode is the exit-node mode the running client actually has
// (admin records included); ok is false when no client answers.
func runningExitNode() (on, ok bool) {
	code, b, err := ctlDo("GET", "/api/info", nil)
	if err != nil || code != http.StatusOK {
		return false, false
	}
	var st struct {
		ExitNode *bool `json:"exit_node"`
	}
	if json.Unmarshal(b, &st) != nil || st.ExitNode == nil {
		return false, false
	}
	return *st.ExitNode, true
}

// publicExitLive is what the running client says about its public exit.
type publicExitLive struct {
	Enabled bool   `json:"enabled"`
	Waiting string `json:"waiting"` // switched on, but not allowed yet
}

// runningPublicExit is that state; ok is false when no client answers.
func runningPublicExit() (st publicExitLive, ok bool) {
	code, b, err := ctlDo("GET", "/api/public-exit", nil)
	if err != nil || code != http.StatusOK || json.Unmarshal(b, &st) != nil {
		return publicExitLive{}, false
	}
	return st, true
}
