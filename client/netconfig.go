package main

// netconfig.go implements admin-signed rotation of the network NAME and PSK.
// This is the "the network was compromised — rotate everything" lever: an admin
// (with the password) signs a new {network_name, psk, epoch}; it floods the mesh
// inside the existing encrypted tunnel; every node persists it and restarts to
// reconnect under the new identity. Combined with admission control + revocation,
// a compromised/removed device does not receive the new config and is shut out.
//
// Offline nodes miss the change and must be reconfigured (or re-scan a new QR).

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strings"
	"sync/atomic"
	"time"
)

// SignedNetworkConfig is the admin-signed network identity. canonicalNetConfig
// defines the signed bytes (must match the admin signer byte-for-byte).
type SignedNetworkConfig struct {
	NetworkName string `json:"network_name"`
	PSK         string `json:"psk"` // "base64:..."
	Epoch       int64  `json:"epoch"`
	Ts          int64  `json:"ts"`
	Sig         string `json:"sig"`
}

func canonicalNetConfig(name, psk string, epoch, ts int64) string {
	return fmt.Sprintf("OVLYNETCFG1|%s|%s|%d|%d", name, psk, epoch, ts)
}

// currentNetEpoch is the epoch of the applied/persisted network config (0 = the
// original file/env config). Guards against replaying older rotations. Atomic:
// written by gossip/control handlers on different goroutines while others read.
var currentNetEpoch atomic.Int64

func netConfigFilePath() string {
	if p := os.Getenv("NETCONFIG_FILE"); p != "" {
		return p
	}
	return "/state/netconfig.json"
}

// netConfigBase identifies the network this node is CONFIGURED for, before any
// rotation. The rotation it adopts is kept with that, in a file of its own:
// once somebody configures the node for another network, the rotation of the
// earlier one must not pull it back there.
var netConfigBase string

func netConfigBasePath() string { return netConfigFilePath() + ".base" }

func networkBaseID(name, psk string) string {
	h := sha256.Sum256([]byte("OVLYNETBASE1|" + name + "|" + psk))
	return hex.EncodeToString(h[:16])
}

func saveNetConfigBase() {
	if netConfigBase == "" {
		return
	}
	if err := writePlainNoFollow(netConfigBasePath(), []byte(netConfigBase+"\n"), 0o600); err != nil {
		log.Printf("[netconfig] could not record which network was rotated: %v", err)
	}
}

// applyNetConfigFile overrides cfg.NetworkName/PSK with a persisted, previously
// admin-signed rotation. It runs at startup (before we connect), mirroring how
// applySetupFile works. The file lives in the node's protected state dir, so it
// is trusted here the same way the base config file is.
func applyNetConfigFile(cfg *ClientConfig) {
	netConfigBase = ""
	if cfg.NetworkName != "" && cfg.PSK != "" {
		netConfigBase = networkBaseID(cfg.NetworkName, cfg.PSK)
	}
	data, err := readStateFile(netConfigFilePath())
	if err != nil {
		return
	}
	var nc SignedNetworkConfig
	if json.Unmarshal(data, &nc) != nil || nc.NetworkName == "" || nc.PSK == "" {
		return
	}
	if netConfigBase != "" {
		b, err := readPlainStateFile(netConfigBasePath())
		if of := strings.TrimSpace(string(b)); err == nil && of != "" && of != netConfigBase {
			log.Printf("[netconfig] ignoring the saved rotation: this node has been configured for another network since")
			return
		} else if err != nil {
			saveNetConfigBase() // a rotation from before this was recorded
		}
	}
	if cfg.NetworkName != "" && cfg.NetworkName != nc.NetworkName {
		notePastNetwork(cfg.NetworkName) // renamed: keep its records valid (netbind.go)
	}
	cfg.NetworkName = nc.NetworkName
	cfg.PSK = nc.PSK
	currentNetEpoch.Store(nc.Epoch)
	log.Printf("[netconfig] applied rotated network config (epoch %d)", nc.Epoch)
}

func verifyNetConfig(nc SignedNetworkConfig) bool {
	if !adminKeySet() {
		return false
	}
	if nc.NetworkName == "" || nc.PSK == "" {
		return false
	}
	sig, err := base64.StdEncoding.DecodeString(nc.Sig)
	if err != nil {
		return false
	}
	return adminVerifyRoot([]byte(canonicalNetConfig(nc.NetworkName, nc.PSK, nc.Epoch, nc.Ts)), sig)
}

func buildNetConfigFrame(nc SignedNetworkConfig) []byte {
	b, err := json.Marshal(nc)
	if err != nil {
		return nil
	}
	out := append([]byte(nil), ctlMagic...)
	out = append(out, 'G')
	return append(out, b...)
}

// persistedNetConfig returns the currently-applied signed config (for gossip), or
// false if none.
func persistedNetConfig() (SignedNetworkConfig, bool) {
	data, err := readStateFile(netConfigFilePath())
	if err != nil {
		return SignedNetworkConfig{}, false
	}
	var nc SignedNetworkConfig
	if json.Unmarshal(data, &nc) != nil || nc.Sig == "" {
		return SignedNetworkConfig{}, false
	}
	if nc.Epoch != currentNetEpoch.Load() {
		return SignedNetworkConfig{}, false // another network's: its key is no business of these peers
	}
	return nc, true
}

// adoptNetConfig verifies + persists a newer signed network config, gossips it to
// peers, then restarts this node so it reconnects under the new name/PSK.
func adoptNetConfig(nc SignedNetworkConfig) {
	if !verifyNetConfig(nc) {
		return
	}
	if nc.Epoch <= currentNetEpoch.Load() {
		return // not newer — ignore (also de-dupes gossip storms)
	}
	data, err := json.MarshalIndent(nc, "", "  ")
	if err != nil {
		return
	}
	tmp := netConfigFilePath() + ".tmp"
	if writeFileNoFollow(tmp, data, 0o600) != nil || os.Rename(tmp, netConfigFilePath()) != nil {
		log.Printf("[netconfig] failed to persist rotated config")
		return
	}
	saveNetConfigBase()
	currentNetEpoch.Store(nc.Epoch)
	trustDirFollowsRename(nc.NetworkName)
	leavingCurrentNetwork() // records bound to the old name stay valid (netbind.go)
	log.Printf("[netconfig] adopted rotated network config (epoch %d) — flooding + restarting to apply", nc.Epoch)

	// Flood to every ADMITTED peer NOW (over the still-valid old tunnel), then
	// restart a few seconds later so the change has time to propagate before
	// we drop. Unapproved devices are deliberately left out: a rotation that
	// handed them the new PSK would not shut anyone out.
	sendToAdmittedPeers(buildNetConfigFrame(nc))
	time.AfterFunc(4*time.Second, func() {
		log.Printf("[netconfig] restarting now to apply epoch %d", nc.Epoch)
		os.Exit(0) // supervisor (app / k8s / compose) restarts us with the new config
	})
}

func handleNetConfigGossip(payload []byte) {
	var nc SignedNetworkConfig
	if json.Unmarshal(payload, &nc) != nil {
		return
	}
	adoptNetConfig(nc)
}

// gossipNetConfig re-floods the current signed config on the keepalive tick so
// nodes that just came online converge.
func gossipNetConfig(targets peerAddrs) {
	if GlobalSessions == nil || GlobalConn == nil {
		return
	}
	nc, ok := persistedNetConfig()
	if !ok {
		return
	}
	f := buildNetConfigFrame(nc)
	for _, addr := range targets {
		if s := GlobalSessions.GetByAddr(addr); s != nil && s.Established() && mayReceiveAdminSecrets(s.peerStatic) {
			sendRecord(addr, s, f)
		}
	}
}
