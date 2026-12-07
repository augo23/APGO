package overlaymobile

// netbind.go names THIS network inside admin-signed records, so a record
// signed for one network cannot be replayed into another.
//
// One admin key can govern several isolated networks: secondary networks
// inherit the parent's key (multinet.go), and an operator may reuse a key by
// hand. A signature that does not name its network is then valid in all of
// them. An approval for device X in network A, replayed into network B by
// anyone who can reach B, would admit X there.
//
// The tag is a hash of the network name. It is not the PSK: a PSK rotation
// must not invalidate every approval. A signed RENAME (netconfig.go) does
// change the tag, so the names this node has held before are remembered, and
// records bound to them stay valid here. Another network's tag never is.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"sync"
)

// networkTag is the identifier admin-signed records carry for network name.
func networkTag(name string) string {
	if name == "" {
		return ""
	}
	h := sha256.Sum256([]byte("OVLYNET1|" + name))
	return hex.EncodeToString(h[:16])
}

var netBind struct {
	sync.Mutex
	current string          // tag of the network this node is on
	past    map[string]bool // tags of names this node held before a rename
	loaded  bool
}

func pastNetworksPath() string { return netConfigFilePath() + ".past-networks" }

func loadPastNetworksLocked() {
	if netBind.loaded {
		return
	}
	netBind.loaded = true
	netBind.past = map[string]bool{}
	if b, err := os.ReadFile(pastNetworksPath()); err == nil {
		var tags []string
		if json.Unmarshal(b, &tags) == nil {
			for _, t := range tags {
				if t = strings.TrimSpace(t); t != "" {
					netBind.past[t] = true
				}
			}
		}
	}
}

// setCurrentNetwork records the network this node runs as.
func setCurrentNetwork(name string) {
	netBind.Lock()
	defer netBind.Unlock()
	loadPastNetworksLocked()
	netBind.current = networkTag(name)
}

// currentNetworkTag is this node's own network tag ("" before startup).
func currentNetworkTag() string {
	netBind.Lock()
	defer netBind.Unlock()
	return netBind.current
}

// notePastNetwork remembers a name this node is leaving through a signed
// rename, so records bound to it keep verifying after the restart.
func notePastNetwork(name string) { notePastNetworkTag(networkTag(name)) }

// leavingCurrentNetwork is called when a signed rename is adopted: the name
// being left joins the remembered ones.
func leavingCurrentNetwork() { notePastNetworkTag(currentNetworkTag()) }

func notePastNetworkTag(tag string) {
	if tag == "" {
		return
	}
	netBind.Lock()
	defer netBind.Unlock()
	loadPastNetworksLocked()
	if netBind.past[tag] {
		return
	}
	netBind.past[tag] = true
	tags := make([]string, 0, len(netBind.past))
	for t := range netBind.past {
		tags = append(tags, t)
	}
	if b, err := json.Marshal(tags); err == nil {
		_ = writeFileNoFollow(pastNetworksPath(), b, 0o600)
	}
}

// networkTagAccepted reports whether a record bound to tag belongs here.
func networkTagAccepted(tag string) bool {
	if tag == "" {
		return false
	}
	netBind.Lock()
	defer netBind.Unlock()
	loadPastNetworksLocked()
	return tag == netBind.current || netBind.past[tag]
}
