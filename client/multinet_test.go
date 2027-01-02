package main

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A device on two networks must not reach the other devices of one network
// through the tunnel of the other: packets would be encrypted twice.
func TestOtherNetworksAreNotAPath(t *testing.T) {
	n := SecondaryNetwork{NetworkName: "guests"}
	if name := n.tunName(); !isVirtualInterface(name) {
		t.Fatalf("%s, the interface of another network, is used as a path", name)
	}
}

// A guest network that somebody else manages gets that admin's fingerprint, and
// nothing of the main network's admin.
func TestGuestNetworkWithItsOwnAdmin(t *testing.T) {
	resetAdminState(t)
	base := t.TempDir()
	t.Setenv("APGO_NETWORKS_DIR", base)
	_, mine := newTestAdminKey(t)
	setAdminPubBytes(mine)
	t.Setenv("ADMIN_KEY_FP", adminKeyFingerprint(mine))
	t.Setenv("ADMIN_PUBLIC_KEY", base64.StdEncoding.EncodeToString(mine))
	_, other := newTestAdminKey(t)

	admin := func(n SecondaryNetwork) (fp string, explicit, seeded bool) {
		t.Helper()
		cmd, err := buildChildCmd(&ClientConfig{NetworkName: "main", PSK: "base64:x"}, n)
		if err != nil {
			t.Fatal(err)
		}
		for _, kv := range cmd.Env {
			if v, ok := strings.CutPrefix(kv, "ADMIN_KEY_FP="); ok {
				fp = v // the last one counts
			}
			explicit = explicit || strings.HasPrefix(kv, "ADMIN_PUBLIC_KEY=")
		}
		_, err = os.Stat(filepath.Join(base, n.id(), "admin.pub"))
		return fp, explicit, err == nil
	}
	if fp, explicit, seeded := admin(SecondaryNetwork{NetworkName: "ours", PSK: "base64:y"}); fp != adminKeyFingerprint(mine) || !explicit || !seeded {
		t.Fatalf("our own guest network: fingerprint %s, explicit %v, seeded %v", fp, explicit, seeded)
	}
	if fp, explicit, seeded := admin(SecondaryNetwork{NetworkName: "theirs", PSK: "base64:z", AdminKeyFP: adminKeyFingerprint(other)}); fp != adminKeyFingerprint(other) || explicit || seeded {
		t.Fatalf("somebody else's: fingerprint %s, explicit %v, seeded %v", fp, explicit, seeded)
	}
}

// Trackers switched off in the configuration are off for additional networks
// too, except where nothing else could find the network.
func TestTrackersOffReachesGuestNetworks(t *testing.T) {
	parent := &ClientConfig{NetworkName: "home", TrackersEnabled: bp(false)}
	n := SecondaryNetwork{NetworkName: "guests", OverlayCIDR: "10.22.56.0/24", RendezvousServers: []string{"https://rv.example.com"}}
	settings := func(c *ClientConfig) discoverySettings {
		s, _ := enforceDiscoveryRule(discoverySettings{RendezvousServers: cleanRendezvousServers(c.RendezvousServers),
			RendezvousOn: boolOr(c.RendezvousEnabled, true), TrackersOn: boolOr(c.TrackersEnabled, true)})
		return s
	}
	if settings(childConfig(parent, n)).TrackersOn {
		t.Error("the guest network has a server, but still uses trackers")
	}
	n.RendezvousServers = nil
	if !settings(childConfig(parent, n)).TrackersOn {
		t.Error("nothing is left to find the guest network with")
	}
}
