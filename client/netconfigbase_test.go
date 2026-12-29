package main

import (
	"encoding/json"
	"path/filepath"
	"testing"
)

// A signed rotation belongs to the network it rotated. A node configured for
// another network afterwards must not be pulled back.
func TestRotationStaysWithItsNetwork(t *testing.T) {
	path := filepath.Join(t.TempDir(), "netconfig.json")
	t.Setenv("NETCONFIG_FILE", path)
	t.Cleanup(func() { netConfigBase = ""; currentNetEpoch.Store(0) })
	blob, _ := json.Marshal(SignedNetworkConfig{NetworkName: "home-2", PSK: "base64:bmV3", Epoch: 7, Sig: "x"})
	if err := writeFileNoFollow(path, blob, 0o600); err != nil {
		t.Fatal(err)
	}
	start := func(name, psk string) string {
		currentNetEpoch.Store(0)
		cfg := &ClientConfig{NetworkName: name, PSK: psk}
		applyNetConfigFile(cfg)
		return cfg.NetworkName + " " + cfg.PSK
	}
	// A file from before the network was recorded still applies, and is
	// recorded for the network it was found with.
	for i := 0; i < 2; i++ {
		if got := start("home", "base64:b2xk"); got != "home-2 base64:bmV3" || currentNetEpoch.Load() != 7 {
			t.Fatalf("start %d: %s, epoch %d", i, got, currentNetEpoch.Load())
		}
	}
	if got := start("work", "base64:b3RoZXI="); got != "work base64:b3RoZXI=" || currentNetEpoch.Load() != 0 {
		t.Fatalf("another network was replaced: %s", got)
	}
	if _, ok := persistedNetConfig(); ok {
		t.Fatal("the first network's name and key would be sent to the second one's devices")
	}
	if got := start("home", "base64:b2xk"); got != "home-2 base64:bmV3" {
		t.Fatalf("back on the first network the rotation is gone: %s", got)
	}
}
