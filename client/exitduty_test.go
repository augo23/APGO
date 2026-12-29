package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// exitTestSetup isolates the exit globals and replaces the parts that would
// change this machine's firewall.
func exitTestSetup(t *testing.T) (setups *int, natErr *error, problem *string) {
	t.Helper()
	testNode(t, testKeypair(t), nil)
	n, e, p := 0, error(nil), ""
	oldSetup, oldProblem, oldRetry := exitNATSetup, exitNATProblem, exitRetryEvery
	oldCfgs, oldEpoch, oldAm, oldErr := nodeConfigs, appliedCfgEpoch, amExit, exitNATErr
	exitNATSetup = func() error { n++; return e }
	exitNATProblem = func() string { return p }
	exitRetryEvery = 5 * time.Millisecond
	nodeConfigs, appliedCfgEpoch, amExit, exitNATErr = map[string]SignedNodeConfig{}, 0, false, ""
	t.Cleanup(func() {
		exitWanted.Store(false)
		for i := 0; i < 200; i++ { // let a retry loop finish
			exitRetryMu.Lock()
			busy := exitRetrying
			exitRetryMu.Unlock()
			if !busy {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		exitNATSetup, exitNATProblem, exitRetryEvery = oldSetup, oldProblem, oldRetry
		nodeConfigs, appliedCfgEpoch, amExit, exitNATErr = oldCfgs, oldEpoch, oldAm, oldErr
		exitLocalWant.Store(false)
	})
	return &n, &e, &p
}

func boolp(b bool) *bool { return &b }

// The admin's setting decides from the first moment. The node used to come up
// as an exit, offer itself to every device, and withdraw seconds later.
func TestAdminExitSettingWinsAtStartup(t *testing.T) {
	setups, _, _ := exitTestSetup(t)
	self := selfPubB64()
	nodeConfigs[self] = SignedNodeConfig{PubKey: self, ExitNode: boolp(false), Epoch: 5, Ts: 1788704199}
	initExit(&ClientConfig{ExitNode: true, OverlayCIDR: "10.22.55.0/24"})
	if amExit || exitWanted.Load() || *setups != 0 {
		t.Fatalf("admin said off: amExit=%v wanted=%v NAT setups=%d", amExit, exitWanted.Load(), *setups)
	}
	if n := exitOverrideNote(); !strings.Contains(n, "September 6, 2026") {
		t.Fatalf("the dashboard must say why it is off, got %q", n)
	}

	nodeConfigs[self] = SignedNodeConfig{PubKey: self, ExitNode: boolp(true), Epoch: 6}
	initExit(&ClientConfig{ExitNode: false, OverlayCIDR: "10.22.55.0/24"})
	if !amExit || !exitWanted.Load() || *setups != 1 {
		t.Fatalf("admin said on: amExit=%v wanted=%v NAT setups=%d", amExit, exitWanted.Load(), *setups)
	}
	if n := exitOverrideNote(); n != "" {
		t.Fatalf("nothing to explain while the exit is on, got %q", n)
	}

	delete(nodeConfigs, self)
	initExit(&ClientConfig{ExitNode: true, OverlayCIDR: "10.22.55.0/24"})
	if !amExit {
		t.Fatal("without an admin setting the node's own config applies")
	}
}

// A stored record survives a restart, and one that the admin key did not sign
// is not applied.
func TestStoredNodeConfigSurvivesRestart(t *testing.T) {
	exitTestSetup(t)
	sk := testAdminKey(t)
	self := selfPubB64()
	good := SignedNodeConfig{PubKey: self, ExitNode: boolp(true), Epoch: 7, Ts: 7}
	good.Sig = base64.StdEncoding.EncodeToString(adminSig.Sign(sk, []byte(canonicalNodeConfig(good)), nil))
	forged := SignedNodeConfig{PubKey: "", ExitNode: boolp(true), Epoch: 99, Ts: 99, Sig: base64.StdEncoding.EncodeToString([]byte("no"))}

	p := filepath.Join(t.TempDir(), "nodeconfig.json")
	t.Setenv("NODE_CONFIG_FILE", p)
	b, _ := json.Marshal([]SignedNodeConfig{good, forged})
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	loadNodeConfigs()
	if _, ok := nodeConfigs[self]; !ok {
		t.Fatal("the signed record was not restored")
	}
	if _, ok := nodeConfigs[""]; ok {
		t.Fatal("a record with a bad signature was restored")
	}
	restoreNodeConfig()
	if !amExit || appliedCfgEpoch != 7 {
		t.Fatalf("the restored record was not applied: amExit=%v epoch=%d", amExit, appliedCfgEpoch)
	}
}

// The NAT names the interface in use when it was set up. When that changes, or
// something resets the firewall, it is put back; when it cannot be, the node
// stops offering itself until it can.
func TestExitRepairsItsNAT(t *testing.T) {
	setups, natErr, problem := exitTestSetup(t)
	amExit = true
	exitWanted.Store(true)
	repairExitNAT()
	if *setups != 0 {
		t.Fatal("a healthy exit must be left alone")
	}
	*problem = "the internet connection moved from en7 to en0"
	repairExitNAT()
	if *setups != 1 || !amExit {
		t.Fatalf("not repaired: setups=%d amExit=%v", *setups, amExit)
	}

	exitRetryEvery = 50 * time.Millisecond
	*natErr = errors.New("pfctl said no")
	repairExitNAT()
	if amExit || exitNATErr != "pfctl said no" {
		t.Fatalf("a broken exit must stop offering itself: amExit=%v err=%q", amExit, exitNATErr)
	}
	exitRetryMu.Lock()
	busy := exitRetrying
	exitRetryMu.Unlock()
	if !busy {
		t.Fatal("a broken exit must keep trying to come back")
	}
}
