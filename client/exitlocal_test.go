package main

import (
	"path/filepath"
	"testing"
	"time"
)

func resetExitLocal(t *testing.T) {
	t.Helper()
	exitLocal.Lock()
	exitLocal.d, exitLocal.known, exitLocal.loaded = exitDecision{}, false, false
	exitLocal.Unlock()
}

func TestExitLocalDecisionNewestWins(t *testing.T) {
	t.Setenv("NODE_SETTINGS_FILE", filepath.Join(t.TempDir(), "node-settings.json"))
	resetExitLocal(t)
	now := time.Now().Unix()

	// First run: the configured value has no known time, so an admin record
	// (however old) still applies.
	noteStartupExitSetting(true)
	if newer, _ := localExitDecisionNewer(now - 86400*90); newer {
		t.Fatal("a first-run setting must not outrank an existing admin record")
	}

	// Switched on at this computer: newer than an old record, older than a
	// record the admin signs afterwards.
	noteLocalExitDecision(true)
	if newer, on := localExitDecisionNewer(now - 86400*90); !newer || !on {
		t.Fatal("a local switch must outrank an older admin record")
	}
	if newer, _ := localExitDecisionNewer(now + 60); newer {
		t.Fatal("an admin record signed after the local switch must win")
	}

	// Persisted across a restart, and an unchanged config is not a new decision.
	resetExitLocal(t)
	noteStartupExitSetting(true)
	if newer, on := localExitDecisionNewer(now - 1); !newer || !on {
		t.Fatal("the local decision must survive a restart")
	}

	// Config edited while stopped: a new local decision.
	resetExitLocal(t)
	noteStartupExitSetting(false)
	if newer, on := localExitDecisionNewer(now - 1); !newer || on {
		t.Fatal("a changed config must count as a new local decision")
	}
}

func TestAdminExitRecordTs(t *testing.T) {
	nodeCfgMu.Lock()
	saved := nodeConfigs
	on, off := true, false
	nodeConfigs = map[string]SignedNodeConfig{
		"":     {ExitNode: &on, Ts: 100},
		"self": {ExitNode: &off, Ts: 200},
		"bare": {Ts: 300}, // sets other fields only
	}
	nodeCfgMu.Unlock()
	defer func() { nodeCfgMu.Lock(); nodeConfigs = saved; nodeCfgMu.Unlock() }()

	if ts := adminExitRecordTs("self"); ts != 200 {
		t.Fatalf("own record sets exit_node: want 200, got %d", ts)
	}
	if ts := adminExitRecordTs("bare"); ts != 100 {
		t.Fatalf("own record without exit_node: want the network-wide 100, got %d", ts)
	}
}
