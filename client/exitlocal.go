package main

// exitlocal.go settles "be an internal exit node" between the switch on the
// computer itself and an admin's per-node setting: the NEWEST decision wins.
//
// Admin per-node records outrank local settings, and the admin panels write
// every field of a node's record whenever any of them is saved. A record
// signed months ago for some other reason therefore carried exit_node=false
// and switched the exit off again seconds after every start: someone who
// turned on "use this computer as an exit" at home, so their phone could use
// it while away, found it silently off.
//
// So the local switch is remembered with the time it was set, and an admin
// record OLDER than that no longer changes exit mode. A record the admin
// signs AFTER the local change still wins, so the admin keeps the last word.
// Zero trust is unaffected: there, a device also needs the exit right in its
// certificate before anyone will use it as an exit.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type exitDecision struct {
	On bool `json:"on"`
	// At is when this computer's switch was set (unix seconds). 0 = unknown,
	// which never outranks an admin record.
	At int64 `json:"at"`
}

var exitLocal struct {
	sync.Mutex
	d      exitDecision
	known  bool // a decision was loaded or recorded
	loaded bool
}

// exitDecisionPath keeps the decision next to the node's other state. The
// desktop apps set NETCONFIG_FILE; containers have /state.
func exitDecisionPath() string {
	for _, env := range []string{"NODE_SETTINGS_FILE", "NETCONFIG_FILE"} {
		if p := os.Getenv(env); p != "" {
			return filepath.Join(filepath.Dir(p), "exit-decision.json")
		}
	}
	dir := filepath.Dir(nodeConfigFilePath())
	if st, err := os.Stat(dir); err == nil && st.IsDir() {
		return filepath.Join(dir, "exit-decision.json")
	}
	return ""
}

func loadExitDecisionLocked() {
	if exitLocal.loaded {
		return
	}
	exitLocal.loaded = true
	p := exitDecisionPath()
	if p == "" {
		return
	}
	if b, err := os.ReadFile(p); err == nil && json.Unmarshal(b, &exitLocal.d) == nil {
		exitLocal.known = true
	}
}

func saveExitDecisionLocked() {
	p := exitDecisionPath()
	if p == "" {
		return
	}
	if b, err := json.Marshal(exitLocal.d); err == nil {
		tmp := p + ".tmp"
		if writeFileNoFollow(tmp, b, 0o600) == nil {
			_ = os.Rename(tmp, p)
		}
	}
}

// noteLocalExitDecision records that someone at this computer just set the
// exit switch (the desktop Settings, the dashboard's network row).
func noteLocalExitDecision(on bool) {
	exitLocal.Lock()
	defer exitLocal.Unlock()
	loadExitDecisionLocked()
	exitLocal.d = exitDecision{On: on, At: time.Now().Unix()}
	exitLocal.known = true
	saveExitDecisionLocked()
}

// noteStartupExitSetting compares the configured switch with the one last
// recorded. A change since then (the config was edited while stopped) is a
// new local decision. The first run with nothing recorded stores the value
// with an unknown time, so an existing admin setting still applies to it.
func noteStartupExitSetting(on bool) {
	exitLocal.Lock()
	defer exitLocal.Unlock()
	loadExitDecisionLocked()
	switch {
	case !exitLocal.known:
		exitLocal.d = exitDecision{On: on}
	case exitLocal.d.On != on:
		exitLocal.d = exitDecision{On: on, At: time.Now().Unix()}
	default:
		return
	}
	exitLocal.known = true
	saveExitDecisionLocked()
}

// localExitDecisionNewer reports whether this computer's own exit switch was
// set after an admin record signed at recordTs (unix seconds), and its value.
func localExitDecisionNewer(recordTs int64) (bool, bool) {
	exitLocal.Lock()
	defer exitLocal.Unlock()
	loadExitDecisionLocked()
	d := exitLocal.d
	return exitLocal.known && d.At > 0 && d.At > recordTs, d.On
}

// adminExitRecordTs is when the record that sets this node's exit_node was
// signed: the node's own record when it sets the field, else the
// network-wide one (effectiveNodeConfig's precedence).
func adminExitRecordTs(self string) int64 {
	nodeCfgMu.Lock()
	defer nodeCfgMu.Unlock()
	if mine, ok := nodeConfigs[self]; ok && self != "" && mine.ExitNode != nil {
		return mine.Ts
	}
	if wide, ok := nodeConfigs[""]; ok && wide.ExitNode != nil {
		return wide.Ts
	}
	return 0
}
