package overlaymobile

// ztmove.go is the only way a device can be open. Zero trust is always on, and
// no setting, record or person switches it off. A device blocks everyone without
// a certificate from its first packet, with one exception: THE MOVE PERIOD.
//
// A network from before zero trust has devices without certificates. Updating
// them one by one would cut each off from the others at once, and a computer
// far away for good. So a device that already was on a network when it is
// updated keeps talking to it for ztMoveFor, warns every day, and then closes by
// itself. The admin's date (the mode record, ztcore.go) can only bring that
// forward. The period is given once, by the device itself, and never again:
//
//   - It is decided at the first start of a version with this file, from what
//     the version before left on disk, and written down (zt-move.json) before
//     anything else is. A network that is joined later is not in the file.
//   - If it cannot be written down, there is none. It would start again at every
//     restart.
//   - Once it is over it is taken out of the file. A later record cannot bring
//     it back.
//   - With a trust directory (zttrust.go) the file in there counts, not the one
//     in the user's folder.
//
// This file is kept IDENTICAL (apart from the package line) between client and
// ios/core.

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

const (
	ztMoveFor  = 14 * 24 * time.Hour
	ztMoveFile = "zt-move.json"
)

// ztMoveEnds is when this device starts to block (Unix seconds). 0: it does now.
var ztMoveEnds atomic.Int64

var ztMove struct {
	sync.Mutex
	path string
	nets map[string]int64 // network tag (netbind.go) -> the latest end
}

// ztActive reports whether this device blocks everyone without a certificate:
// always, except in the move period.
func ztActive() bool {
	end := ztMoveEnds.Load()
	if end == 0 {
		return true
	}
	if time.Now().Unix() < end {
		return false
	}
	if ztMoveEnds.CompareAndSwap(end, 0) {
		go ztMoveOver()
	}
	return true
}

// ztWarnOnly reports whether this device is in the move period: it logs what it
// will block.
func ztWarnOnly() bool { return !ztActive() }

// ztEnforceAfter is when this device starts to block (Unix seconds). Once it
// does, the date the admin set, or 0 if the network never had one.
func ztEnforceAfter() int64 {
	if end := ztMoveEnds.Load(); end != 0 {
		return end
	}
	zt.mu.RLock()
	defer zt.mu.RUnlock()
	if zt.mode == nil {
		return 0
	}
	return zt.mode.EnforceAfter
}

// ztMoveStart decides how this start begins. dir is where the device keeps its
// state; older says that an earlier version has been on this network from there.
// It returns whether the move period begins with this start. Call it when the
// network's name is known and before any state is written.
func ztMoveStart(dir string, older bool) bool {
	ztMove.Lock()
	defer ztMove.Unlock()
	ztMoveEnds.Store(0)
	ztMove.path, ztMove.nets = "", map[string]int64{}
	if dir == "" {
		return false
	}
	ztMove.path = filepath.Join(dir, ztMoveFile)
	begins := false
	latest := time.Now().Add(ztMoveFor).Unix()
	data, err := readStateFile(ztMove.path)
	switch {
	case err == nil:
		nets := map[string]int64{}
		if json.Unmarshal(data, &nets) == nil && nets != nil {
			ztMove.nets = nets
		}
	case !os.IsNotExist(err):
		log.Printf("[zt] cannot read %s (%v): devices without a certificate are blocked", ztMove.path, err)
		return false
	default:
		tag := currentNetworkTag()
		if begins = older && tag != ""; begins {
			ztMove.nets[tag] = latest
		}
		if err := ztMoveSaveLocked(); err != nil {
			if begins {
				log.Printf("[zt] cannot write %s (%v): devices without a certificate are blocked", ztMove.path, err)
			}
			ztMove.nets, begins = map[string]int64{}, false
		}
	}
	end := int64(0)
	for tag, e := range ztMove.nets {
		if e = min(e, latest); e > end && networkTagAccepted(tag) { // a clock that was wrong gives no more time
			end = e
		}
	}
	if end == 0 {
		return false
	}
	if time.Now().Unix() >= end {
		ztMoveOverLocked()
		return false
	}
	ztMoveEnds.Store(end)
	log.Printf("[zt] this network is from before zero trust. Until %s devices without a certificate are only reported. "+
		"From then on they are blocked: give every device its certificate before that, in the admin panel or with apgo zt upgrade.",
		time.Unix(end, 0).Format(time.RFC3339))
	return begins
}

// ztMoveFollow brings the end forward to the date the admin has set. An admin
// who sets a later one gets it back, up to this device's own limit.
func ztMoveFollow(m SignedZTMode) {
	ztMove.Lock()
	defer ztMove.Unlock()
	was := ztMoveEnds.Load()
	if was == 0 {
		return // it blocks already, and that stays
	}
	end := int64(0)
	for tag, e := range ztMove.nets {
		if e > end && networkTagAccepted(tag) {
			end = e
		}
	}
	end = min(end, time.Now().Add(ztMoveFor).Unix(), max(m.EnforceAfter, 1))
	if ztMoveEnds.CompareAndSwap(was, end) {
		ztActive() // over already?
	}
}

// ztMoveSkip ends the move period now.
func ztMoveSkip() {
	if ztMoveEnds.Swap(0) != 0 {
		ztMoveOver()
	}
}

func ztMoveOver() {
	ztMove.Lock()
	defer ztMove.Unlock()
	ztMoveOverLocked()
}

func ztMoveOverLocked() {
	log.Printf("[zt] the move to zero trust is over: only devices with a valid certificate get through from now on")
	go requestMissingCerts()
	for tag := range ztMove.nets {
		if networkTagAccepted(tag) {
			delete(ztMove.nets, tag)
		}
	}
	if err := ztMoveSaveLocked(); err != nil {
		log.Printf("[zt] cannot write %s: %v", ztMove.path, err)
	}
}

func ztMoveSaveLocked() error { return ztMoveWrite(ztMove.path, ztMove.nets) }

func ztMoveWrite(path string, nets map[string]int64) error {
	if path == "" {
		return nil
	}
	data, err := json.Marshal(nets)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := writeFileNoFollow(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ztMoveCopy writes what is left of the move period into another directory that
// is to count for this network from its next start on.
func ztMoveCopy(dir string) error {
	ztMove.Lock()
	defer ztMove.Unlock()
	nets := map[string]int64{}
	if ztMoveEnds.Load() != 0 {
		for tag, e := range ztMove.nets {
			if networkTagAccepted(tag) {
				nets[tag] = e
			}
		}
	}
	return ztMoveWrite(filepath.Join(dir, ztMoveFile), nets)
}

// ztMoveGuest gives a guest network (multinet.go) that this device was on before
// the update the same period in its own directory.
func ztMoveGuest(dir, network string) {
	p := filepath.Join(dir, ztMoveFile)
	if _, err := os.Lstat(dir); err != nil {
		return
	}
	if _, err := os.Lstat(p); err == nil {
		return
	}
	_ = ztMoveWrite(p, map[string]int64{networkTag(network): time.Now().Add(ztMoveFor).Unix()})
}

// ztOlderState reports whether an earlier version kept state in dir. Only files
// that the client itself writes count: a panel puts others there before the
// client has ever run.
func ztOlderState(dir string) bool {
	for _, f := range []string{"node.key", "zt-state.json", "approvals.json", "provisions.json", "revocations.json", "policy.json"} {
		if fi, err := os.Lstat(filepath.Join(dir, f)); err == nil && fi.Mode().IsRegular() {
			return true
		}
	}
	return false
}
