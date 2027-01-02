package main

// ztreport.go answers the two questions a person has while a network moves to
// zero trust (docs/zero-trust.md): which devices already know the new rule, and
// which ones it would cut off.

import (
	"encoding/base64"
	"encoding/json"
	"log"
	"net"
	"sort"
	"sync"
	"time"
)

var (
	ztHoldersMu sync.Mutex
	// ztHolders is the epoch of the zero-trust mode each peer last showed it
	// holds. A node that takes a new mode sends it on to every peer, and sends
	// all its records when it connects, so holding one shows by itself.
	ztHolders = map[[32]byte]int64{}
)

const ztHoldersMax = 1024

// noteZTModeFrom records that a peer sent the zero-trust mode. body is a 'J'
// frame without its letter; the record in it was verified against the root
// admin key just before, so an epoch that matches ours is the real one.
func noteZTModeFrom(raddr *net.UDPAddr, body []byte) {
	if len(body) < 2 || body[0] != ztKindMode || GlobalSessions == nil {
		return
	}
	s := GlobalSessions.GetByAddr(raddr)
	if s == nil {
		return
	}
	var m SignedZTMode
	if json.Unmarshal(body[1:], &m) != nil {
		return
	}
	zt.mu.RLock()
	ok := zt.mode != nil && zt.mode.Epoch == m.Epoch
	zt.mu.RUnlock()
	if !ok {
		return
	}
	ztHoldersMu.Lock()
	defer ztHoldersMu.Unlock()
	if _, have := ztHolders[s.peerStatic]; have || len(ztHolders) < ztHoldersMax {
		ztHolders[s.peerStatic] = m.Epoch
	}
}

// ztModeHolders lists the devices (base64 keys, this one included) known to
// hold the current mode. A device missing here is not necessarily behind: one
// that is only reached through a relay never says so to this node.
func ztModeHolders() []string {
	out := []string{}
	zt.mu.RLock()
	m := zt.mode
	zt.mu.RUnlock()
	if m == nil {
		return out
	}
	out = append(out, base64.StdEncoding.EncodeToString(gKP.pub[:]))
	ztHoldersMu.Lock()
	defer ztHoldersMu.Unlock()
	for pub, epoch := range ztHolders {
		if epoch == m.Epoch {
			out = append(out, base64.StdEncoding.EncodeToString(pub[:]))
		}
	}
	sort.Strings(out)
	return out
}

// ztUncertifiedPeers counts the devices connected now that have no valid
// certificate, i.e. those this device blocks or will block.
func ztUncertifiedPeers() int {
	if GlobalSessions == nil {
		return 0
	}
	seen := map[[32]byte]bool{}
	for _, addr := range GlobalSessions.EstablishedAddrs() {
		s := GlobalSessions.GetByAddr(addr)
		if s == nil || !s.Established() || s.peerStatic == gKP.pub || ztCertValid(s.peerStatic) {
			continue
		}
		seen[s.peerStatic] = true
	}
	return len(seen)
}

// approvedAt is when an admin approved pub (Unix seconds), or 0.
func (s *approvalStore) approvedAt(pub [32]byte) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r, ok := s.recs[pub]; ok && r.Action == "approve" {
		return r.Ts
	}
	return 0
}

// fillIdentity adds what every session row says about the device's key.
func fillIdentity(rows []SessionInfo) []SessionInfo {
	for i := range rows {
		raw, err := base64.StdEncoding.DecodeString(rows[i].PubKey)
		if err != nil || len(raw) != 32 {
			continue
		}
		var pub [32]byte
		copy(pub[:], raw)
		rows[i].Code, rows[i].ApprovedAt = peerKeyCode(raw), approvals.approvedAt(pub)
		if rows[i].Name == "" {
			rows[i].ClaimedName = ztClaimedName(pub)
		}
	}
	return rows
}

// warnOpenNetwork says once a day that a network has no admin: nobody gets in,
// or, in the move period, everybody who has the network key.
func warnOpenNetwork() {
	time.Sleep(2 * time.Minute) // a node that is joining learns its admin key first
	for {
		if !adminKeySet() && adminKeyPinned() == "" {
			const how = "Create the admin password on one device (admin panel, or apgo key create) and confirm that admin on the others (apgo trust)."
			if end := ztMoveEnds.Load(); end != 0 {
				log.Printf("[admission] this network has no admin, so ANY device with the network key gets in until %s, and none after that. %s", time.Unix(end, 0).Format(time.RFC3339), how)
			} else {
				log.Printf("[admission] this device knows no admin of this network, so it lets nobody in. %s", how)
			}
		}
		time.Sleep(24 * time.Hour)
	}
}
