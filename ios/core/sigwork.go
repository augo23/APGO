package overlaymobile

// sigwork.go keeps admin-signature work off the packet path.
//
// Every node re-floods all of its signed records (approvals, revocations,
// provisions, node configs, zero-trust records, ...) about once a minute, and
// so does every peer, so each record arrives once per peer per minute. Each
// copy cost an ML-DSA-65 verify, and all of it ran on the single goroutine
// that also reads data packets. A ping that arrived behind such a burst
// waited for it, which showed up as 3-20 ms spikes between two nodes on the
// same LAN whose plain LAN ping was a flat 0.2 ms.
//
// Two fixes:
//
//  1. sigVerify remembers signatures that have verified. Only SUCCESS is
//     cached, keyed by a hash of (public key, message, signature): whether
//     those exact bytes verify never changes, so a hit is as trustworthy as
//     the verify it stands for. Everything callers check besides the
//     signature (seq, epoch, network tag, delegation validity, ...) still
//     runs every time. Failures are not cached: a forger gains nothing from
//     it, and garbage could fill the cache.
//
//  2. Signed-record control frames are handled on their own goroutine, in
//     arrival order, so the packet reader never waits on them at all.

import (
	"crypto/sha256"
	"encoding/binary"
	"log"
	"net"
	"sync"

	"github.com/cloudflare/circl/sign"
)

const sigCacheMax = 8192

var sigCache = struct {
	sync.Mutex
	ok map[[32]byte]struct{}
}{ok: map[[32]byte]struct{}{}}

func sigCacheKey(pk sign.PublicKey, msg, sig []byte) ([32]byte, bool) {
	raw, err := pk.MarshalBinary()
	if err != nil {
		return [32]byte{}, false
	}
	h := sha256.New()
	var n [8]byte
	for _, part := range [][]byte{raw, msg, sig} {
		binary.BigEndian.PutUint64(n[:], uint64(len(part)))
		h.Write(n[:])
		h.Write(part)
	}
	var k [32]byte
	h.Sum(k[:0])
	return k, true
}

// sigVerify is adminSig.Verify with a cache of signatures that verified.
func sigVerify(pk sign.PublicKey, msg, sig []byte) bool {
	if pk == nil {
		return false
	}
	k, keyed := sigCacheKey(pk, msg, sig)
	if keyed {
		sigCache.Lock()
		_, hit := sigCache.ok[k]
		sigCache.Unlock()
		if hit {
			return true
		}
	}
	if !adminSig.Verify(pk, msg, sig, nil) {
		return false
	}
	if keyed {
		sigCache.Lock()
		if len(sigCache.ok) >= sigCacheMax {
			sigCache.ok = map[[32]byte]struct{}{}
		}
		sigCache.ok[k] = struct{}{}
		sigCache.Unlock()
	}
	return true
}

// isSignedRecordFrame reports whether a control frame carries an admin-signed
// record (or the admin key itself), the frames whose handling verifies
// signatures and may write to disk.
func isSignedRecordFrame(t byte) bool {
	switch t {
	case ztFrame, 'P', 'Q', 'V', 'W', 'Y', 'G', 'D', 'F', 'S':
		return true
	}
	return false
}

type signedRecordJob struct {
	body  []byte
	raddr *net.UDPAddr
}

var (
	signedRecordQueue = make(chan signedRecordJob, 4096)
	signedRecordOnce  sync.Once
)

// queueSignedRecord hands a signed-record frame to the record worker. body is
// copied: the caller's buffer is the packet reader's and is reused at once.
// One worker keeps arrival order, so a delegation is still applied before the
// records its delegate signed.
func queueSignedRecord(body []byte, raddr *net.UDPAddr) {
	signedRecordOnce.Do(func() { go signedRecordWorker() })
	job := signedRecordJob{body: append([]byte(nil), body...), raddr: raddr}
	select {
	case signedRecordQueue <- job:
	default:
		// Never lose a record: if the worker is this far behind, do it here.
		runSignedRecord(job)
	}
}

func signedRecordWorker() {
	for job := range signedRecordQueue {
		runSignedRecord(job)
	}
}

func runSignedRecord(job signedRecordJob) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[control] recovered from panic handling a signed record from %s: %v", job.raddr, r)
		}
	}()
	dispatchControl(job.body, job.raddr)
}
