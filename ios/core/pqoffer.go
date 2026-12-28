package overlaymobile

// pqoffer.go bounds the fast re-offers of the post-quantum handshake.
// Identical in the desktop client and the mobile core.
//
// The PQ loop re-offers every 1.5s until the peer answers, to ride out a lost
// packet. A peer that has post-quantum switched OFF never answers, so it was
// sent a 1.2 KB offer every 1.5s for as long as both nodes ran. On a phone, on
// either end of that, the radio never powered down.
//
// After pqFastOffers unanswered offers the peer drops to one offer a minute
// (the slow tick of the keepalive loop). Losing the session, establishing the
// layer, or the peer reporting that its post-quantum layer is on starts over.

import "sync"

const pqFastOffers = 20 // 30s of 1.5s retries

var (
	pqOfferMu    sync.Mutex
	pqOfferTries = map[[32]byte]int{}
)

// pqMayOfferFast counts one fast offer to peer, or reports that the peer has
// used them up.
func pqMayOfferFast(peer [32]byte) bool {
	pqOfferMu.Lock()
	defer pqOfferMu.Unlock()
	if pqOfferTries[peer] >= pqFastOffers {
		return false
	}
	pqOfferTries[peer]++
	return true
}

// pqOfferStartOver gives peer its fast offers back.
func pqOfferStartOver(peer [32]byte) {
	pqOfferMu.Lock()
	delete(pqOfferTries, peer)
	pqOfferMu.Unlock()
}
