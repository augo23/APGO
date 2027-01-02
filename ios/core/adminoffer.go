package overlaymobile

// adminoffer.go keeps the admin keys peers have OFFERED to a node that trusts
// none, so a person can confirm one.
//
// A node never learns its admin key from a peer by itself. It gets it from a
// join code or QR (which carries the fingerprint), from configuration, or by
// creating the network. A node set up by hand with just the name and PSK has
// none of those: it connects, notes which admin key its peers name, and trusts
// it only after someone has compared the fingerprint with the one an existing
// admin panel shows and confirmed it HERE. Anyone who knows the PSK can offer
// a key, so an offer proves nothing; two different offers mean at least one
// is wrong.

import (
	"errors"
	"log"
	"os"
	"sort"
	"sync"
	"time"
)

const (
	maxAdminOffers = 8
	// adminOfferTTL drops offers nobody repeats. Nodes re-seed their admin
	// key with the keepalive gossip, so a live offer is refreshed constantly.
	adminOfferTTL = 15 * time.Minute
)

// adminKeyOffer is one admin key a peer has named, for the control API.
type adminKeyOffer struct {
	Fingerprint string `json:"fingerprint"`
	From        string `json:"from"` // the peer that named it most recently
	FirstSeen   int64  `json:"first_seen"`
	LastSeen    int64  `json:"last_seen"`
	raw         []byte
}

var (
	adminOfferMu sync.Mutex
	adminOffers  = map[string]*adminKeyOffer{} // fingerprint -> offer
)

// recordAdminOffer notes a key this node refused only because nothing says
// whether it is the right one. With a pin there is nothing to confirm.
func recordAdminOffer(raw []byte, source string) {
	if adminKeyPinned() != "" || adminKeySet() {
		return
	}
	fp, now := adminKeyFingerprint(raw), time.Now()
	adminOfferMu.Lock()
	defer adminOfferMu.Unlock()
	pruneAdminOffersLocked(now)
	o := adminOffers[fp]
	if o == nil {
		if len(adminOffers) >= maxAdminOffers {
			return
		}
		o = &adminKeyOffer{Fingerprint: fp, FirstSeen: now.Unix(), raw: append([]byte(nil), raw...)}
		adminOffers[fp] = o
	}
	o.From, o.LastSeen = source, now.Unix()
}

func pruneAdminOffersLocked(now time.Time) {
	for fp, o := range adminOffers {
		if now.Sub(time.Unix(o.LastSeen, 0)) > adminOfferTTL {
			delete(adminOffers, fp)
		}
	}
}

// pendingAdminOffers lists the offered keys, oldest first; nil once this node
// trusts or pins a key.
func pendingAdminOffers() []adminKeyOffer {
	if adminKeySet() || adminKeyPinned() != "" {
		return nil
	}
	adminOfferMu.Lock()
	defer adminOfferMu.Unlock()
	pruneAdminOffersLocked(time.Now())
	out := make([]adminKeyOffer, 0, len(adminOffers))
	for _, o := range adminOffers {
		out = append(out, *o)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].FirstSeen != out[j].FirstSeen {
			return out[i].FirstSeen < out[j].FirstSeen
		}
		return out[i].Fingerprint < out[j].Fingerprint
	})
	return out
}

func clearAdminOffers() {
	adminOfferMu.Lock()
	adminOffers = map[string]*adminKeyOffer{}
	adminOfferMu.Unlock()
}

// trustOfferedAdminKey makes the offered key with this fingerprint the node's
// admin key: the person at this node has confirmed it.
func trustOfferedAdminKey(fp string) error {
	want := normalizeAdminKeyFP(fp)
	if want == "" {
		return errors.New("that is not an admin key fingerprint")
	}
	if adminKeySet() {
		if trustedAdminKeyFP() == want {
			return nil
		}
		return errors.New("this device already trusts a different admin key")
	}
	if adminKeyPinned() != "" {
		return errors.New("this device is set to accept one admin key only (admin_key_fp)")
	}
	adminOfferMu.Lock()
	o := adminOffers[want]
	adminOfferMu.Unlock()
	if o == nil {
		return errors.New("no connected device names that admin key: compare the fingerprint again, or try once more in a minute")
	}
	setAdminPub(o.raw, true)
	if !adminKeySet() {
		return errors.New("that admin key could not be used")
	}
	log.Printf("[adminkey] admin key %s confirmed on this device: trusted from now on", want)
	adminKeyLearned()
	return nil
}

// adminKeyLearned re-reads the records that could not be verified while this
// node trusted no admin key.
func adminKeyLearned() {
	clearAdminOffers()
	if rf := os.Getenv("REVOCATIONS_FILE"); rf != "" {
		revocations.load(rf)
	}
	loadZTState()
}
