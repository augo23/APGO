package overlaymobile

// rendezvousdir.go: what it takes for a rendezvous server to do everything the
// public BitTorrent trackers do, so that trackers can really be switched off:
//
//   - OFF MEANS OFF. The public relay and public exit directories used the
//     trackers too, whatever the switch said. directoryTrackers is what they
//     ask now: nothing while trackers are off.
//   - THE SERVER IS A DIRECTORY TOO. Public relays and exits are looked up
//     there as well (relaydirectory.go). It only ever lists public nodes that
//     use the same server, so without trackers and the DHT those are the only
//     ones a device can find.
//   - DOES IT WORK? Every contact with a server is remembered, so the panels
//     and the CLI can say whether trackers are still needed.
//
// The same file is in client/ and ios/core/. Keep the two copies identical
// except for the package line.

import (
	"errors"
	"log"
	"net/url"
	"sync"
	"time"
)

// directoryTrackers is the tracker list the public relay and exit directories
// may use: none while trackers are switched off.
func directoryTrackers() []string {
	if !trackersEnabled() {
		return nil
	}
	return currentTrackers()
}

// rendezvousContact is the last contact with one server.
type rendezvousContact struct {
	auth    string // the credential it was made with
	at      time.Time
	problem string // "" = it answered
	logged  string
}

var (
	rendezvousContactMu sync.Mutex
	rendezvousContacts  = map[string]*rendezvousContact{}
)

// rendezvousAnnounce announces to one server and returns the peers it reports.
// With endpoint "" it only asks: the server lists nothing for us.
func rendezvousAnnounce(server string, infoHash []byte, peerID, endpoint string) ([]string, error) {
	auth := rendezvousCredential()
	peers, err := rendezvousPost(server, infoHash, peerID, endpoint)
	noteRendezvous(server, auth, err)
	return peers, err
}

func noteRendezvous(server, auth string, err error) {
	rendezvousContactMu.Lock()
	defer rendezvousContactMu.Unlock()
	c := rendezvousContacts[server]
	if c == nil {
		c = &rendezvousContact{}
		rendezvousContacts[server] = c
	}
	c.auth, c.at, c.problem = auth, time.Now(), ""
	if err != nil {
		c.problem = rendezvousProblem(err)
	}
}

// rendezvousProblem is err without the URL Go puts in front of it.
func rendezvousProblem(err error) string {
	var uerr *url.Error
	if errors.As(err, &uerr) {
		if uerr.Timeout() {
			return "no answer in time"
		}
		return uerr.Err.Error()
	}
	return err.Error()
}

// logRendezvous logs a server's line when it says something new: an announce
// every few minutes that changes nothing is not worth a line each time.
func logRendezvous(server, line string) {
	rendezvousContactMu.Lock()
	c := rendezvousContacts[server]
	news := c == nil || c.logged != line
	if c != nil {
		c.logged = line
	}
	rendezvousContactMu.Unlock()
	if news {
		log.Printf("rendezvous %s %s", server, line)
	}
}

// rendezvousHealth is how each server in use behaved at the last contact, for
// the panels: {server, state: "ok", "error" or "waiting" (not asked yet),
// seconds_ago, problem}.
func rendezvousHealth() []map[string]any {
	out := []map[string]any{}
	auth := rendezvousCredential()
	rendezvousContactMu.Lock()
	defer rendezvousContactMu.Unlock()
	for _, s := range activeRendezvousServers() {
		h := map[string]any{"server": s, "state": "waiting"}
		if c := rendezvousContacts[s]; c != nil && c.auth == auth {
			h["seconds_ago"] = int(time.Since(c.at).Round(0).Seconds())
			h["state"] = "ok"
			if c.problem != "" {
				h["state"], h["problem"] = "error", c.problem
			}
		}
		out = append(out, h)
	}
	return out
}

// rendezvousWorking reports whether a server in use answered last time.
func rendezvousWorking() bool {
	for _, h := range rendezvousHealth() {
		if h["state"] == "ok" {
			return true
		}
	}
	return false
}
