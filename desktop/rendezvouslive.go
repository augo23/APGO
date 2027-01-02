package main

// rendezvouslive.go: whether the rendezvous server works, for the Settings
// window. It has to be known before trackers are switched off: with the DHT
// off too, the server is then the only way to find the network.

import (
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"strings"
	"time"
)

// rendezvousCheckTime is how long a save waits for the server.
const rendezvousCheckTime = 8 * time.Second

// probeRendezvousServer is replaced in tests.
var probeRendezvousServer = probeRendezvous

// discoveryKey is everything that decides how the others are found, to tell
// whether a save changes it.
func discoveryKey(c mConfig) string {
	b, _ := json.Marshal([]any{c.NetworkName, c.TrackersEnabled == nil || *c.TrackersEnabled, c.DHT != nil && *c.DHT,
		c.RendezvousEnabled == nil || *c.RendezvousEnabled, c.RendezvousServers, c.RendezvousAuth})
	return string(b)
}

// rendezvousSilence says why none of the servers can be relied on, or "" when
// one answers.
func rendezvousSilence(servers []string, auth string) string {
	answers, probe := make(chan rendezvousProbeResult, len(servers)), probeRendezvousServer
	for _, s := range servers {
		go func(server string) { answers <- probe(server, auth) }(s)
	}
	why := "No answer within a few seconds."
	timeout := time.After(rendezvousCheckTime)
	for range servers {
		select {
		case r := <-answers:
			if r.Level != "error" {
				return ""
			}
			why = strings.TrimSpace(r.Message)
		case <-timeout:
			return why
		}
	}
	return why
}

// rendezvousLiveHTML is what the running client knows about its servers, for
// the lines under the rendezvous and the tracker switch ("" while stopped).
func rendezvousLiveHTML() (rendezvous, trackers string) {
	code, b, err := ctlDo("GET", "/api/discovery", nil)
	if err != nil || code != http.StatusOK {
		return "", ""
	}
	return rendezvousLive(b)
}

func rendezvousLive(status []byte) (rendezvous, trackers string) {
	var s struct {
		Discovery struct {
			TrackersOn bool `json:"trackers_on"`
			Working    bool `json:"rendezvous_working"`
			Health     []struct {
				Server  string `json:"server"`
				State   string `json:"state"`
				Seconds int    `json:"seconds_ago"`
				Problem string `json:"problem"`
			} `json:"rendezvous_health"`
		} `json:"discovery"`
	}
	if json.Unmarshal(status, &s) != nil {
		return "", ""
	}
	for _, h := range s.Discovery.Health {
		line := "not asked yet"
		switch h.State {
		case "ok":
			line = "<b>connected</b>, answered just now"
			if h.Seconds >= 90 {
				line = fmt.Sprintf("<b>connected</b>, answered %d minutes ago", (h.Seconds+30)/60)
			}
		case "error":
			line = `<b style="color:#e6b400">not working</b>: ` + html.EscapeString(h.Problem)
		}
		rendezvous += `<div class="hint">` + html.EscapeString(h.Server) + ": " + line + "</div>"
	}
	if s.Discovery.Working && s.Discovery.TrackersOn {
		trackers = `<div class="hint">Your rendezvous server answers, so trackers can be switched off once all your devices use that server.</div>`
	}
	return rendezvous, trackers
}
