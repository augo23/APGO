package main

// rendezvoustest.go serves POST /api/rendezvous-test for the "Test" button
// beside the rendezvous fields: in the dashboard (per-node sheet, Discovery
// for every node) and in the Settings window. Unlike the container panel,
// the test runs here in the app rather than in the client: Settings has to
// work while the client is stopped (before the first Connect, or for a new
// network), and the app holds the saved credential itself.

import (
	"encoding/json"
	"net/http"
)

// handleRendezvousTest takes {server, kind, user, pass, token, use_saved} and
// answers with a rendezvousProbeResult (always 200: the result says what
// went wrong, including a sign-in the boxes can't express).
func handleRendezvousTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Server   string `json:"server"`
		Kind     string `json:"kind"`
		User     string `json:"user"`
		Pass     string `json:"pass"`
		Token    string `json:"token"`
		UseSaved bool   `json:"use_saved"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	saved := ""
	if req.UseSaved {
		saved = loadConfig().RendezvousAuth
	}
	cred, err := rendezvousTestCredential(req.Kind, req.User, req.Pass, req.Token, req.UseSaved, saved)
	if err != nil {
		writeJSON(w, probeSignInError(err))
		return
	}
	writeJSON(w, probeRendezvous(req.Server, cred))
}
