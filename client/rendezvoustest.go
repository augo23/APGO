package main

// rendezvoustest.go serves POST /api/rendezvous-test on the control socket:
// the web admin's "Test" button beside the rendezvous fields. The test runs
// here, on the node, because this is where the announces will come from (its
// network, its DNS, its proxy) and because only the node knows its saved
// credential, which a panel shows as a blank "keeps the saved password" box.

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
	cred, err := rendezvousTestCredential(req.Kind, req.User, req.Pass, req.Token, req.UseSaved, rendezvousCredential())
	if err != nil {
		writeJSON(w, http.StatusOK, probeSignInError(err))
		return
	}
	writeJSON(w, http.StatusOK, probeRendezvous(req.Server, cred))
}
