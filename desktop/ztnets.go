package main

// ztnets.go names the networks this panel can sign for. Shared verbatim by the
// container admin panel (admin/) and the desktop app (desktop/).
//
// Zero trust holds on every network, guest networks too, and each has its own
// certificates: a record names the network it is for (the client's netbind.go)
// and is refused on any other. A device on several networks runs one client for
// each, with a control socket of its own, and that is how the signing code is
// told which network is meant.

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
)

// ztAt is one of the networks this device is on: the control socket of the
// client that runs it.
type ztAt string

// ztMain is this device's own network; the others are guest networks.
func ztMain() ztAt { return ztAt(mainCtlSocket()) }

// ztAtID finds a network by its id, "" and "main" being this device's own.
func ztAtID(id string) (ztAt, error) {
	sock, err := netSocketByID(id)
	return ztAt(sock), err
}

func (at ztAt) call(method, path string, body []byte) (int, []byte, error) {
	return ctlOn(string(at), method, path, body)
}

func (at ztAt) get(path string, v any) bool {
	code, body, err := at.call(http.MethodGet, path, nil)
	return err == nil && code == http.StatusOK && json.Unmarshal(body, v) == nil
}

// ztInfo is what the signing code needs from a client's /api/info.
type ztInfo struct {
	Tag      string `json:"network_tag"` // records signed for this network carry it
	PubKey   string `json:"public_key"`
	AdminFP  string `json:"admin_key_fp"` // the admin key it trusts, "" if none
	Approved bool   `json:"self_approved"`
}

func (at ztAt) info() (i ztInfo, ok bool) {
	ok = at.get("/api/info", &i)
	return i, ok
}

func (at ztAt) tag() string {
	i, _ := at.info()
	return i.Tag
}

// ztNetwork is a network this panel's admin key governs.
type ztNetwork struct {
	ID   string `json:"id"` // "main", or a guest network's id
	Name string `json:"name"`
	at   ztAt
}

// label starts a log line about this network. The main one needs no name.
func (n ztNetwork) label() string {
	if n.at == ztMain() {
		return ""
	}
	return "network " + n.Name + ": "
}

// ztNetworks lists this device's own network and the guest networks it runs that
// trust the same admin key. One it merely joined has an admin somewhere else.
func ztNetworks() []ztNetwork {
	main := ztNetwork{ID: "main", at: ztMain()}
	out := []ztNetwork{main}
	i, ok := main.at.info()
	if !ok || i.AdminFP == "" {
		return out
	}
	var nets []struct {
		ID      string `json:"id"`
		Name    string `json:"network_name"`
		Main    bool   `json:"main"`
		Running bool   `json:"running"`
	}
	main.at.get("/api/networks", &nets)
	for _, n := range nets {
		if n.Main {
			out[0].Name = n.Name
			continue
		}
		at, err := ztAtID(n.ID)
		if err != nil || !n.Running || at == main.at {
			continue
		}
		if g, ok := at.info(); ok && g.AdminFP == i.AdminFP {
			out = append(out, ztNetwork{ID: n.ID, Name: n.Name, at: at})
		}
	}
	return out
}

// handleGuestStatus answers GET /api/net-status?net=<id>: what the page says
// about this device's own place on a guest network.
func handleGuestStatus(w http.ResponseWriter, r *http.Request) {
	at, err := ztAtID(r.URL.Query().Get("net"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var i struct {
		ztInfo
		Code     string `json:"device_code"`
		Closed   bool   `json:"zero_trust"`
		ClosesAt int64  `json:"zt_enforce_after"`
	}
	if !at.get("/api/info", &i) {
		http.Error(w, "that network is not running", http.StatusBadGateway)
		return
	}
	main, _ := ztMain().info()
	out := map[string]any{
		"approved": i.Approved, "device_code": i.Code, "admin": i.AdminFP != "",
		// Its certificates are signed here, on the zero-trust page.
		"manage": i.AdminFP != "" && i.AdminFP == main.AdminFP,
	}
	if !i.Closed {
		out["closes_at"] = i.ClosesAt
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

// handleGuestInvite answers GET /api/net-invite?net=<id> with the join code of
// a guest network. It names the admin key, without which a device would take
// its own main network's admin for the one in charge there.
func handleGuestInvite(w http.ResponseWriter, r *http.Request) {
	at, err := ztAtID(r.URL.Query().Get("net"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var jp joinPayload
	if !at.get("/api/join-info", &jp) || jp.NetworkName == "" || jp.PSK == "" {
		http.Error(w, "that network is not running", http.StatusBadGateway)
		return
	}
	jp.Kind, jp.ZeroTrust = "apgo-join", jp.AdminKeyFP != ""
	b, err := json.Marshal(jp)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"join_code": encodeJoinCode(b), "network_name": jp.NetworkName, "admin": jp.AdminKeyFP != "",
	})
}

// guestJoinBody turns a request to join a guest network with a join code into
// the one the client takes. Any other request passes as it is.
func guestJoinBody(body []byte) ([]byte, error) {
	var req struct {
		JoinCode string `json:"join_code"`
	}
	if json.Unmarshal(body, &req) != nil || strings.TrimSpace(req.JoinCode) == "" {
		return body, nil
	}
	jp, err := parseJoinCode(req.JoinCode)
	if err != nil {
		return nil, err
	}
	if jp.AdminKeyFP == "" {
		return nil, errors.New("that network has no admin yet, so nobody there could let this device in: ask for a join code made after its admin password is set")
	}
	return json.Marshal(map[string]any{"mode": "join", "network_name": jp.NetworkName, "psk": jp.PSK,
		"overlay_cidr": jp.OverlayCIDR, "rendezvous_servers": jp.RendezvousServers, "trackers": jp.Trackers,
		"cipher": jp.Cipher, "post_quantum": jp.PostQuantum, "pq_auth": jp.PQAuth, "admin_key_fp": jp.AdminKeyFP})
}
