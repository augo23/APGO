package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A guest network is joined with a code that names its admin key. Without that
// name the client would take the main network's admin for the one in charge.
func TestGuestJoinCode(t *testing.T) {
	fp := "sha256:" + strings.Repeat("A", 43)
	code := func(jp joinPayload) []byte {
		b, _ := json.Marshal(jp)
		req, _ := json.Marshal(map[string]string{"mode": "join", "join_code": encodeJoinCode(b)})
		return req
	}
	jp := joinPayload{Kind: "apgo-join", NetworkName: "friends", PSK: "base64:eA==", OverlayCIDR: "10.60.0.0/24", AdminKeyFP: fp, ZeroTrust: true}
	b, err := guestJoinBody(code(jp))
	var got map[string]any
	if err != nil || json.Unmarshal(b, &got) != nil {
		t.Fatal(err)
	}
	if got["mode"] != "join" || got["network_name"] != "friends" || got["psk"] != "base64:eA==" || got["admin_key_fp"] != fp || got["overlay_cidr"] != "10.60.0.0/24" {
		t.Fatalf("sent %s", b)
	}
	jp.AdminKeyFP, jp.ZeroTrust = "", false
	if _, err := guestJoinBody(code(jp)); err == nil || !strings.Contains(err.Error(), "no admin yet") {
		t.Fatalf("a code without an admin key: %v", err)
	}
	if _, err := guestJoinBody([]byte(`{"mode":"join","join_code":"nonsense"}`)); err == nil {
		t.Fatal("a damaged code was taken")
	}
	create := `{"mode":"create","network_name":"guests"}`
	if b, err := guestJoinBody([]byte(create)); err != nil || string(b) != create {
		t.Fatalf("creating one: %s (%v)", b, err)
	}
}

func TestGuestStatusNamesWhatIsMissing(t *testing.T) {
	_, guest, at := guestFixture(t)
	id := strings.TrimPrefix(string(at), string(ztMain())+".")
	ask := func(h http.HandlerFunc) (m map[string]any) {
		w := httptest.NewRecorder()
		h(w, httptest.NewRequest(http.MethodGet, "/?net="+id, nil))
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &m) != nil {
			t.Fatalf("HTTP %d: %s", w.Code, w.Body)
		}
		return m
	}
	if m := ask(handleGuestStatus); m["admin"] != true || m["manage"] != true {
		t.Fatalf("a network with this panel's admin key: %v", m)
	}
	guest.set(func() { guest.trustedFP = "sha256:" + strings.Repeat("B", 43) })
	if m := ask(handleGuestStatus); m["admin"] != true || m["manage"] != false {
		t.Fatalf("a network with another admin: %v", m)
	}
	w := httptest.NewRecorder()
	handleGuestStatus(w, httptest.NewRequest(http.MethodGet, "/?net=../x", nil))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("HTTP %d for a bad network id", w.Code)
	}
}
