package main

// adminoffers.go lets a person confirm an admin key that peers offer to a node
// trusting none (client/adminoffer.go). Shared verbatim by the container admin
// panel (admin/) and the desktop app (desktop/).

import (
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"strings"
)

type adminOffer struct {
	Fingerprint string `json:"fingerprint"`
	From        string `json:"from"`
}

// adminKeyOffers returns the admin keys on offer; none once one is trusted.
func adminKeyOffers() []adminOffer {
	code, body, err := ztCtl(http.MethodGet, "/api/info", nil)
	if err != nil || code != http.StatusOK {
		return nil
	}
	var m struct {
		Offers []adminOffer `json:"admin_key_offers"`
	}
	_ = json.Unmarshal(body, &m)
	return m.Offers
}

// confirmAdminOffer tells the client to trust the offered key whose
// fingerprint the person has just compared.
func confirmAdminOffer(fp string) error {
	body, _ := json.Marshal(map[string]string{"fingerprint": fp})
	code, resp, err := ztCtl(http.MethodPost, "/api/trust-admin-key", body)
	if err != nil {
		return fmt.Errorf("the overlay client is not reachable: %w", err)
	}
	if code != http.StatusOK {
		return errors.New(strings.TrimSpace(string(resp)))
	}
	return nil
}

// adminOffersHTML renders the offers with a confirm button each, or "".
func adminOffersHTML(offers []adminOffer) string {
	if len(offers) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString(`<h2 style="font-size:16px;margin:18px 0 6px">This network seems to have an admin already</h2>
  <p class="sub">Connected devices name the admin key below. This device does not trust it yet, because anyone who knows the network key could name one. Open <b>Admin key</b> on a panel that already manages this network and compare the fingerprint. Whoever holds the key you confirm decides which devices this one trusts.</p>
  <p class="sub">Until then this device cannot check approvals, so it accepts any device that has the network key. Using a join code instead avoids this step.</p>`)
	if len(offers) > 1 {
		b.WriteString(`<p class="msg">Your devices name different admin keys, so at least one is wrong. If you did not expect that, confirm none and find out which device it comes from.</p>`)
	}
	for _, o := range offers {
		fp := html.EscapeString(o.Fingerprint)
		b.WriteString(`<form method="POST" autocomplete="off">
  <p style="font-family:ui-monospace,Menlo,monospace;font-size:14px;word-break:break-all;margin:14px 0 4px">` + fp + `</p>
  <p class="sub" style="margin:0">Named by ` + html.EscapeString(o.From) + `</p>
  <input type="hidden" name="trust_fp" value="` + fp + `">
  <button type="submit">It matches: trust this admin key</button></form>`)
	}
	return b.String()
}
