package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPanelGuard(t *testing.T) {
	old := adminAddr
	adminAddr = "127.0.0.1:43210"
	defer func() { adminAddr = old }()
	h := localOnly(http.NewCrossOriginProtection().Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})))

	cases := []struct {
		name, method, host, fetchSite string
		want                          int
	}{
		{"own address", "GET", "127.0.0.1:43210", "", 200},
		{"localhost alias", "GET", "localhost:43210", "", 200},
		{"DNS rebinding", "POST", "evil.example:43210", "same-origin", 403},
		{"other port", "GET", "127.0.0.1:9999", "", 403},
		{"same-origin POST", "POST", "127.0.0.1:43210", "same-origin", 200},
		{"cross-site POST", "POST", "127.0.0.1:43210", "cross-site", 403},
		{"same-site POST (other local port)", "POST", "127.0.0.1:43210", "same-site", 403},
	}
	for _, c := range cases {
		r := httptest.NewRequest(c.method, "http://"+c.host+"/setup", nil)
		r.Host = c.host
		if c.fetchSite != "" {
			r.Header.Set("Sec-Fetch-Site", c.fetchSite)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.want {
			t.Errorf("%s: got %d, want %d", c.name, w.Code, c.want)
		}
	}
}
