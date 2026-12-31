//go:build darwin

package server

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/auth"
)

func (rl *relay) at(host, method, path string) *http.Response {
	rl.t.Helper()
	req, _ := http.NewRequest(method, rl.http.URL+path, nil)
	req.Host = host
	res, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		rl.t.Fatal(err)
	}
	io.Copy(io.Discard, res.Body)
	res.Body.Close()
	return res
}

func TestARelayAnswersToItsOldName(t *testing.T) {
	rl := newRelay(t)
	rl.s.OldHost = "old.example"
	rl.s.Auth.Old = &auth.Site{Host: "old.example", Origin: "https://old.example"}
	rl.http.Config.Handler = rl.s.Handler()
	own := rl.s.Host

	for host, want := range map[string]int{own: 200, "old.example": 200, "old.example:443": 200, "Old.Example": 200, "other.example": 421, "x.old.example": 421} {
		if res := rl.at(host, "GET", "/signin"); res.StatusCode != want {
			t.Errorf("at %s = %d", host, res.StatusCode)
		}
	}
	for host, want := range map[string]string{own: own, "old.example": "old.example"} {
		if csp := rl.at(host, "GET", "/signin").Header.Get("Content-Security-Policy"); !strings.Contains(csp, "connect-src 'self' ws://"+want+";") {
			t.Errorf("at %s: %s", host, csp)
		}
	}

	rl.s.RedirectOld = true
	for _, p := range []string{"/", "/signin?next=%2Fpeople", "/people", "/join", "/invite", "/studio", "/studio/", "/studio/screen", "/studio/ft/", "/studio/ft"} {
		if res := rl.at("old.example", "GET", p); res.StatusCode != 302 || res.Header.Get("Location") != "http://"+own+p {
			t.Errorf("page %s = %d %s", p, res.StatusCode, res.Header.Get("Location"))
		}
		if res := rl.at(own, "GET", p); strings.HasPrefix(res.Header.Get("Location"), "http") {
			t.Errorf("page %s at the new name goes to %s", p, res.Header.Get("Location"))
		}
	}
	// What Macs, tools and pages that are already open ask for stays where it is.
	for _, p := range []string{"/enroll", "/enroll/x", "/join.sh", "/release.json", "/version.json", "/download/Fleet-1.0.0.zip", "/api/machines", "/api/slots",
		"/api/agent/leases", "/api/auth/state", "/assets/app-1234.js", "/studio/ws", "/studio/vnc", "/studio/display", "/studio/ft/ws", "/studio/ft/events",
		"/studio/ft/api/layout", "/studio/ft/assets/a.js"} {
		if res := rl.at("old.example", "GET", p); strings.HasPrefix(res.Header.Get("Location"), "http") {
			t.Errorf("%s is sent to %s", p, res.Header.Get("Location"))
		}
	}
	for _, p := range []string{"/", "/enroll", "/api/agent/offload", "/api/agent/update", "/api/slots/leases"} {
		if res := rl.at("old.example", "POST", p); res.StatusCode/100 == 3 {
			t.Errorf("POST %s = %d", p, res.StatusCode)
		}
	}
}
