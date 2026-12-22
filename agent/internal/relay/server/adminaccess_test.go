//go:build darwin

package server

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/adminaccess"
)

// The passkey check itself is tested in auth (TestConfirmWithAPasskey); here, who may ask and what.
func TestAdminAccessAPI(t *testing.T) {
	rl := newRelay(t)
	owner := rl.owner()
	member := rl.member(owner)

	// A relay whose host doesn't hand it the firewall says so.
	if res, body := owner.do("GET", "/api/admin-access", nil); res.StatusCode != 200 || string(body) != `{"enabled":false,"you":"127.0.0.1"}` {
		t.Fatalf("disabled = %d %s", res.StatusCode, body)
	}

	rl.s.AdminAccess = &adminaccess.Store{Dir: rl.s.Dir, Host: &adminaccess.Host{Port: 2200,
		Entries: []adminaccess.Entry{{IP: "146.168.192.171", Label: "home", By: "install"}}}}
	if res, _ := member.do("GET", "/api/admin-access", nil); res.StatusCode != 403 {
		t.Fatalf("a member lists = %d", res.StatusCode)
	}
	if res, _ := member.do("POST", "/api/admin-access/begin", map[string]string{"ip": "1.2.3.4", "duration": "1h"}); res.StatusCode != 403 {
		t.Fatalf("a member asks = %d", res.StatusCode)
	}
	for _, bad := range []map[string]string{
		{"ip": "1.2.3.0/24", "duration": "1h"},
		{"ip": "127.0.0.1", "duration": "1h"},
		{"ip": "1.2.3.4", "duration": "2h"},
		{"ip": "1.2.3.4"},
	} {
		if res, body := owner.do("POST", "/api/admin-access/begin", bad); res.StatusCode != 400 {
			t.Fatalf("%v = %d %s", bad, res.StatusCode, body)
		}
	}
	// A good ask goes on to the passkey check, which auth tests (TestConfirmWithAPasskey). This test relay is
	// reached by IP address, so it has no passkeys and says so.
	if res, body := owner.do("POST", "/api/admin-access/begin", map[string]string{"ip": "1.2.3.4", "duration": "1h"}); res.StatusCode != 404 ||
		!strings.Contains(string(body), "passkeys") {
		t.Fatalf("a good ask = %d %s", res.StatusCode, body)
	}
	// Finishing does nothing here either (auth tests a finish with no begin: 400).
	if res, _ := owner.do("POST", "/api/admin-access/finish", map[string]string{}); res.StatusCode != 404 {
		t.Fatalf("finish = %d", res.StatusCode)
	}
	if left, _ := rl.s.AdminAccess.Read(); len(left) != 0 {
		t.Fatalf("something was allowed: %+v", left)
	}

	// As a confirmed approval leaves it.
	if _, err := rl.s.AdminAccess.Add("153.66.141.208", "café", "Owner", time.Hour); err != nil {
		t.Fatal(err)
	}
	res, body := owner.do("GET", "/api/admin-access", nil)
	var got struct {
		Enabled    bool   `json:"enabled"`
		Port       int    `json:"port"`
		You        string `json:"you"`
		YouAllowed bool   `json:"you_allowed"`
		Entries    []struct {
			IP      string `json:"ip"`
			Host    bool   `json:"host"`
			Expires *time.Time
		} `json:"entries"`
		Macs []any `json:"macs"`
	}
	json.Unmarshal(body, &got)
	if res.StatusCode != 200 || !got.Enabled || got.Port != 2200 || got.YouAllowed || len(got.Entries) != 2 ||
		!got.Entries[0].Host || got.Entries[0].IP != "146.168.192.171" || got.Entries[1].Host || got.Entries[1].Expires == nil || got.Macs == nil {
		t.Fatalf("list = %d %s", res.StatusCode, body)
	}

	// Removing: the web app's own entries only.
	if res, _ := owner.do("DELETE", "/api/admin-access/146.168.192.171", nil); res.StatusCode != 404 {
		t.Fatalf("remove the host's entry = %d", res.StatusCode)
	}
	if res, _ := member.do("DELETE", "/api/admin-access/153.66.141.208", nil); res.StatusCode != 403 {
		t.Fatalf("a member removes = %d", res.StatusCode)
	}
	if res, _ := owner.do("DELETE", "/api/admin-access/153.66.141.208", nil); res.StatusCode != 204 {
		t.Fatalf("remove = %d", res.StatusCode)
	}
	if res, _ := owner.do("DELETE", "/api/admin-access/153.66.141.208", nil, "X-Fleet-Request", ""); res.StatusCode != 403 {
		t.Fatalf("remove without X-Fleet-Request = %d", res.StatusCode)
	}
	if left, _ := rl.s.AdminAccess.Read(); len(left) != 0 {
		t.Fatalf("left = %+v", left)
	}
}
