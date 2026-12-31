//go:build darwin

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/machines"
)

func (b *browser) want(code int, method, path string, body any, hdr ...string) []byte {
	b.rl.t.Helper()
	res, out := b.do(method, path, body, hdr...)
	if res.StatusCode != code {
		b.rl.t.Fatalf("%s %s = %d %s, want %d", method, path, res.StatusCode, out, code)
	}
	return out
}

func newListKey(b *browser, name string) (id, key string) {
	b.rl.t.Helper()
	var k struct{ ID, Key string }
	json.Unmarshal(b.want(200, "POST", "/api/list-keys", map[string]string{"name": name}), &k)
	return k.ID, k.Key
}

func TestAListKeyListsItsPersonsMacsAndNothingElse(t *testing.T) {
	rl := newRelay(t, onlyTerminals)
	owner := rl.owner()
	ann := rl.invited(owner, "contributor", "Ann")
	rl.joinAs(owner, "studio", machines.ModeTerminals)
	rl.joinAs(ann, "annsmac", machines.ModeTerminals)
	share(t, ann, "annsmac", map[string][]string{owner.id(): {machines.FleetTerminal}})
	id, key := newListKey(owner, "My Fleet")
	auth := []string{"Authorization", "Bearer " + key}

	out := rl.browser() // another relay, with no session
	var l listed
	if err := json.Unmarshal(out.want(200, "GET", "/api/list", nil, auth...), &l); err != nil || len(l.Macs) != 1 || l.Macs[0].ID != "studio" || !l.Macs[0].Online {
		t.Fatalf("list = %+v, %v; only the person's own Mac belongs in it", l, err)
	}
	for _, path := range []string{"/api/machines", "/api/me", "/api/list-keys", "/api/people", "/studio/ft/api/panes", "/studio/ft/"} {
		if res, b := out.do("GET", path, nil, auth...); res.StatusCode == 200 {
			t.Errorf("a list key opened %s: %s", path, b)
		}
	}
	for _, bad := range []string{"", "Bearer ", "Bearer ftlist_x", "Bearer " + key + "x", key} {
		out.want(401, "GET", "/api/list", nil, "Authorization", bad)
	}
	owner.want(401, "GET", "/api/list", nil) // nor does a session stand in for a key

	if b, _ := os.ReadFile(rl.s.listKeysPath()); len(b) == 0 || strings.Contains(string(b), key) {
		t.Error("the key itself is kept on the relay, or nothing is")
	}
	if b := owner.want(200, "GET", "/api/list-keys", nil); strings.Contains(string(b), key) || !strings.Contains(string(b), "My Fleet") {
		t.Errorf("keys = %s", b)
	}
	if b := ann.want(200, "GET", "/api/list-keys", nil); strings.TrimSpace(string(b)) != "[]" {
		t.Errorf("Ann sees another's keys: %s", b)
	}
	ann.want(404, "DELETE", "/api/list-keys/"+id, nil)
	owner.want(200, "DELETE", "/api/list-keys/"+id, nil)
	out.want(401, "GET", "/api/list", nil, auth...)

	for range maxListKeys {
		newListKey(owner, "k")
	}
	owner.want(409, "POST", "/api/list-keys", map[string]string{"name": "k"})
	owner.want(400, "POST", "/api/list-keys", map[string]string{"name": "  "})
}

func TestAWholeFleetHasNoListKeys(t *testing.T) {
	rl := newRelay(t)
	owner := rl.owner()
	owner.want(404, "GET", "/api/list-keys", nil)
	owner.want(404, "GET", "/api/list", nil, "Authorization", "Bearer x")
}

// through sends what is meant for any relay to one in the test.
type through struct{ to string }

func (h through) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	u, _ := url.Parse(h.to)
	r.URL.Scheme, r.URL.Host, r.Host = u.Scheme, u.Host, u.Host
	return http.DefaultTransport.RoundTrip(r)
}

func TestADashboardListsTheMacsOfAConnectedRelay(t *testing.T) {
	terminals := newRelay(t, onlyTerminals)
	away := terminals.owner()
	terminals.joinAs(away, "studio", machines.ModeTerminals)
	keyID, key := newListKey(away, "Fleet")

	fleet := newRelay(t, func(s *Server) { s.Outside = &http.Client{Transport: through{terminals.http.URL}} })
	owner := fleet.owner()
	max := fleet.member(owner)
	owner.want(400, "POST", "/api/terminal-relays", map[string]string{"address": "ft.example.com", "key": "ftlist_nonsense"})
	owner.want(400, "POST", "/api/terminal-relays", map[string]string{"address": "ft.example.com", "key": listKeyPrefix + strings.Repeat("A", 43)})
	var c struct{ ID string }
	json.Unmarshal(owner.want(200, "POST", "/api/terminal-relays", map[string]string{"address": "https://FT.example.com/people", "key": key}), &c)

	list := func(b *browser) (vs []connectedView) {
		t.Helper()
		body := b.want(200, "GET", "/api/terminal-relays", nil)
		if strings.Contains(string(body), listKeyPrefix) {
			t.Errorf("the key went to the page: %s", body)
		}
		json.Unmarshal(body, &vs)
		return vs
	}
	vs := list(owner)
	if len(vs) != 1 || vs[0].Host != "ft.example.com" || vs[0].Problem != "" || len(vs[0].Macs) != 1 || vs[0].Macs[0].ID != "studio" {
		t.Fatalf("connected = %+v", vs)
	}
	if got := list(max); len(got) != 0 {
		t.Fatalf("another person sees them: %+v", got)
	}
	max.want(404, "DELETE", "/api/terminal-relays/"+c.ID, nil)

	json.Unmarshal(owner.want(200, "POST", "/api/terminal-relays", map[string]string{"address": "ft.example.com", "key": key}), &c)
	if vs = list(owner); len(vs) != 1 {
		t.Fatalf("connecting the same relay again made %d", len(vs))
	}
	away.want(200, "DELETE", "/api/list-keys/"+keyID, nil)
	fleet.s.heard.Clear()
	if vs = list(owner); len(vs) != 1 || vs[0].Problem != errKey.Error() || len(vs[0].Macs) != 0 {
		t.Fatalf("after the key was removed there: %+v", vs)
	}
	owner.want(200, "DELETE", "/api/terminal-relays/"+c.ID, nil)
	if vs = list(owner); len(vs) != 0 {
		t.Fatalf("after disconnecting: %+v", vs)
	}
}

func TestOnlyARelaysNameIsAnAddress(t *testing.T) {
	for in, want := range map[string]string{
		"ft.example.com": "ft.example.com", " https://FT.Example.com/x?y#z ": "ft.example.com", "http://ft.example.com": "", "ft.example.com:8443": "",
		"127.0.0.1": "", "https://[::1]/": "", "localhost": "", "169.254.169.254": "", "https://me@ft.example.com": "", "2130706433": "", "0x7f.1": "",
		"file:///etc/passwd": "", "": "", "ft.example.com.": "", "ft_x.example.com": "",
	} {
		if got, err := relayHost(in); got != want || (err == nil) != (want != "") {
			t.Errorf("relayHost(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}

func TestOnlyPublicAddressesAreFetched(t *testing.T) {
	for _, a := range []string{"127.0.0.1", "10.0.0.1", "172.31.0.2", "192.168.1.1", "169.254.169.254", "100.100.1.1", "0.0.0.0", "255.255.255.255", "224.0.0.1", "240.0.0.1",
		"198.18.0.1", "::1", "::", "fe80::1", "fc00::1", "fd00:ec2::254", "::ffff:10.0.0.1", "::ffff:127.0.0.1", "64:ff9b::a00:1", "2002:a00:1::", "2001::1", "ff02::1", "::127.0.0.1"} {
		if publicAddr(netip.MustParseAddr(a)) {
			t.Errorf("%s counts as public", a)
		}
	}
	for _, a := range []string{"52.1.145.48", "1.1.1.1", "2606:4700:4700::1111", "::ffff:1.1.1.1"} {
		if !publicAddr(netip.MustParseAddr(a)) {
			t.Errorf("%s doesn't count as public", a)
		}
	}
}

func TestTheFetchRefusesThisHostAndFollowsNoRedirect(t *testing.T) {
	asked := map[string]int{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked[r.URL.Path]++
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	}))
	defer ts.Close()
	// A name is no way around it: what counts is the address it leads to.
	for _, at := range []string{ts.URL, strings.Replace(ts.URL, "127.0.0.1", "localhost", 1)} {
		if res, err := outside.Get(at); err == nil {
			res.Body.Close()
			t.Errorf("it fetched from this host at %s", at)
		}
	}
	if len(asked) != 0 {
		t.Fatalf("asked = %v", asked)
	}
	res, err := outsideClient(func(netip.Addr) bool { return true }).Get(ts.URL + "/api/list")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 302 || asked["/api/list"] != 1 || asked["/elsewhere"] != 0 {
		t.Fatalf("redirect: %d %v", res.StatusCode, asked)
	}
}

func TestAnAnswerThatIsNoListIsRefused(t *testing.T) {
	for _, body := range []string{``, `{}`, `{"macs":null}`, `<html>`, `{"macs":[{"id":"../x","label":"a"}]}`, `{"macs":[{"id":"x/y"}]}`,
		`{"macs":[{"id":"a","label":"` + strings.Repeat("a", 200) + `"}]}`,
		`{"macs":[` + strings.Repeat(`{"id":"a"},`, listAnswersMost) + `{"id":"a"}]}`} {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(body)) }))
		s := &Server{Outside: &http.Client{Transport: through{ts.URL}}}
		if macs, err := s.askList(context.Background(), "ft.example.com", "k"); err != errAway {
			t.Errorf("%.40q = %v, %v", body, macs, err)
		}
		ts.Close()
	}
}
