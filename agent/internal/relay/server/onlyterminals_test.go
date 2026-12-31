//go:build darwin

package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/config"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/enroll"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/machines"
	"golang.org/x/crypto/ssh"
)

func onlyTerminals(s *Server) {
	s.OnlyTerminals, s.Registry.OnlyTerminals, s.Auth.Only = true, true, "terminals"
	s.Static = fstest.MapFS{
		"terminals.html":     {Data: []byte("terminals page")},
		"index.html":         {Data: []byte("dashboard")},
		"term.html":          {Data: []byte("terminal page")},
		"screen.html":        {Data: []byte("screen page")},
		"join.html":          {Data: []byte("join page")},
		"static/a.js":        {Data: []byte("js")},
		"favicon.svg":        {Data: []byte("svg")},
		"assets/app-1234.js": {Data: []byte("js")},
	}
}

func macsOf(t *testing.T, b *browser) map[string]map[string]any {
	t.Helper()
	res, body := b.do("GET", "/api/machines", nil)
	var list []map[string]any
	if res.StatusCode != 200 || json.Unmarshal(body, &list) != nil {
		t.Fatalf("machines = %d %s", res.StatusCode, body)
	}
	out := map[string]map[string]any{}
	for _, m := range list {
		out[m["id"].(string)] = m
	}
	return out
}

func share(t *testing.T, owner *browser, id string, with map[string][]string) {
	t.Helper()
	if res, b := owner.do("PUT", "/api/machines/"+id+"/access", map[string]any{"everyone": []string{}, "people": with}); res.StatusCode != 200 {
		t.Fatalf("access = %d %s", res.StatusCode, b)
	}
}

// Every route the whole of Fleet has, read from its source so that a new one is covered too, is either among the few
// that a relay for terminals has as well, or isn't there.
func TestARelayForTerminalsHasNothingElseOfFleet(t *testing.T) {
	rl := newRelay(t, onlyTerminals)
	owner := rl.owner()
	rl.joinAs(owner, "studio", machines.ModeTerminals)
	kept := map[string]bool{"GET /enroll": true, "POST /enroll": true, "GET /enroll/{request}": true, "GET /api/me": true,
		"POST /api/enrollments/{request}/{action}": true, "GET /api/machines": true, "POST /api/machines/{id}/revoke": true,
		"GET /api/machines/{id}/access": true, "PUT /api/machines/{id}/access": true, "POST /api/machines/{id}/owner": true}
	src, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, m := range regexp.MustCompile(`mux\.HandleFunc\("(?:([A-Z]+) )?(/[^"]*)"`).FindAllStringSubmatch(string(src), -1) {
		method, path := m[1], m[2]
		if path == "/" || path == "/api/" || kept[method+" "+path] {
			continue
		}
		if method == "" {
			method = "PUT"
		}
		found++
		at := strings.NewReplacer("{id}", "studio", "{n}", "1", "{request}", "x", "{action}", "approve", "{name}", "x", "{ip}", "1.2.3.4").Replace(path)
		var body any
		if method != "GET" {
			body = map[string]any{}
		}
		if res, b := owner.do(method, at, body); res.StatusCode != 404 || !strings.Contains(string(b), "not found") {
			t.Errorf("%s %s = %d %s", method, at, res.StatusCode, b)
		}
	}
	if found < 35 {
		t.Fatalf("only %d of Fleet's routes were found", found)
	}
	for _, path := range []string{"/join", "/join.sh", "/release.json", "/download/Fleet.zip", "/index.html", "/term.html", "/screen.html", "/screen",
		"/static/a.js", "/terminals.html", "/assets/../term.html", "/studio", "/studio/", "/studio/ws", "/studio/screen", "/studio/vnc", "/studio/display", "/studio/status"} {
		if res, b := owner.do("GET", path, nil); res.StatusCode != 404 && !(res.StatusCode/100 == 3 && strings.HasSuffix(res.Header.Get("Location"), "/term.html")) {
			t.Errorf("GET %s = %d %.60s", path, res.StatusCode, b)
		}
	}
	for _, path := range []string{"/", "/signin", "/people", "/setup", "/invite"} {
		if res, b := owner.do("GET", path, nil); res.StatusCode != 200 || string(b) != "terminals page" {
			t.Errorf("GET %s = %d %s", path, res.StatusCode, b)
		}
	}
	if _, b := rl.browser().do("GET", "/api/auth/state", nil); !strings.Contains(string(b), `"only":"terminals"`) {
		t.Errorf("state = %s", b)
	}
	for _, path := range []string{"/", "/people", "/studio/ft/"} {
		if res, _ := rl.browser().do("GET", path, nil); res.StatusCode == 200 {
			t.Errorf("GET %s without signing in = %d", path, res.StatusCode)
		}
	}
}

func TestARelayForTerminalsTakesNoOtherMacsOrLogins(t *testing.T) {
	rl := newRelay(t, onlyTerminals)
	owner := rl.owner()
	for _, mode := range []string{"", machines.ModeNative, machines.ModeContainer, machines.ModeBoth} {
		_, err := enroll.Start(t.Context(), rl.http.URL, enroll.Request{Hostname: "Studio", Model: "Mac16,9", Arch: "arm64", OS: "macOS 26.2",
			MacUser: "pat", Pubkey: bare(newSigner(t).PublicKey()), Mode: mode})
		if err == nil || !strings.Contains(err.Error(), "Fleet Terminal") {
			t.Errorf("mode %q: %v", mode, err)
		}
	}
	m := rl.joinAs(owner, "studio", machines.ModeTerminals)
	if m.cfg.Mode != config.ModeTerminals || m.cfg.Ports != (config.Ports{Web: m.cfg.Ports.Web}) {
		t.Errorf("it was told %+v", m.cfg)
	}
	key := newSigner(t).PublicKey()
	if _, err := rl.s.AdminKeys.Add(owner.id(), "laptop", string(ssh.MarshalAuthorizedKey(key))); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(Compute{AgentsPubkey: bare(key)})
	os.WriteFile(rl.s.Dir.Path("compute.json"), b, 0o600)
	for _, user := range []string{"admin", "agents", "slots", "offload", "boxhost", "root", "tunnel"} {
		if g, err := rl.s.Authorize(user, key); err == nil {
			t.Errorf("%s logs in with %v", user, g)
		}
	}
	if g, err := rl.s.Authorize("tunnel", m.signer.PublicKey()); err != nil || len(g.Listen) != 1 || len(g.Open) != 0 {
		t.Errorf("the Mac's own tunnel = %+v %v", g, err)
	}
	// A whole Mac in the list, as from an earlier life of this relay, has nothing here.
	path := rl.s.Dir.Path("machines.json")
	reg, _ := os.ReadFile(path)
	os.WriteFile(path, []byte(strings.Replace(string(reg), `"mode": "terminals"`, `"mode": "native"`, 1)), 0o600)
	if g, err := rl.s.Authorize("tunnel", m.signer.PublicKey()); err == nil {
		t.Errorf("a whole Mac's tunnel = %+v", g)
	}
	if res, _ := owner.do("GET", "/studio/ft/api/panes", nil); res.StatusCode != 404 {
		t.Errorf("a whole Mac's terminals = %d", res.StatusCode)
	}
}

func TestAMacsTerminalsAreSharedByNameAndTakenBack(t *testing.T) {
	rl := newRelay(t, onlyTerminals)
	boss := rl.owner()
	ann, ben, cy, admin := rl.invited(boss, "contributor", "Ann"), rl.invited(boss, "member", "Ben"), rl.invited(boss, "contributor", "Cy"), rl.invited(boss, "admin", "Ada")
	m := rl.joinAs(ann, "studio", machines.ModeTerminals)
	m.says(map[string]any{"version": "0.0.1", "system": map[string]any{"console_user": "ann"}, "fterm": map[string]int{"interface": 2}})
	app := m.openFterm(t)

	try := func(b *browser) bool {
		t.Helper()
		before := app.last()
		res, _ := b.do("GET", "/studio/ft/api/panes", nil)
		c, _, err := rl.dialWS(b, "/studio/ft/events", rl.http.URL)
		if err == nil {
			c.Close()
		}
		in := res.StatusCode == 409 // what the stand-in answers
		if in != (err == nil) || !in && (res.StatusCode != 404 || app.last() != before) {
			t.Fatalf("data %d, socket %v", res.StatusCode, err)
		}
		return in
	}
	if !try(ann) || try(ben) || try(cy) || try(admin) || try(boss) {
		t.Fatal("before sharing only its owner gets in")
	}
	if got := macsOf(t, ann)["studio"]; got["mine"] != true || got["may"] != true || got["online"] != true || got["open"] != true || got["shared"] != nil {
		t.Errorf("its owner sees %v", got)
	}
	if len(macsOf(t, ben))+len(macsOf(t, cy)) != 0 {
		t.Error("others are told of it")
	}
	for _, b := range []*browser{boss, admin} {
		got := macsOf(t, b)["studio"]
		if got["mine"] != false || got["may"] != false || got["online"] != false || got["detail"] != nil || got["shared"] != nil {
			t.Errorf("an admin sees %v", got)
		}
	}
	for _, x := range []struct{ method, path string }{{"GET", "/access"}, {"PUT", "/access"}, {"POST", "/owner"}, {"POST", "/revoke"}} {
		if res, _ := cy.do(x.method, "/api/machines/studio"+x.path, map[string]any{}); res.StatusCode != 404 {
			t.Errorf("a stranger's %s %s = %d", x.method, x.path, res.StatusCode)
		}
	}
	for _, x := range []struct{ method, path string }{{"GET", "/access"}, {"PUT", "/access"}, {"POST", "/owner"}} {
		if res, _ := admin.do(x.method, "/api/machines/studio"+x.path, map[string]any{}); res.StatusCode != 403 {
			t.Errorf("an admin's %s %s = %d", x.method, x.path, res.StatusCode)
		}
	}

	// Never everyone, and nothing of a whole Mac.
	for _, a := range []map[string]any{{"everyone": []string{"fleet-terminal"}, "people": map[string]any{}},
		{"everyone": []string{}, "people": map[string]any{ben.id(): []string{"terminal"}}}} {
		if res, _ := ann.do("PUT", "/api/machines/studio/access", a); res.StatusCode != 400 {
			t.Errorf("%v = %d", a, res.StatusCode)
		}
	}
	path := rl.s.Dir.Path("owners.json")
	b, _ := os.ReadFile(path)
	all := strings.Replace(string(b), `"everyone": []`, `"everyone": ["fleet-terminal","terminal"]`, 1)
	if all == string(b) {
		all = strings.Replace(string(b), `"everyone": null`, `"everyone": ["fleet-terminal","terminal"]`, 1)
	}
	if all == string(b) {
		t.Fatalf("owners.json = %s", b)
	}
	os.WriteFile(path, []byte(all), 0o600)
	if try(ben) || try(admin) {
		t.Error("a file that says everyone lets everyone in")
	}
	os.WriteFile(path, b, 0o600)

	share(t, ann, "studio", map[string][]string{ben.id(): {"fleet-terminal"}})
	if !try(ben) || try(cy) || try(admin) {
		t.Error("Ben, and only Ben, was let in")
	}
	if got := macsOf(t, ben)["studio"]; got["mine"] != false || got["may"] != true || got["open"] != true || got["shared"] != nil {
		t.Errorf("Ben sees %v", got)
	}
	if got := fmt.Sprint(macsOf(t, ann)["studio"]["shared"]); got != "[Ben]" {
		t.Errorf("shared with %s", got)
	}
	if res, _ := ben.do("PUT", "/api/machines/studio/access", map[string]any{"everyone": []string{}, "people": map[string]any{}}); res.StatusCode != 403 {
		t.Errorf("Ben changes who may use it: %d", res.StatusCode)
	}

	c, _, err := rl.dialWS(ben, "/studio/ft/ws?id=a", rl.http.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	own, _, err := rl.dialWS(ann, "/studio/ft/ws?id=a", rl.http.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer own.Close()
	share(t, ann, "studio", map[string][]string{})
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, _, err := c.ReadMessage(); err == nil || strings.Contains(err.Error(), "timeout") {
		t.Errorf("Ben's terminal is still open: %v", err)
	}
	if try(ben) || len(macsOf(t, ben)) != 0 {
		t.Error("Ben still gets in")
	}
	own.WriteMessage(1, []byte("still here"))
	own.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, b, err := own.ReadMessage(); err != nil || !strings.HasSuffix(string(b), "still here") {
		t.Errorf("the owner's terminal = %q %v", b, err)
	}

	// An admin removes a Mac they can't use.
	if res, _ := admin.do("POST", "/api/machines/studio/revoke", nil); res.StatusCode != 200 || len(macsOf(t, ann)) != 0 {
		t.Errorf("removing it = %d", res.StatusCode)
	}
}

func TestAWaitingMacIsFoundOnlyByItsCode(t *testing.T) {
	rl := newRelay(t, onlyTerminals)
	boss := rl.owner()
	ann, ben, cy := rl.invited(boss, "contributor", "Ann"), rl.invited(boss, "member", "Ben"), rl.invited(boss, "contributor", "Cy")
	rl.joinAs(cy, "studio", machines.ModeTerminals)
	start := func() *enroll.Started {
		s, err := enroll.Start(t.Context(), rl.http.URL, enroll.Request{Hostname: "Studio", Model: "Mac16,9", Arch: "arm64", OS: "macOS 26.2",
			MacUser: "pat", Pubkey: bare(newSigner(t).PublicKey()), Mode: machines.ModeTerminals})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := start()
	find := func(b *browser, code string) (int, map[string]any) {
		res, body := b.do("POST", "/api/enrollments/find", map[string]string{"code": code})
		var out map[string]any
		json.Unmarshal(body, &out)
		return res.StatusCode, out
	}
	if res, _ := boss.do("GET", "/api/enrollments", nil); res.StatusCode != 404 {
		t.Errorf("the waiting Macs are listed: %d", res.StatusCode)
	}
	if n, _ := find(ben, s.PairingCode); n != 403 {
		t.Errorf("a member finds it: %d", n)
	}
	n, got := find(ann, " "+strings.ToLower(strings.ReplaceAll(s.PairingCode, "-", " ")))
	if n != 200 || got["hostname"] != "Studio" || got["request"] != s.Request || got["suggested_id"] != "studio-2" || got["mine"] != nil {
		t.Errorf("found %d %v", n, got) // the other's studio isn't mentioned, only stepped around
	}
	if n, got := find(cy, s.PairingCode); n != 200 || got["suggested_id"] != "studio-2" || fmt.Sprint(got["mine"]) != "map[id:studio label:Studio]" {
		t.Errorf("the owner of studio is told %d %v", n, got)
	}
	for i := range 10 {
		if n, _ := find(ann, "AAA-AAA"); n != 404 {
			t.Fatalf("wrong code %d = %d", i, n)
		}
	}
	if n, _ := find(ann, s.PairingCode); n != http.StatusTooManyRequests {
		t.Errorf("after ten wrong codes = %d", n)
	}
	if n, _ := find(cy, s.PairingCode); n != 200 {
		t.Errorf("another person's = %d", n)
	}
}
