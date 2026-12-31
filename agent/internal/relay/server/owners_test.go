//go:build darwin

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/enroll"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/machines"
	"golang.org/x/crypto/ssh"
)

// people is a fleet where a contributor, ann, owns the Mac studio, and max may use it.
type people struct {
	rl                             *relay
	m                              *mac
	owner, admin, ann, max, cy, mo *browser // the fleet's owner, an admin, two contributors, two members
}

func newPeople(t *testing.T) *people {
	rl := newRelay(t)
	p := &people{rl: rl, owner: rl.owner()}
	p.admin, p.ann = rl.invited(p.owner, "admin", "Ada"), rl.invited(p.owner, "contributor", "Ann")
	p.max, p.mo, p.cy = rl.invited(p.owner, "member", "Max"), rl.invited(p.owner, "member", "Mo"), rl.invited(p.owner, "contributor", "Cy")
	p.m = rl.join(p.ann, "studio")
	p.let(t, machines.Uses, p.max)
	return p
}

// let gives who the uses on studio, and nobody else any.
func (p *people) let(t *testing.T, uses []string, who ...*browser) {
	t.Helper()
	set := map[string][]string{}
	for _, b := range who {
		set[b.id()] = uses
	}
	if res, body := p.ann.do("PUT", "/api/machines/studio/access", map[string]any{"everyone": []string{}, "people": set}); res.StatusCode != 200 {
		t.Fatalf("access = %d %s", res.StatusCode, body)
	}
}

// Who each route lets in. Every registered route is here, or the test fails.
const (
	open     = "anyone, or a key of its own"
	signedIn = "everyone signed in, for what's theirs"
	adds     = "people who may add Macs"
	admins   = "admins"
	manages  = "the Mac's owner and admins"
	owns     = "the Mac's owner"
	uses     = "people the Mac's owner allows"
)

var routeRules = map[string]string{
	"GET /enroll": open, "POST /enroll": open, "GET /enroll/{request}": open,
	"GET /api/me": signedIn, "GET /api/me/keys": signedIn, "POST /api/me/keys": signedIn, "DELETE /api/me/keys/{id}": signedIn,
	"GET /api/enrollments": signedIn, "POST /api/enrollments/{request}/{action}": adds,
	"GET /api/machines": signedIn, "POST /api/machines/{id}/revoke": manages,
	"GET /api/machines/{id}/limits": owns, "PUT /api/machines/{id}/limits": owns,
	"GET /api/machines/{id}/access": owns, "PUT /api/machines/{id}/access": owns, "POST /api/machines/{id}/owner": owns,
	"POST /api/machines/{id}/screens/{n}/end": owns, // and whoever shares it: tested apart
	"POST /api/machines/{id}/update":          manages, "POST /api/machines/{id}/auto-update": manages,
	// Each person has their own, and is answered with nothing of another's (connected_test.go).
	"GET /api/terminal-relays": signedIn, "POST /api/terminal-relays": signedIn, "DELETE /api/terminal-relays/{id}": signedIn,
	"POST /api/agent/update": open, "GET /api/vault": signedIn, "PUT /api/vault/passkey": signedIn, "/api/vault/{id}": signedIn,
	"GET /api/layout/{id}": uses, "PUT /api/layout/{id}": uses,
	"GET /api/slots": open, "POST /api/slots/leases": open, "POST /api/slots/leases/{id}/renew": open, "DELETE /api/slots/leases/{id}": open,
	"GET /api/agent/leases": open, "GET /api/slot-consumers": signedIn, "POST /api/slot-consumers": admins, "DELETE /api/slot-consumers/{name}": admins,
	"GET /api/offload": signedIn, "GET /api/offload/audit": admins,
	"POST /api/offload/pairs": owns, "POST /api/offload/pairs/{id}/{action}": signedIn, // tested apart
	"POST /api/agent/offload": open, "GET /api/machines/{id}/jobs": uses, "GET /api/machines/{id}/claude-accounts": owns,
	"GET /api/compute/hosts": admins, "GET /api/compute/key": signedIn, "POST /api/compute/key": admins,
	"GET /api/admin-access": admins, "POST /api/admin-access/begin": admins, "POST /api/admin-access/finish": admins,
	"DELETE /api/admin-access/{ip}": admins,
	"/api/":                         signedIn, "/": signedIn,

	// auth/http.go
	"GET /api/auth/state": open, "POST /api/auth/setup": open, "POST /api/auth/invite": open, "POST /api/auth/logout": open,
	"POST /api/auth/passkey/register/begin": open, "POST /api/auth/passkey/register/finish": open,
	"POST /api/auth/passkey/login/begin": open, "POST /api/auth/passkey/login/finish": open,
	"GET /auth/github/start": open, "GET /auth/github/callback": open, "GET /oauth2/callback": open,
	"POST /api/auth/email/start": open, "POST /api/auth/email/finish": open, "POST /api/auth/password": open,
	"GET /auth/google/start": open, "GET /auth/google/callback": open,
	"PUT /api/me/email": signedIn, "DELETE /api/me/email": signedIn, "PUT /api/me/password": signedIn,
	"DELETE /api/me/password": signedIn, "DELETE /api/me/signins/{what}": signedIn,
	"GET /api/people": admins, "POST /api/people/invites": admins, "GET /api/people/invites": admins,
	"PATCH /api/people/invites/{id}": admins, "DELETE /api/people/invites/{id}": admins, "DELETE /api/people/{id}": admins,
	"PATCH /api/people/{id}": admins, // and of them only the fleet's owner sets a role: auth's own tests
}

func TestEveryRouteLetsInOnlyWhoItShould(t *testing.T) {
	var src []byte
	for _, file := range []string{"server.go", "../auth/http.go"} {
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		src = append(src, b...)
	}
	routes := regexp.MustCompile(`mux\.HandleFunc\("([^"]+)"`).FindAllStringSubmatch(string(src), -1)
	if len(routes) != len(routeRules) {
		t.Errorf("%d routes, %d rules", len(routes), len(routeRules))
	}
	p := newPeople(t)
	all := map[string]*browser{"the fleet's owner": p.owner, "an admin": p.admin, "the Mac's owner": p.ann,
		"someone allowed": p.max, "a member": p.mo, "a contributor": p.cy}
	in := map[string][]string{
		adds:    {"the fleet's owner", "an admin", "the Mac's owner", "a contributor"},
		admins:  {"the fleet's owner", "an admin"},
		manages: {"the fleet's owner", "an admin", "the Mac's owner"},
		owns:    {"the Mac's owner"},
		uses:    {"the Mac's owner", "someone allowed"},
	}
	check := func(who, method, path, rule string, b *browser) {
		t.Helper()
		// No body: a request let in is then refused as bad, or finds nothing, but never with 403.
		res, body := b.do(method, path, nil)
		allowed := false
		for _, w := range in[rule] {
			allowed = allowed || w == who
		}
		if (res.StatusCode != 403) != allowed {
			t.Errorf("%s: %s %s = %d %s (it's for %s)", who, method, path, res.StatusCode, body, rule)
		}
	}
	for _, r := range routes {
		rule, ok := routeRules[r[1]]
		if !ok {
			t.Errorf("%s has no rule: say who may use it", r[1])
			continue
		}
		if rule == open || rule == signedIn || strings.HasSuffix(r[1], "/revoke") || r[1] == "POST /api/offload/pairs" {
			continue
		}
		method, path, _ := strings.Cut(r[1], " ")
		path = strings.NewReplacer("{id}", "studio", "{n}", "1", "{request}", strings.Repeat("x", 22), "{action}", "approve", "{name}", "ci", "{ip}", "203.0.113.7").Replace(path)
		for who, b := range all {
			check(who, method, path, rule, b)
		}
	}
	for who, b := range all {
		for _, path := range []string{"/studio/", "/studio/screen", "/studio/display", "/studio/ws", "/studio/vnc"} {
			check(who, "GET", path, uses, b)
		}
		for _, path := range []string{"/studio/ft", "/studio/ft/", "/studio/ft/ws", "/studio/ft/events", "/studio/ft/api/panes", "/studio/ft/assets/a.js"} {
			check(who, "GET", path, owns, b)
		}
		if who != "the Mac's owner" && who != "an admin" && who != "the fleet's owner" {
			check(who, "POST", "/api/machines/studio/revoke", manages, b)
		}
	}
	// An admin can delete it, and even then not have it: the Mac has to join again.
	if res, body := p.admin.do("POST", "/api/machines/studio/revoke", nil); res.StatusCode != 200 {
		t.Fatalf("an admin deletes = %d %s", res.StatusCode, body)
	}
}

func TestEachPermissionOpensOnlyItsOwn(t *testing.T) {
	p := newPeople(t)
	status := func(path string) int { res, _ := p.max.do("GET", path, nil); return res.StatusCode }
	for use, want := range map[string][3]bool{machines.Terminal: {true, false, true}, machines.Screen: {false, true, true}, machines.Offload: {false, false, true}} {
		p.let(t, []string{use}, p.max)
		got := [3]bool{status("/studio/") != 403, status("/studio/display") != 403, status("/api/machines/studio/jobs") != 403}
		if got != want {
			t.Errorf("%s: terminal, screen, jobs = %v, want %v", use, got, want)
		}
	}
}

func TestOthersSeeAMacsNameOwnerAndHowBusyItIs(t *testing.T) {
	p := newPeople(t)
	stats := map[string]any{"cpu": 3.5, "cpus": 10.0, "load": []any{1.0, 2.0, 3.0}, "mem_used": 5.0, "mem_total": 9.0, "disk_used": 1.0,
		"disk_total": 2.0, "uptime": 60.0, "sampled": 7.0, "os": "26.1", "arch": "arm64"}
	all := maps.Clone(stats)
	all["hostname"], all["console_user"], all["later"] = "anns-private-mac", "ann", "something new"
	p.m.says(map[string]any{"version": "1.4.0", "system": all, "sessions": []any{map[string]any{"id": "s1"}},
		"offload_jobs": []any{map[string]any{"id": "0123456789ab"}}})
	row := func(b *browser) map[string]any {
		_, body := b.do("GET", "/api/machines", nil)
		var rows []map[string]any
		if json.Unmarshal(body, &rows) != nil || len(rows) != 1 {
			t.Fatalf("%s", body)
		}
		return rows[0]
	}
	for who, b := range map[string]*browser{"a member": p.mo, "the fleet's owner": p.owner} {
		r := row(b)
		if r["label"] != "Studio" || r["online"] != true || r["owner"].(map[string]any)["name"] != "Ann" || r["mine"] != false ||
			len(r["may"].([]any)) != 0 || len(r["sessions"].([]any)) != 0 || r["screens"] != nil ||
			len(r["offload_jobs"].([]any)) != 0 || !reflect.DeepEqual(r["system"], any(stats)) {
			t.Errorf("%s sees %v", who, r)
		}
		if _, has := r["version"]; has != (who == "the fleet's owner") {
			t.Errorf("%s: version shown = %v", who, has)
		}
	}
	if r := row(p.max); r["system"].(map[string]any)["console_user"] != "ann" || len(r["sessions"].([]any)) != 1 || r["mine"] != false || len(r["may"].([]any)) != 3 {
		t.Errorf("someone allowed sees %v", r)
	}
	if r := row(p.ann); r["mine"] != true {
		t.Errorf("its owner sees %v", r)
	}
	p.m.says(map[string]any{"system": "junk"})
	if r := row(p.mo); r["system"] != nil || r["online"] != true {
		t.Errorf("with no stats to read, a member sees %v", r)
	}
}

// Blocking someone ends what they have open now, and nobody else's.
func TestBlockingSomeoneEndsTheirConnections(t *testing.T) {
	p := newPeople(t)
	k := newSigner(t)
	p.max.do("POST", "/api/me/keys", map[string]string{"key": string(ssh.MarshalAuthorizedKey(k.PublicKey()))})
	login, err := ssh.Dial("tcp", p.rl.sshAddr, &ssh.ClientConfig{User: "admin", Auth: []ssh.AuthMethod{ssh.PublicKeys(k)},
		HostKeyCallback: ssh.FixedHostKey(p.rl.host.PublicKey()), Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer login.Close()
	port := func(n int) string { return fmt.Sprintf("localhost:%d", n) }
	forward, err := login.Dial("tcp", port(p.m.cfg.Ports.SSH))
	if err != nil {
		t.Fatal(err)
	}
	ended := make(chan string, 8)
	watch := func(name string, read func() error) {
		go func() {
			for read() == nil {
			}
			ended <- name
		}()
	}
	buf := make([]byte, 64)
	watch("ssh", func() error { _, err := forward.Read(buf); return err })
	for name, b := range map[string]*browser{"max": p.max, "ann": p.ann} {
		for _, path := range []string{"/studio/ws", "/studio/vnc"} {
			ws, _, err := p.rl.dialWS(b, path, p.rl.http.URL)
			if err != nil {
				t.Fatal(name, path, err)
			}
			defer ws.Close()
			watch(name+" "+path, func() error { _, _, err := ws.ReadMessage(); return err })
		}
	}
	next := func() string {
		select {
		case s := <-ended:
			return s
		case <-time.After(5 * time.Second):
			return "nothing"
		}
	}
	p.let(t, []string{machines.Screen}, p.max)
	if a, b := next(), next(); !strings.Contains("ssh max /studio/ws ssh", a+" "+b) || a == b {
		t.Fatal("losing the terminal ended", a, "and", b)
	}
	p.let(t, nil)
	if a := next(); a != "max /studio/vnc" {
		t.Fatal("losing the screen ended", a)
	}
	for _, n := range []int{p.m.cfg.Ports.SSH, p.m.cfg.Ports.VNC} {
		if _, err := login.Dial("tcp", port(n)); err == nil {
			t.Fatal("their key still opens", n)
		}
	}
	select {
	case s := <-ended:
		t.Fatal("the owner lost", s)
	case <-time.After(300 * time.Millisecond):
	}
	// Someone taken out of the fleet loses what's open too.
	p.let(t, machines.Uses, p.max)
	ws, _, err := p.rl.dialWS(p.max, "/studio/ws", p.rl.http.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	watch("after leaving", func() error { _, _, err := ws.ReadMessage(); return err })
	if res, _ := p.owner.do("DELETE", "/api/people/"+p.max.id(), nil); res.StatusCode != 204 {
		t.Fatal(res.StatusCode)
	}
	if a := next(); a != "after leaving" {
		t.Fatal(a)
	}
}

func TestAScreenShareIsEndedByTheMacsOwnerOrWhoeverSharesIt(t *testing.T) {
	p := newPeople(t)
	for _, c := range []struct {
		who  *browser
		want int
	}{{p.owner, 403}, {p.mo, 403}, {p.max, 200}, {p.ann, 200}} {
		ws, _, err := p.rl.dialWS(p.max, "/studio/vnc", p.rl.http.URL)
		if err != nil {
			t.Fatal(err)
		}
		st := p.rl.s.Gateway.Streams(p.m.cfg.Ports.VNC)
		if len(st) == 0 {
			t.Fatal("no share is listed")
		}
		if res, body := c.who.do("POST", fmt.Sprintf("/api/machines/studio/screens/%d/end", st[len(st)-1].ID), nil); res.StatusCode != c.want {
			t.Errorf("%d %s, want %d", res.StatusCode, body, c.want)
		}
		ws.Close()
	}
}

func TestAMacIsGivenAwayOnlyByItsOwner(t *testing.T) {
	p := newPeople(t)
	give := func(by *browser, to string) int {
		res, _ := by.do("POST", "/api/machines/studio/owner", map[string]string{"to": to})
		return res.StatusCode
	}
	for _, b := range []*browser{p.owner, p.admin, p.max, p.cy} {
		if got := give(b, b.id()); got != 403 {
			t.Errorf("someone else took it: %d", got)
		}
	}
	// Nor by putting another Mac in its place.
	started, err := enroll.Start(context.Background(), p.rl.http.URL, enroll.Request{Hostname: "Studio", Model: "Mac16,9",
		Arch: "arm64", OS: "macOS 26.2", MacUser: "pat", Pubkey: bare(newSigner(t).PublicKey())})
	if err != nil {
		t.Fatal(err)
	}
	if res, _ := p.owner.do("POST", "/api/enrollments/"+started.Request+"/approve",
		map[string]any{"code": started.PairingCode, "id": "studio", "replace": true}); res.StatusCode != 403 {
		t.Errorf("the fleet's owner replaced it: %d", res.StatusCode)
	}
	if res, _ := p.owner.do("DELETE", "/api/people/"+p.ann.id(), nil); res.StatusCode != 409 {
		t.Errorf("its owner was removed: %d", res.StatusCode)
	}
	if got := give(p.ann, "nobody"); got != 400 {
		t.Error(got)
	}
	if got := give(p.ann, p.mo.id()); got != 200 {
		t.Fatal(got)
	}
	if res, _ := p.ann.do("GET", "/studio/", nil); res.StatusCode != 403 {
		t.Error("the last owner can still use it")
	}
	if res, _ := p.mo.do("GET", "/api/machines/studio/access", nil); res.StatusCode != 200 {
		t.Error("the new owner, a member, doesn't own it")
	}
	if res, _ := p.owner.do("DELETE", "/api/people/"+p.ann.id(), nil); res.StatusCode != 204 {
		t.Errorf("someone with no Macs can't leave: %d", res.StatusCode)
	}
}

func TestJoiningMacsCodesAreNeverShownAndOnlyAdminsReject(t *testing.T) {
	p := newPeople(t)
	started, err := enroll.Start(context.Background(), p.rl.http.URL, enroll.Request{Hostname: "Air", Model: "Mac15,12",
		Arch: "arm64", OS: "macOS 26.2", MacUser: "pat", Pubkey: bare(newSigner(t).PublicKey())})
	if err != nil {
		t.Fatal(err)
	}
	for who, b := range map[string]*browser{"owner": p.owner, "contributor": p.cy, "member": p.mo} {
		res, body := b.do("GET", "/api/enrollments", nil)
		if res.StatusCode != 200 || strings.Contains(string(body), started.PairingCode) || strings.Contains(string(body), started.Request) != (who != "member") {
			t.Errorf("%s: %d %s", who, res.StatusCode, body)
		}
	}
	if res, _ := p.cy.do("POST", "/api/enrollments/"+started.Request+"/reject", nil); res.StatusCode != 403 {
		t.Error("a contributor turned down a Mac that may be someone else's")
	}
	if res, _ := p.admin.do("POST", "/api/enrollments/"+started.Request+"/reject", nil); res.StatusCode != 200 {
		t.Error(res.StatusCode)
	}
}

// A saved sign-in goes only to the Mac, and the owner, it was saved for.
func TestSavedSignInsAreForgottenWhenAMacChangesHands(t *testing.T) {
	b64 := func(n int) string { return strings.Repeat("A", (n*8+5)/6) }
	for how, change := range map[string]func(p *people) *http.Response{
		"deleted": func(p *people) *http.Response {
			res, _ := p.admin.do("POST", "/api/machines/studio/revoke", nil)
			return res
		},
		"given away": func(p *people) *http.Response {
			res, _ := p.ann.do("POST", "/api/machines/studio/owner", map[string]string{"to": p.cy.id()})
			return res
		},
		"replaced": func(p *people) *http.Response {
			started, err := enroll.Start(context.Background(), p.rl.http.URL, enroll.Request{Hostname: "Studio", Model: "Mac16,9",
				Arch: "arm64", OS: "macOS 26.2", MacUser: "pat", Pubkey: bare(newSigner(t).PublicKey())})
			if err != nil {
				t.Fatal(err)
			}
			res, _ := p.ann.do("POST", "/api/enrollments/"+started.Request+"/approve",
				map[string]any{"code": started.PairingCode, "id": "studio", "replace": true})
			return res
		},
	} {
		t.Run(how, func(t *testing.T) {
			p := newPeople(t)
			p.max.do("PUT", "/api/vault/passkey", map[string]string{"id": "AAAA"})
			if res, body := p.max.do("PUT", "/api/vault/studio", map[string]string{"passkey": "AAAA", "salt": b64(32), "iv": b64(12), "ct": b64(24)}); res.StatusCode != 204 {
				t.Fatalf("%d %s", res.StatusCode, body)
			}
			saved := func() bool {
				_, body := p.max.do("GET", "/api/vault", nil)
				return strings.Contains(string(body), "studio")
			}
			if !saved() {
				t.Fatal("not saved")
			}
			if res := change(p); res.StatusCode != 200 {
				t.Fatal(res.StatusCode)
			}
			if saved() {
				t.Fatal("it could be sent to someone else's Mac")
			}
		})
	}
}

func TestAPairWhoseMacsHaveDifferentOwners(t *testing.T) {
	w := newOffWorld(t, true) // the fleet's owner owns lead and follow
	ann, admin, mo := w.rl.invited(w.owner, "contributor", "Ann"), w.rl.invited(w.owner, "admin", "Ada"), w.rl.member(w.owner)
	post := func(b *browser, path string, body any) (int, string) {
		res, out := b.do("POST", path, body)
		return res.StatusCode, string(out)
	}
	if got, out := post(w.owner, "/api/machines/follow/owner", map[string]string{"to": ann.id()}); got != 200 {
		t.Fatal(got, out)
	}
	create := map[string]any{"leader": "lead", "follower": "follow", "folders": []string{"projects"}, "docker": false}
	for _, b := range []*browser{w.owner, ann, admin, mo} { // ann hasn't allowed it, and the others don't own lead
		if got, out := post(b, "/api/offload/pairs", create); got != 403 {
			t.Fatal(got, out)
		}
	}
	let := func(uses ...string) {
		t.Helper()
		if res, body := ann.do("PUT", "/api/machines/follow/access", map[string]any{"everyone": []string{},
			"people": map[string][]string{w.owner.id(): uses}}); res.StatusCode != 200 {
			t.Fatalf("%d %s", res.StatusCode, body)
		}
	}
	let(machines.Offload)
	got, out := post(w.owner, "/api/offload/pairs", create)
	var p struct {
		ID  string
		Can []string
	}
	if json.Unmarshal([]byte(out), &p); got != 200 || p.ID == "" {
		t.Fatal(got, out)
	}
	view := func(b *browser) string { _, body := b.do("GET", "/api/offload", nil); return string(body) }
	if strings.Contains(view(mo), p.ID) || !strings.Contains(view(admin), p.ID) || !strings.Contains(view(ann), p.ID) {
		t.Fatal("a link is shown to the owners of its Macs, and to admins")
	}
	act := func(b *browser, action string, want int) {
		t.Helper()
		if got, out := post(b, "/api/offload/pairs/"+p.ID+"/"+action, map[string]any{}); got != want {
			t.Errorf("%s = %d %s, want %d", action, got, out, want)
		}
	}
	act(mo, "remove", 404)
	for _, a := range []string{"cancel", "retry", "update", "forwarding", "primary", "auto-update", "plan", "decide"} {
		act(admin, a, 403)
	}
	for _, a := range []string{"update", "forwarding", "auto-update"} {
		act(ann, a, 403) // it's the leader's owner who sends the jobs
	}
	act(w.owner, "primary", 403)
	// Each plan is decided by the owner of the Mac it changes.
	plan := func(b *browser, machine string) int {
		got, _ := post(b, "/api/offload/pairs/"+p.ID+"/plan", map[string]any{"run": "x", "machine": machine, "digest": "x", "approve": true})
		return got
	}
	if plan(w.owner, "follow") != 403 || plan(ann, "lead") != 403 || plan(w.owner, "lead") != 409 || plan(ann, "follow") != 409 {
		t.Fatal("a plan can be decided for someone else's Mac")
	}
	act(ann, "cancel", 200)
	act(ann, "retry", 200)
	act(admin, "delete", 409) // not while it's in use
	act(admin, "remove", 200)
	act(ann, "cancel", 200)
	act(mo, "delete", 404)
	act(ann, "delete", 200)
	if strings.Contains(view(admin), p.ID) {
		t.Fatal("a deleted pair is still listed")
	}
}

func TestBlockingOffloadClosesThePairAndAllowingItOpensItAgain(t *testing.T) {
	w := newOffWorld(t, true)
	ann := w.rl.invited(w.owner, "contributor", "Ann")
	w.toSettingUp()
	w.decide(offAccess, w.askAccess(), true, 200)
	if len(w.opens()) != 1 {
		t.Fatal("it isn't open to begin with")
	}
	// Given to someone else, it's closed until they allow it.
	if res, body := w.owner.do("POST", "/api/machines/follow/owner", map[string]string{"to": ann.id()}); res.StatusCode != http.StatusOK {
		t.Fatalf("%d %s", res.StatusCode, body)
	}
	if len(w.opens()) != 0 {
		t.Fatal("the last owner's Mac can still reach it")
	}
	for uses, want := range map[string]int{machines.Offload: 1, machines.Terminal: 0} {
		ann.do("PUT", "/api/machines/follow/access", map[string]any{"everyone": []string{uses}, "people": map[string]any{}})
		if len(w.opens()) != want {
			t.Errorf("with %s: %d open, want %d", uses, len(w.opens()), want)
		}
	}
}
