package auth

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

// fakeMail keeps what would be sent.
type fakeMail struct{ sent chan [3]string }

func (m *fakeMail) Send(_ context.Context, to, subject, body string) error {
	m.sent <- [3]string{to, subject, body}
	return nil
}

// next is the next mail, or fails the test.
func (m *fakeMail) next(t *testing.T) [3]string {
	t.Helper()
	select {
	case got := <-m.sent:
		return got
	case <-time.After(5 * time.Second):
		t.Fatal("no mail was sent")
	}
	return [3]string{}
}

// none checks no mail goes out.
func (m *fakeMail) none(t *testing.T) {
	t.Helper()
	select {
	case got := <-m.sent:
		t.Fatalf("a mail went out: %v", got)
	case <-time.After(300 * time.Millisecond):
	}
}

var linkToken = regexp.MustCompile(`/signin/email#([A-Za-z0-9_-]+)`)

func tokenIn(t *testing.T, body string) string {
	t.Helper()
	m := linkToken.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no link in %q", body)
	}
	return m[1]
}

// mailHarness is the harness with mail, a clock, and the owner signed in on ob.
func mailHarness(t *testing.T) (*harness, *fakeMail, *http.Client, *time.Time) {
	h := newHarness(t)
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	h.s.People.Now = func() time.Time { return now }
	mail := &fakeMail{sent: make(chan [3]string, 16)}
	h.s.Mail, h.s.Origin = mail, origin
	ob := h.browser()
	code, _ := h.s.People.NewSetupCode()
	if c, r := h.call(ob, "POST", "/api/auth/setup", map[string]string{"code": code, "name": "Owner"}); c != 200 {
		t.Fatalf("setup %d %v", c, r)
	}
	return h, mail, ob, &now
}

func signedIn(h *harness, b *http.Client) map[string]any {
	_, st := h.call(b, "GET", "/api/auth/state", nil)
	p, _ := st["person"].(map[string]any)
	return p
}

func TestSignInLinksGoOnlyToConfirmedAddresses(t *testing.T) {
	h, mail, ob, now := mailHarness(t)
	if _, st := h.call(h.browser(), "GET", "/api/auth/state", nil); st["email"] != true || st["passwords"] != true {
		t.Fatalf("state %v", st)
	}
	for _, bad := range []string{"", "owner", "Owner <o@example.com>", "o@example.com\r\nBcc: x@example.com", "o@localhost", "<o@example.com>"} {
		if c, _ := h.call(ob, "PUT", "/api/me/email", map[string]string{"email": bad}); c != 400 {
			t.Fatalf("%q: %d", bad, c)
		}
	}
	c, r := h.call(ob, "PUT", "/api/me/email", map[string]string{"email": "owner@example.com"})
	if c != 200 || r["sent"] != true || r["person"].(map[string]any)["email_verified"] != false {
		t.Fatalf("set email %d %v", c, r)
	}
	confirm := mail.next(t)
	if confirm[0] != "owner@example.com" || !strings.Contains(confirm[1], "Confirm") {
		t.Fatal(confirm)
	}

	// Not confirmed yet: asking for a sign-in link answers the same, and sends nothing.
	stranger := h.browser()
	if c, r := h.call(stranger, "POST", "/api/auth/email/start", map[string]string{"email": "owner@example.com"}); c != 202 || r["sent"] != true {
		t.Fatalf("start %d %v", c, r)
	}
	mail.none(t)

	// The confirming link confirms, in any browser, and signs no one in.
	c, r = h.call(stranger, "POST", "/api/auth/email/finish", map[string]string{"token": tokenIn(t, confirm[2])})
	if c != 200 || r["kind"] != "verify" || signedIn(h, stranger) != nil {
		t.Fatalf("confirm %d %v", c, r)
	}
	if signedIn(h, ob)["email_verified"] != true {
		t.Fatal("not confirmed")
	}

	// Now a sign-in link comes, for any spelling of the address, and works once.
	h.call(stranger, "POST", "/api/auth/email/start", map[string]string{"email": "OWNER@example.com"})
	m := mail.next(t)
	if m[0] != "owner@example.com" || !strings.Contains(m[2], origin+"/signin/email#") {
		t.Fatal(m)
	}
	tok := tokenIn(t, m[2])
	if c, r := h.call(stranger, "POST", "/api/auth/email/finish", map[string]string{"token": tok}); c != 200 || r["kind"] != "signin" {
		t.Fatalf("finish %d %v", c, r)
	}
	if p := signedIn(h, stranger); p == nil || p["name"] != "Owner" {
		t.Fatal("the link didn't sign in")
	}
	if c, _ := h.call(h.browser(), "POST", "/api/auth/email/finish", map[string]string{"token": tok}); c != 404 {
		t.Fatalf("a used link: %d", c)
	}

	// Nobody's address: the same answer, no mail.
	if c, _ := h.call(h.browser(), "POST", "/api/auth/email/start", map[string]string{"email": "nobody@example.com"}); c != 202 {
		t.Fatal(c)
	}
	mail.none(t)

	// A link lasts 15 minutes, and a newer one replaces it. (Three links for the address are used up.)
	h.s.limits = limits{}
	h.call(h.browser(), "POST", "/api/auth/email/start", map[string]string{"email": "owner@example.com"})
	old := tokenIn(t, mail.next(t)[2])
	h.call(h.browser(), "POST", "/api/auth/email/start", map[string]string{"email": "owner@example.com"})
	newer := tokenIn(t, mail.next(t)[2])
	if c, _ := h.call(h.browser(), "POST", "/api/auth/email/finish", map[string]string{"token": old}); c != 404 {
		t.Fatalf("a replaced link: %d", c)
	}
	*now = now.Add(LinkTTL + time.Second)
	if c, _ := h.call(h.browser(), "POST", "/api/auth/email/finish", map[string]string{"token": newer}); c != 404 {
		t.Fatalf("an expired link: %d", c)
	}
}

func TestSignInLinksAreLimited(t *testing.T) {
	h, mail, ob, _ := mailHarness(t)
	h.call(ob, "PUT", "/api/me/email", map[string]string{"email": "owner@example.com"})
	h.call(ob, "POST", "/api/auth/email/finish", map[string]string{"token": tokenIn(t, mail.next(t)[2])})
	ip := "198.51.100.1"
	h.s.ClientIP = func(*http.Request) string { return ip }
	for range 3 {
		h.call(h.browser(), "POST", "/api/auth/email/start", map[string]string{"email": "owner@example.com"})
		mail.next(t)
	}
	// The fourth for the address in 15 minutes answers the same and sends nothing.
	if c, _ := h.call(h.browser(), "POST", "/api/auth/email/start", map[string]string{"email": "owner@example.com"}); c != 202 {
		t.Fatal(c)
	}
	mail.none(t)
	// One address asks too often for links: 429 from then on.
	for i := range 6 {
		h.call(h.browser(), "POST", "/api/auth/email/start", map[string]string{"email": fmt.Sprintf("x%d@example.com", i)})
	}
	if c, _ := h.call(h.browser(), "POST", "/api/auth/email/start", map[string]string{"email": "y@example.com"}); c != 429 {
		t.Fatalf("the 11th from one address: %d", c)
	}
	ip = "198.51.100.2"
	if c, _ := h.call(h.browser(), "POST", "/api/auth/email/start", map[string]string{"email": "y@example.com"}); c != 202 {
		t.Fatalf("another address: %d", c)
	}
}

func TestWithoutMailThereAreNoLinks(t *testing.T) {
	h := newHarness(t)
	if _, st := h.call(h.browser(), "GET", "/api/auth/state", nil); st["email"] != false {
		t.Fatal(st)
	}
	if c, _ := h.call(h.browser(), "POST", "/api/auth/email/start", map[string]string{"email": "o@example.com"}); c != 404 {
		t.Fatal(c)
	}
	ob := h.browser()
	code, _ := h.s.People.NewSetupCode()
	h.call(ob, "POST", "/api/auth/setup", map[string]string{"code": code, "name": "Owner"})
	// The address is kept, unconfirmed, for a password to sign in with.
	if c, r := h.call(ob, "PUT", "/api/me/email", map[string]string{"email": "o@example.com"}); c != 200 || r["sent"] != false {
		t.Fatalf("%d %v", c, r)
	}
}

func TestPasswordsSignInWithTheEmailAddress(t *testing.T) {
	h, mail, ob, _ := mailHarness(t)
	if c, _ := h.call(ob, "PUT", "/api/me/password", map[string]string{"password": "correct horse battery"}); c != 409 {
		t.Fatalf("a password before an address: %d", c)
	}
	h.call(ob, "PUT", "/api/me/email", map[string]string{"email": "owner@example.com"})
	mail.next(t)
	for _, short := range []string{"", "eleven char", strings.Repeat("x", 257)} {
		if c, _ := h.call(ob, "PUT", "/api/me/password", map[string]string{"password": short}); c != 400 {
			t.Fatalf("%q: %d", short, c)
		}
	}
	if c, r := h.call(ob, "PUT", "/api/me/password", map[string]string{"password": "correct horse battery"}); c != 200 || r["password"] != true {
		t.Fatalf("%d %v", c, r)
	}

	// The hash never leaves the relay.
	_, people := h.call(ob, "GET", "/api/people", nil)
	if b, _ := json.Marshal(people); strings.Contains(string(b), "argon2") {
		t.Fatalf("%s", b)
	}
	raw, _ := os.ReadFile(h.s.People.Dir.Path("people.json"))
	if !strings.Contains(string(raw), "$argon2id$v=19$m=19456,t=2,p=1$") || strings.Contains(string(raw), "correct horse") {
		t.Fatal("the password isn't kept as an argon2id hash")
	}

	b2 := h.browser()
	if c, r := h.call(b2, "POST", "/api/auth/password", map[string]string{"email": "Owner@Example.com", "password": "correct horse battery"}); c != 200 || r["name"] != "Owner" {
		t.Fatalf("%d %v", c, r)
	}
	wrong, _ := h.call(h.browser(), "POST", "/api/auth/password", map[string]string{"email": "owner@example.com", "password": "incorrect horse"})
	_, nobody := h.call(h.browser(), "POST", "/api/auth/password", map[string]string{"email": "nobody@example.com", "password": "incorrect horse"})
	if wrong != 401 {
		t.Fatal(wrong)
	}
	if nobody["error"] != "that email address and password don't match" {
		t.Fatal(nobody)
	}

	// Changing it needs the current one, and signs out everywhere else.
	if c, _ := h.call(ob, "PUT", "/api/me/password", map[string]string{"current": "nope", "password": "a new long password"}); c != 403 {
		t.Fatal(c)
	}
	if c, _ := h.call(ob, "PUT", "/api/me/password", map[string]string{"current": "correct horse battery", "password": "a new long password"}); c != 200 {
		t.Fatal(c)
	}
	if signedIn(h, b2) != nil || signedIn(h, ob) == nil {
		t.Fatal("changing the password didn't end only the other sessions")
	}
	if c, _ := h.call(h.browser(), "POST", "/api/auth/password", map[string]string{"email": "owner@example.com", "password": "correct horse battery"}); c != 401 {
		t.Fatalf("the old password: %d", c)
	}
}

func TestPasswordGuessesAreLimited(t *testing.T) {
	h, mail, ob, _ := mailHarness(t)
	h.call(ob, "PUT", "/api/me/email", map[string]string{"email": "owner@example.com"})
	mail.next(t)
	h.call(ob, "PUT", "/api/me/password", map[string]string{"password": "correct horse battery"})
	ip := 0
	h.s.ClientIP = func(*http.Request) string { ip++; return fmt.Sprintf("198.51.100.%d", ip) } // spread out
	for range 10 {
		if c, _ := h.call(h.browser(), "POST", "/api/auth/password", map[string]string{"email": "owner@example.com", "password": "guess guess guess"}); c != 401 {
			t.Fatal(c)
		}
	}
	// Ten wrong guesses at one address in 15 minutes, from anywhere: even the right password waits.
	if c, _ := h.call(h.browser(), "POST", "/api/auth/password", map[string]string{"email": "owner@example.com", "password": "correct horse battery"}); c != 429 {
		t.Fatalf("after 10 guesses: %d", c)
	}
	// From one place, 20 tries of any addresses.
	h.s.ClientIP = func(*http.Request) string { return "203.0.113.9" }
	for i := range 20 {
		h.call(h.browser(), "POST", "/api/auth/password", map[string]string{"email": fmt.Sprintf("p%d@example.com", i), "password": "guess guess guess"})
	}
	if c, _ := h.call(h.browser(), "POST", "/api/auth/password", map[string]string{"email": "q@example.com", "password": "guess guess guess"}); c != 429 {
		t.Fatalf("the 21st from one place: %d", c)
	}
}

func TestTheLastWayInCantBeRemoved(t *testing.T) {
	h := newHarness(t) // no mail: an address alone is no way in
	ob := h.browser()
	code, _ := h.s.People.NewSetupCode()
	h.call(ob, "POST", "/api/auth/setup", map[string]string{"code": code, "name": "Owner"})
	h.call(ob, "PUT", "/api/me/email", map[string]string{"email": "o@example.com"})
	h.call(ob, "PUT", "/api/me/password", map[string]string{"password": "correct horse battery"})
	if c, _ := h.call(ob, "DELETE", "/api/me/password", nil); c != 409 {
		t.Fatalf("removing the only way in: %d", c)
	}
	if c, _ := h.call(ob, "DELETE", "/api/me/email", nil); c != 409 {
		t.Fatalf("removing the address a password uses: %d", c)
	}
	if c, _ := h.call(ob, "DELETE", "/api/me/signins/github", nil); c != 404 {
		t.Fatalf("removing GitHub the person doesn't have: %d", c)
	}
	p, _ := h.s.People.List()
	h.s.People.LinkGitHub(p[0].ID, 7, "octo")
	if c, r := h.call(ob, "DELETE", "/api/me/password", nil); c != 200 || r["password"] != false {
		t.Fatalf("with GitHub too: %d %v", c, r)
	}
	if c, _ := h.call(ob, "DELETE", "/api/me/signins/github", nil); c != 409 {
		t.Fatalf("removing GitHub, the only way in: %d", c)
	}
	if c, _ := h.call(ob, "DELETE", "/api/me/signins/nope", nil); c != 404 {
		t.Fatal(c)
	}
}

func TestGoogleSignInAndLinkWithPKCE(t *testing.T) {
	h := newHarness(t)
	var mu sync.Mutex
	challenge := ""
	g := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			r.ParseForm()
			sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
			mu.Lock()
			ok := r.Form.Get("code") == "good" && base64.RawURLEncoding.EncodeToString(sum[:]) == challenge
			mu.Unlock()
			if !ok {
				w.WriteHeader(400)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"access_token":"gtok","token_type":"bearer"}`)
		case "/userinfo":
			if r.Header.Get("Authorization") != "Bearer gtok" {
				w.WriteHeader(401)
				return
			}
			fmt.Fprint(w, `{"sub":"1077","email":"o@mail.example","email_verified":true}`)
		}
	}))
	defer g.Close()
	h.s.Google = &oauth2.Config{ClientID: "id", ClientSecret: "secret", Endpoint: oauth2.Endpoint{AuthURL: g.URL + "/auth", TokenURL: g.URL + "/token"}}
	h.s.GoogleUserinfo = g.URL + "/userinfo"

	round := func(b *http.Client, start string) string {
		res, err := b.Get(h.srv.URL + start)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		loc, _ := url.Parse(res.Header.Get("Location"))
		if loc.Query().Get("code_challenge_method") != "S256" {
			t.Fatalf("no PKCE: %s", loc)
		}
		mu.Lock()
		challenge = loc.Query().Get("code_challenge")
		mu.Unlock()
		res, err = b.Get(h.srv.URL + "/auth/google/callback?code=good&state=" + url.QueryEscape(loc.Query().Get("state")))
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.Header.Get("Location")
	}
	if to := round(h.browser(), "/auth/google/start"); !strings.Contains(to, "linked+to+anyone") {
		t.Fatalf("a stranger lands on %q", to)
	}
	ob := h.browser()
	code, _ := h.s.People.NewSetupCode()
	h.call(ob, "POST", "/api/auth/setup", map[string]string{"code": code, "name": "Owner"})
	if to := round(ob, "/auth/google/start?link=1"); to != "/people" {
		t.Fatalf("link lands on %q", to)
	}
	b2 := h.browser()
	if to := round(b2, "/auth/google/start"); to != "/" {
		t.Fatalf("sign-in lands on %q", to)
	}
	if p := signedIn(h, b2); p == nil || p["google"] != "o@mail.example" {
		t.Fatalf("%v", p)
	}
	// A callback from no start, or with another state, signs no one in.
	b3 := h.browser()
	res, _ := b3.Get(h.srv.URL + "/auth/google/callback?code=good&state=x")
	res.Body.Close()
	if signedIn(h, b3) != nil || !strings.Contains(res.Header.Get("Location"), "expired") {
		t.Fatal(res.Header.Get("Location"))
	}
}

func TestPasswordHashes(t *testing.T) {
	h := HashPassword("correct horse battery")
	if !CheckPassword(h, "correct horse battery") || CheckPassword(h, "correct horse batterY") {
		t.Fatal("round trip")
	}
	if a, b := HashPassword("same"), HashPassword("same"); a == b {
		t.Fatal("no salt")
	}
	parts := strings.Split(h, "$")
	for _, bad := range []string{"", "plain", strings.Replace(h, "argon2id", "argon2i", 1),
		strings.Join(append(append([]string{}, parts[:3]...), "m=999999999,t=2,p=1", parts[4], parts[5]), "$"),
		strings.Join(append(append([]string{}, parts[:5]...), ""), "$")} {
		if CheckPassword(bad, "correct horse battery") {
			t.Fatalf("%q", bad)
		}
	}
}

func TestMailCarriesNoAddedHeaders(t *testing.T) {
	for _, bad := range []string{"a@b.example\r\nBcc: c@d.example", "a@b.example\nX: y", "A <a@b.example>", "a@b.example, c@d.example", `"a"@b.example`, "a@b", strings.Repeat("a", 250) + "@b.example"} {
		if CleanEmail(bad) != "" {
			t.Fatalf("%q passed", bad)
		}
	}
	if CleanEmail(" a.b+c@d.example ") != "a.b+c@d.example" {
		t.Fatal("a plain address was refused")
	}
	msg := string(Message("fleet@relay.example", "a@b.example", "Sign in", "Hello Ø\nline two\n", time.Unix(0, 0)))
	head, body, _ := strings.Cut(msg, "\r\n\r\n")
	if strings.Count(head, "\r\n") != 7 || !strings.Contains(head, "To: <a@b.example>\r\n") || !strings.Contains(body, "Hello =C3=98\r\nline two") {
		t.Fatalf("%q", msg)
	}
}

// A mail server on this host may go without TLS; the message arrives through real SMTP.
func TestSMTPSendsToALocalServer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	got := make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		say := func(s string) { fmt.Fprint(c, s+"\r\n") }
		say("220 test")
		var data strings.Builder
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			switch cmd := strings.ToUpper(strings.TrimSpace(line)); {
			case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
				say("250 test")
			case strings.HasPrefix(cmd, "MAIL"), strings.HasPrefix(cmd, "RCPT"):
				say("250 ok")
			case cmd == "DATA":
				say("354 go")
				for {
					l, err := r.ReadString('\n')
					if err != nil || l == ".\r\n" {
						break
					}
					data.WriteString(l)
				}
				say("250 queued")
			case cmd == "QUIT":
				say("221 bye")
				got <- data.String()
				return
			default:
				say("250 ok")
			}
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	m := &SMTP{Host: "127.0.0.1", Port: port, From: "fleet@relay.example"}
	if err := m.Send(context.Background(), "a@b.example", "Sign in", "the link"); err != nil {
		t.Fatal(err)
	}
	if d := <-got; !strings.Contains(d, "To: <a@b.example>") || !strings.Contains(d, "the link") {
		t.Fatalf("%q", d)
	}
	if err := (&SMTP{Host: "127.0.0.1", Port: port, From: "Fleet <x@y.example>"}).Send(context.Background(), "a@b.example", "s", "b"); err == nil {
		t.Fatal("a from with a name was used")
	}
}
