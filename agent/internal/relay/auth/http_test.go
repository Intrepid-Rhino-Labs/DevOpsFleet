package auth

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/go-webauthn/webauthn/webauthn"
	"golang.org/x/oauth2"
)

const origin = "https://fleet.example"

// authenticator is a software passkey: ES256, "none" attestation, discoverable.
type authenticator struct {
	key    *ecdsa.PrivateKey
	id     []byte
	handle []byte
	count  uint32
	noUV   bool   // answer without user verification: presence only
	at     string // the origin of the page asking; origin when empty
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func unb64(t *testing.T, s string) []byte {
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func authData(rpID string, flags byte, count uint32, attested []byte) []byte {
	h := sha256.Sum256([]byte(rpID))
	out := append(h[:], flags)
	out = binary.BigEndian.AppendUint32(out, count)
	return append(out, attested...)
}

func clientData(typ, challenge, at string) []byte {
	if at == "" {
		at = origin
	}
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": at, "crossOrigin": false})
	return b
}

// create answers navigator.credentials.create's options.
func (a *authenticator) create(t *testing.T, opts map[string]any) []byte {
	t.Helper()
	pk := opts["publicKey"].(map[string]any)
	rp := pk["rp"].(map[string]any)["id"].(string)
	a.handle = unb64(t, pk["user"].(map[string]any)["id"].(string))
	a.key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	a.id = make([]byte, 16)
	rand.Read(a.id)
	raw, err := a.key.PublicKey.Bytes() // 0x04 || X || Y
	if err != nil {
		t.Fatal(err)
	}
	x, y := raw[1:33], raw[33:65]
	cose, _ := cbor.Marshal(map[int]any{1: 2, 3: -7, -1: 1, -2: x, -3: y})
	attested := append(make([]byte, 16), byte(len(a.id)>>8), byte(len(a.id)))
	attested = append(append(attested, a.id...), cose...)
	ad := authData(rp, 0x01|0x04|0x40|0x08, 0, attested) // UP, UV, AT, BE
	att, _ := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": ad})
	cd := clientData("webauthn.create", pk["challenge"].(string), a.at)
	b, _ := json.Marshal(map[string]any{"id": b64(a.id), "rawId": b64(a.id), "type": "public-key",
		"response": map[string]any{"clientDataJSON": b64(cd), "attestationObject": b64(att)}})
	return b
}

// get answers navigator.credentials.get's options.
func (a *authenticator) get(t *testing.T, opts map[string]any) []byte {
	t.Helper()
	pk := opts["publicKey"].(map[string]any)
	a.count++
	flags := byte(0x01 | 0x04 | 0x08)
	if a.noUV {
		flags &^= 0x04
	}
	ad := authData(pk["rpId"].(string), flags, a.count, nil)
	cd := clientData("webauthn.get", pk["challenge"].(string), a.at)
	h := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), h[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]any{"id": b64(a.id), "rawId": b64(a.id), "type": "public-key",
		"response": map[string]any{"clientDataJSON": b64(cd), "authenticatorData": b64(ad),
			"signature": b64(sig), "userHandle": b64(a.handle)}})
	return b
}

type harness struct {
	t   *testing.T
	s   *Service
	srv *httptest.Server
}

func newHarness(t *testing.T) *harness {
	people, _ := newPeople(t)
	wa, err := webauthn.New(&webauthn.Config{RPID: "fleet.example", RPDisplayName: "Fleet", RPOrigins: []string{origin}})
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, s: &Service{People: people, WebAuthn: wa, Version: "1.2.3"}}
	mux := http.NewServeMux()
	h.s.Routes(mux)
	h.srv = httptest.NewServer(mux)
	t.Cleanup(h.srv.Close)
	return h
}

// browser is one cookie jar.
func (h *harness) browser() *http.Client {
	jar, _ := cookiejar.New(nil)
	return &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (h *harness) call(c *http.Client, method, path string, body any) (int, map[string]any) {
	h.t.Helper()
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case []byte:
		rd = bytes.NewReader(b)
	default:
		j, _ := json.Marshal(b)
		rd = bytes.NewReader(j)
	}
	req, _ := http.NewRequest(method, h.srv.URL+path, rd)
	if rd != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := c.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	var out map[string]any
	json.Unmarshal(raw, &out)
	if out == nil && len(raw) > 0 && raw[0] == '[' {
		var list []any
		json.Unmarshal(raw, &list)
		out = map[string]any{"list": list}
	}
	return res.StatusCode, out
}

func TestSetupThenPasskeySignIn(t *testing.T) {
	h := newHarness(t)
	b := h.browser()
	if _, st := h.call(b, "GET", "/api/auth/state", nil); st["setup"] != true || st["person"] != nil || st["version"] != nil {
		t.Fatalf("state before setup = %v", st)
	}
	code, _ := h.s.People.NewSetupCode()
	if c, r := h.call(b, "POST", "/api/auth/setup", map[string]string{"code": code, "name": "Owner"}); c != 200 || r["role"] != Owner {
		t.Fatalf("setup = %d %v", c, r)
	}
	if _, st := h.call(b, "GET", "/api/auth/state", nil); st["setup"] != false || st["version"] != "1.2.3" || st["person"].(map[string]any)["name"] != "Owner" {
		t.Fatalf("state after setup = %v", st)
	}

	// Add a passkey with the setup session.
	var a authenticator
	c, opts := h.call(b, "POST", "/api/auth/passkey/register/begin", nil)
	if c != 200 {
		t.Fatalf("register begin = %d %v", c, opts)
	}
	if rk := opts["publicKey"].(map[string]any)["authenticatorSelection"].(map[string]any)["residentKey"]; rk != "required" {
		t.Fatalf("residentKey = %v: a passkey must be discoverable", rk)
	}
	if c, r := h.call(b, "POST", "/api/auth/passkey/register/finish", a.create(t, opts)); c != 200 || r["passkeys"] != float64(1) {
		t.Fatalf("register finish = %d %v", c, r)
	}

	// A new browser signs in with it, and no one else's.
	b2 := h.browser()
	c, opts = h.call(b2, "POST", "/api/auth/passkey/login/begin", nil)
	if c != 200 {
		t.Fatalf("login begin = %d", c)
	}
	if c, r := h.call(b2, "POST", "/api/auth/passkey/login/finish", a.get(t, opts)); c != 200 || r["name"] != "Owner" {
		t.Fatalf("login finish = %d %v", c, r)
	}
	if _, st := h.call(b2, "GET", "/api/auth/state", nil); st["person"] == nil {
		t.Fatal("not signed in after a passkey sign-in")
	}
	// A replay of the same answer, or one with no ceremony, fails.
	b3 := h.browser()
	if c, _ := h.call(b3, "POST", "/api/auth/passkey/login/finish", a.get(t, opts)); c != 400 {
		t.Fatalf("finish without begin = %d", c)
	}
	var stranger authenticator
	stranger.create(t, map[string]any{"publicKey": map[string]any{"rp": map[string]any{"id": "fleet.example"},
		"user": map[string]any{"id": b64([]byte("someone-else"))}, "challenge": b64([]byte("x"))}})
	_, opts = h.call(b3, "POST", "/api/auth/passkey/login/begin", nil)
	if c, _ := h.call(b3, "POST", "/api/auth/passkey/login/finish", stranger.get(t, opts)); c != 401 {
		t.Fatalf("a stranger's passkey = %d", c)
	}

	// Signing out ends the session.
	h.call(b2, "POST", "/api/auth/logout", nil)
	if _, st := h.call(b2, "GET", "/api/auth/state", nil); st["person"] != nil {
		t.Fatal("still signed in after signing out")
	}
}

func TestRegisteringNeedsASession(t *testing.T) {
	h := newHarness(t)
	if c, _ := h.call(h.browser(), "POST", "/api/auth/passkey/register/begin", nil); c != 401 {
		t.Fatalf("register without a session = %d", c)
	}
}

func TestInvitesAndPeopleAPI(t *testing.T) {
	h := newHarness(t)
	ob := h.browser()
	code, _ := h.s.People.NewSetupCode()
	h.call(ob, "POST", "/api/auth/setup", map[string]string{"code": code, "name": "Owner"})
	c, inv := h.call(ob, "POST", "/api/people/invites", map[string]string{"role": "member"})
	if c != 201 || !strings.HasPrefix(inv["link"].(string), "/invite#") {
		t.Fatalf("invite = %d %v", c, inv)
	}
	mb := h.browser()
	tok := strings.TrimPrefix(inv["link"].(string), "/invite#")
	_, extra := h.call(ob, "POST", "/api/people/invites", map[string]string{"role": "admin"})
	_, got := h.call(ob, "GET", "/api/people/invites", nil)
	invites := got["list"].([]any)
	if len(invites) != 2 || strings.Contains(fmt.Sprint(invites), strings.TrimPrefix(extra["link"].(string), "/invite#")) {
		t.Fatalf("invites = %v", invites)
	}
	path := "/api/people/invites/" + invites[1].(map[string]any)["id"].(string)
	if c, r := h.call(ob, "PATCH", path, map[string]string{"role": "member"}); c != 200 || r["role"] != Member {
		t.Fatalf("change an invite = %d %v", c, r)
	}
	if c, _ := h.call(ob, "DELETE", path, nil); c != 204 {
		t.Fatalf("cancel an invite = %d", c)
	}
	if c, r := h.call(mb, "POST", "/api/auth/invite", map[string]string{"token": tok, "name": "Max"}); c != 200 || r["role"] != Member {
		t.Fatalf("accept = %d %v", c, r)
	}
	if c, _ := h.call(mb, "GET", "/api/people", nil); c != 403 {
		t.Fatalf("a member lists people = %d", c)
	}
	if c, _ := h.call(mb, "POST", "/api/people/invites", map[string]string{"role": "admin"}); c != 403 {
		t.Fatalf("a member invites = %d", c)
	}
	c, list := h.call(ob, "GET", "/api/people", nil)
	people := list["list"].([]any)
	if c != 200 || len(people) != 2 {
		t.Fatalf("people = %d %v", c, list)
	}
	maxID := people[1].(map[string]any)["id"].(string)
	if c, r := h.call(ob, "PATCH", "/api/people/"+maxID, map[string]string{"role": "admin"}); c != 200 || r["role"] != Admin {
		t.Fatalf("promote = %d %v", c, r)
	}
	if c, _ := h.call(ob, "DELETE", "/api/people/"+maxID, nil); c != 204 {
		t.Fatalf("remove = %d", c)
	}
	if _, st := h.call(mb, "GET", "/api/auth/state", nil); st["person"] != nil {
		t.Fatal("a removed person is still signed in")
	}
}

func TestGitHubSignInAndLink(t *testing.T) {
	h := newHarness(t)
	account := map[string]any{"id": 4242, "login": "octo"}
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login/oauth/access_token":
			r.ParseForm()
			if r.Form.Get("code") != "good" {
				w.WriteHeader(400)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"access_token":"tok","token_type":"bearer"}`)
		case "/user":
			if r.Header.Get("Authorization") != "Bearer tok" {
				w.WriteHeader(401)
				return
			}
			json.NewEncoder(w).Encode(account)
		}
	}))
	defer gh.Close()
	h.s.GitHub = &oauth2.Config{ClientID: "id", ClientSecret: "secret",
		Endpoint: oauth2.Endpoint{AuthURL: gh.URL + "/login/oauth/authorize", TokenURL: gh.URL + "/login/oauth/access_token"}}
	h.s.GitHubAPI = gh.URL

	// GitHub's leg: start, then come back with the state and a code.
	round := func(b *http.Client, start, code string) string {
		res, err := b.Get(h.srv.URL + start)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		loc, _ := url.Parse(res.Header.Get("Location"))
		state := loc.Query().Get("state")
		res, err = b.Get(h.srv.URL + "/auth/github/callback?code=" + code + "&state=" + url.QueryEscape(state))
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.Header.Get("Location")
	}

	// Not in the fleet yet: refused, with a reason.
	if to := round(h.browser(), "/auth/github/start", "good"); !strings.Contains(to, "isn%27t+in+this+fleet") {
		t.Fatalf("a stranger lands on %q", to)
	}
	// The owner links GitHub, then signs in with it in a new browser.
	ob := h.browser()
	code, _ := h.s.People.NewSetupCode()
	h.call(ob, "POST", "/api/auth/setup", map[string]string{"code": code, "name": "Owner"})
	if to := round(ob, "/auth/github/start?link=1", "good"); to != "/people" {
		t.Fatalf("link lands on %q", to)
	}
	b2 := h.browser()
	if to := round(b2, "/auth/github/start", "good"); to != "/" {
		t.Fatalf("sign-in lands on %q", to)
	}
	if _, st := h.call(b2, "GET", "/api/auth/state", nil); st["person"].(map[string]any)["github_login"] != "octo" {
		t.Fatalf("state = %v", st)
	}
	// A bad code, or a callback without its start, signs nobody in.
	b3 := h.browser()
	round(b3, "/auth/github/start", "bad")
	if _, st := h.call(b3, "GET", "/api/auth/state", nil); st["person"] != nil {
		t.Fatal("a refused code signed in")
	}
	res, _ := b3.Get(h.srv.URL + "/auth/github/callback?code=good&state=forged")
	res.Body.Close()
	if _, st := h.call(b3, "GET", "/api/auth/state", nil); st["person"] != nil {
		t.Fatal("a forged state signed in")
	}
}

func TestWithoutPasskeysTheRestStillWorks(t *testing.T) {
	h := newHarness(t)
	h.s.WebAuthn = nil
	b := h.browser()
	if _, st := h.call(b, "GET", "/api/auth/state", nil); st["passkeys"] != false {
		t.Fatalf("state = %v", st)
	}
	if c, _ := h.call(b, "POST", "/api/auth/passkey/login/begin", nil); c != 404 {
		t.Fatalf("passkey login without passkeys = %d", c)
	}
	code, _ := h.s.People.NewSetupCode()
	if c, _ := h.call(b, "POST", "/api/auth/setup", map[string]string{"code": code, "name": "Owner"}); c != 200 {
		t.Fatalf("setup = %d", c)
	}
}
