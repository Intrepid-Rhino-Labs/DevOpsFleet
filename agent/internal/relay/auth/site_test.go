package auth

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/go-webauthn/webauthn/webauthn"
	"golang.org/x/oauth2"
)

// asHost sends every request with one Host header. The cookie jar goes by the address dialed, so one browser here has
// the same cookies at both names, which a real one never has: what stops it is then the relay alone.
type asHost struct{ host string }

func (a *asHost) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Host = a.host
	return http.DefaultTransport.RoundTrip(r)
}

const oldName, oldOrigin = "old.example", "https://old.example"

func twoNames(t *testing.T) *harness {
	h := newHarness(t)
	wa, err := webauthn.New(&webauthn.Config{RPID: oldName, RPDisplayName: "Fleet", RPOrigins: []string{oldOrigin}})
	if err != nil {
		t.Fatal(err)
	}
	gh := func(at string) *oauth2.Config {
		return &oauth2.Config{ClientID: "id", RedirectURL: at + "/auth/github/callback", Endpoint: oauth2.Endpoint{AuthURL: "https://github.example/authorize"}}
	}
	h.s.Origin, h.s.GitHub = origin, gh(origin)
	h.s.Old = &Site{Host: oldName, Origin: oldOrigin, WebAuthn: wa, GitHub: gh(oldOrigin)}
	return h
}

func rpOf(opts map[string]any) string {
	pk := opts["publicKey"].(map[string]any)
	if rp, ok := pk["rp"].(map[string]any); ok {
		return rp["id"].(string)
	}
	return pk["rpId"].(string)
}

func TestAPasskeyForEachName(t *testing.T) {
	h := twoNames(t)
	at := &asHost{oldName + ":443"}
	b := h.browser()
	b.Transport = at
	code, _ := h.s.People.NewSetupCode()
	h.call(b, "POST", "/api/auth/setup", map[string]string{"code": code, "name": "Owner"})

	keys := map[string]*authenticator{oldName: {at: oldOrigin}, "fleet.example": {}}
	for name, key := range keys {
		at.host = name
		_, opts := h.call(b, "POST", "/api/auth/passkey/register/begin", nil)
		if rpOf(opts) != name {
			t.Fatalf("a passkey made at %s is for %s", name, rpOf(opts))
		}
		if c, r := h.call(b, "POST", "/api/auth/passkey/register/finish", key.create(t, opts)); c != 200 {
			t.Fatalf("register at %s = %d %v", name, c, r)
		}
	}
	signIn := func(begin, finish string, key *authenticator) int {
		at := &asHost{begin}
		who := h.browser()
		who.Transport = at
		_, opts := h.call(who, "POST", "/api/auth/passkey/login/begin", nil)
		at.host = finish
		c, _ := h.call(who, "POST", "/api/auth/passkey/login/finish", key.get(t, opts))
		return c
	}
	for name, key := range keys {
		if c := signIn(name, name, key); c != 200 {
			t.Errorf("sign in at %s = %d", name, c)
		}
	}
	if c := signIn(oldName, "fleet.example", keys[oldName]); c != 400 {
		t.Errorf("begun at the old name, finished at the new = %d", c)
	}
	if c := signIn("fleet.example", oldName, keys["fleet.example"]); c != 400 {
		t.Errorf("begun at the new name, finished at the old = %d", c)
	}
	if c := signIn("fleet.example", "fleet.example", keys[oldName]); c != 401 {
		t.Errorf("the old name's passkey at the new one = %d", c)
	}
}

func TestGitHubSendsPeopleBackToTheNameTheyCameTo(t *testing.T) {
	h := twoNames(t)
	for name, want := range map[string]string{oldName: oldOrigin, "OLD.example": oldOrigin, "fleet.example": origin, "other.example": origin} {
		b := h.browser()
		b.Transport = &asHost{name}
		res, err := b.Get(h.srv.URL + "/auth/github/start")
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		to, _ := url.Parse(res.Header.Get("Location"))
		if got := to.Query().Get("redirect_uri"); got != want+"/auth/github/callback" {
			t.Errorf("from %s back to %s", name, got)
		}
	}
	if mailLink(oldOrigin, "T") != "https://old.example/signin/email#T" {
		t.Error("a mailed link goes to another name")
	}
}
