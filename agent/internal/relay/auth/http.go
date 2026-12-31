package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/httpx"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"golang.org/x/oauth2"
)

const (
	CookieName     = "fleet_session"
	ceremonyCookie = "fleet_ceremony"
	ceremonyTTL    = 5 * time.Minute
)

// Service serves sign-in and the people API.
type Service struct {
	People *People
	// WebAuthn is nil when passkeys can't work here: a relay reached by IP address rather than a name.
	WebAuthn *webauthn.WebAuthn
	// GitHub is nil when the relay has no GitHub OAuth app; GitHub sign-in is then not offered.
	GitHub    *oauth2.Config
	GitHubAPI string // https://api.github.com unless a test says otherwise
	// Secure marks cookies Secure: always, except in tests over plain HTTP.
	Secure bool
	// Removing, when set, runs remove, which takes the person out, or refuses: they still own Macs.
	Removing func(id string, remove func() error) error
	// Removed is told when a person leaves, after their sessions end, so what else they hold ends too.
	Removed func(id string)
	// Google is nil when the relay has no Google OAuth client; Google sign-in is then not offered.
	Google         *oauth2.Config
	GoogleUserinfo string // Google's OpenID userinfo endpoint unless a test says otherwise
	// Mail is nil when the relay has no mail settings: sign-in links are then not offered.
	Mail Mailer
	// Version is the relay's own, told to people who are signed in.
	Version string
	// Only is what a relay for one thing is for (relay.json's "only"), told to anyone.
	Only string
	// Origin is https://host, for the links mail carries.
	Origin string
	// Old is the name this relay had before, while it still answers to it; nil when it has only one.
	Old *Site
	// ClientIP is who a request came from, for rate limits; the connection's address when nil.
	ClientIP func(r *http.Request) string

	mu         sync.Mutex
	ceremonies map[string]ceremony
	limits     limits
	hashing    chan struct{}
}

type ceremony struct {
	kind     string // register | login | github
	origin   string // the name it began at, where it has to finish
	person   string
	data     webauthn.SessionData
	link     bool   // github, google: link to the signed-in person rather than sign in
	verifier string // google: the PKCE verifier
	detail   string // confirm: what the person is confirming, as begin was asked
	expires  time.Time
}

// Person returns who r is signed in as, or nil.
func (s *Service) Person(r *http.Request) *Person {
	c, err := r.Cookie(CookieName)
	if err != nil {
		return nil
	}
	p, _ := s.People.Session(c.Value)
	return p
}

func (s *Service) setCookie(w http.ResponseWriter, name, value string, maxAge time.Duration) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", HttpOnly: true, Secure: s.Secure,
		SameSite: http.SameSiteLaxMode, MaxAge: int(maxAge.Seconds())})
}

func (s *Service) signIn(w http.ResponseWriter, p *Person) error {
	tok, err := s.People.NewSession(p.ID)
	if err != nil {
		return err
	}
	s.setCookie(w, CookieName, tok, SessionTTL)
	return nil
}

func (s *Service) remember(w http.ResponseWriter, r *http.Request, c ceremony) {
	c.origin = s.at(r).Origin
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ceremonies == nil {
		s.ceremonies = map[string]ceremony{}
	}
	now := time.Now()
	for k, v := range s.ceremonies {
		if now.After(v.expires) {
			delete(s.ceremonies, k)
		}
	}
	id := secret()
	c.expires = now.Add(ceremonyTTL)
	s.ceremonies[id] = c
	s.setCookie(w, ceremonyCookie, id, ceremonyTTL)
}

// recall takes a ceremony back, once.
func (s *Service) recall(w http.ResponseWriter, r *http.Request, kind string) (ceremony, bool) {
	ck, err := r.Cookie(ceremonyCookie)
	if err != nil {
		return ceremony{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.ceremonies[ck.Value]
	delete(s.ceremonies, ck.Value)
	s.setCookie(w, ceremonyCookie, "", -time.Second)
	if !ok || c.kind != kind || c.origin != s.at(r).Origin || time.Now().After(c.expires) {
		return ceremony{}, false
	}
	return c, true
}

// View is a person as the API shows them.
type View struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Role          string `json:"role"`
	GitHubLogin   string `json:"github_login,omitempty"`
	Passkeys      int    `json:"passkeys"`
	Email         string `json:"email,omitempty"`
	EmailVerified bool   `json:"email_verified"`
	Google        string `json:"google,omitempty"` // the linked account's address
	Password      bool   `json:"password"`
	Created       int64  `json:"created"`
	By            string `json:"by,omitempty"`
}

func viewOf(p *Person) View {
	google := ""
	if p.GoogleSub != "" {
		google = p.GoogleEmail
		if google == "" {
			google = "linked"
		}
	}
	return View{ID: p.ID, Name: p.Name, Role: p.Role, GitHubLogin: p.GitHubLogin, Passkeys: len(p.Passkeys),
		Email: p.Email, EmailVerified: p.EmailVerified, Google: google, Password: p.Password != "",
		Created: p.Created, By: p.By}
}

// Routes adds sign-in and the people API to mux. The caller requires X-Fleet-Request on every write.
func (s *Service) Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/auth/state", s.state)
	mux.HandleFunc("POST /api/auth/setup", s.setup)
	mux.HandleFunc("POST /api/auth/invite", s.acceptInvite)
	mux.HandleFunc("POST /api/auth/logout", s.logout)
	mux.HandleFunc("POST /api/auth/passkey/register/begin", s.registerBegin)
	mux.HandleFunc("POST /api/auth/passkey/register/finish", s.registerFinish)
	mux.HandleFunc("POST /api/auth/passkey/login/begin", s.loginBegin)
	mux.HandleFunc("POST /api/auth/passkey/login/finish", s.loginFinish)
	mux.HandleFunc("GET /auth/github/start", s.githubStart)
	mux.HandleFunc("GET /auth/github/callback", s.githubCallback)
	mux.HandleFunc("GET /oauth2/callback", s.githubCallback) // a GitHub app set up for the old relay
	mux.HandleFunc("POST /api/auth/email/start", s.emailStart)
	mux.HandleFunc("POST /api/auth/email/finish", s.emailFinish)
	mux.HandleFunc("POST /api/auth/password", s.passwordSignIn)
	mux.HandleFunc("GET /auth/google/start", s.googleStart)
	mux.HandleFunc("GET /auth/google/callback", s.googleCallback)
	mux.HandleFunc("PUT /api/me/email", s.setEmail)
	mux.HandleFunc("DELETE /api/me/email", s.removeEmail)
	mux.HandleFunc("PUT /api/me/password", s.setPassword)
	mux.HandleFunc("DELETE /api/me/password", s.removePassword)
	mux.HandleFunc("DELETE /api/me/signins/{what}", s.unlink)
	mux.HandleFunc("GET /api/people", s.listPeople)
	mux.HandleFunc("GET /api/people/invites", s.listInvites)
	mux.HandleFunc("POST /api/people/invites", s.invite)
	mux.HandleFunc("PATCH /api/people/invites/{id}", s.setInviteRole)
	mux.HandleFunc("DELETE /api/people/invites/{id}", s.cancelInvite)
	mux.HandleFunc("PATCH /api/people/{id}", s.setRole)
	mux.HandleFunc("DELETE /api/people/{id}", s.remove)
}

func (s *Service) state(w http.ResponseWriter, r *http.Request) {
	has, err := s.People.HasOwner()
	if err != nil {
		httpx.Error(w, err)
		return
	}
	at := s.at(r)
	out := map[string]any{"setup": !has, "github": at.GitHub != nil, "passkeys": at.WebAuthn != nil,
		"google": at.Google != nil, "email": s.Mail != nil, "passwords": true, "person": nil}
	if s.Only != "" {
		out["only"] = s.Only // Fleet Terminal's page asks, to know where it is
	}
	if p := s.Person(r); p != nil {
		v := viewOf(p)
		out["person"], out["version"] = v, s.Version
	}
	httpx.Reply(w, 200, out)
}

func (s *Service) setup(w http.ResponseWriter, r *http.Request) {
	var b struct{ Code, Name string }
	if err := httpx.ReadJSON(r, 4096, &b); err != nil {
		httpx.Error(w, err)
		return
	}
	p, err := s.People.ClaimSetup(strings.TrimSpace(b.Code), strings.TrimSpace(b.Name))
	if err == nil {
		err = s.signIn(w, p)
	}
	if err != nil {
		httpx.Error(w, err)
		return
	}
	httpx.Reply(w, 200, viewOf(p))
}

func (s *Service) acceptInvite(w http.ResponseWriter, r *http.Request) {
	var b struct{ Token, Name string }
	if err := httpx.ReadJSON(r, 4096, &b); err != nil {
		httpx.Error(w, err)
		return
	}
	p, err := s.People.AcceptInvite(b.Token, strings.TrimSpace(b.Name))
	if err == nil {
		err = s.signIn(w, p)
	}
	if err != nil {
		httpx.Error(w, err)
		return
	}
	httpx.Reply(w, 200, viewOf(p))
}

func (s *Service) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(CookieName); err == nil {
		s.People.EndSession(c.Value)
	}
	s.setCookie(w, CookieName, "", -time.Second)
	httpx.Reply(w, 204, nil)
}

func (s *Service) registerBegin(w http.ResponseWriter, r *http.Request) {
	if s.noPasskeys(w, r) {
		return
	}
	p := s.Person(r)
	if p == nil {
		httpx.Error(w, fail(401, "not signed in"))
		return
	}
	exclude := make([]protocol.CredentialDescriptor, 0, len(p.Passkeys))
	for _, c := range p.Passkeys {
		exclude = append(exclude, c.Descriptor())
	}
	opts, data, err := s.at(r).WebAuthn.BeginRegistration(p,
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
		webauthn.WithExclusions(exclude))
	if err != nil {
		httpx.Error(w, err)
		return
	}
	s.remember(w, r, ceremony{kind: "register", person: p.ID, data: *data})
	httpx.Reply(w, 200, opts)
}

func (s *Service) registerFinish(w http.ResponseWriter, r *http.Request) {
	if s.noPasskeys(w, r) {
		return
	}
	p := s.Person(r)
	c, ok := s.recall(w, r, "register")
	if p == nil || !ok || c.person != p.ID {
		httpx.Error(w, fail(400, "start adding the passkey again"))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, httpx.MaxBody)
	cred, err := s.at(r).WebAuthn.FinishRegistration(p, c.data, r)
	if err != nil {
		httpx.Error(w, fail(400, "the passkey wasn't accepted: "+protocolDetail(err)))
		return
	}
	p, err = s.People.AddPasskey(p.ID, cred)
	if err != nil {
		httpx.Error(w, err)
		return
	}
	httpx.Reply(w, 200, viewOf(p))
}

func (s *Service) loginBegin(w http.ResponseWriter, r *http.Request) {
	if s.noPasskeys(w, r) {
		return
	}
	opts, data, err := s.at(r).WebAuthn.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationPreferred))
	if err != nil {
		httpx.Error(w, err)
		return
	}
	s.remember(w, r, ceremony{kind: "login", data: *data})
	httpx.Reply(w, 200, opts)
}

func (s *Service) loginFinish(w http.ResponseWriter, r *http.Request) {
	if s.noPasskeys(w, r) {
		return
	}
	c, ok := s.recall(w, r, "login")
	if !ok {
		httpx.Error(w, fail(400, "start signing in again"))
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, httpx.MaxBody)
	var who *Person
	_, cred, err := s.at(r).WebAuthn.FinishPasskeyLogin(func(_, handle []byte) (webauthn.User, error) {
		p, err := s.People.ByHandle(handle)
		if err != nil || p == nil {
			return nil, fmt.Errorf("no such person")
		}
		who = p
		return p, nil
	}, c.data, r)
	if err != nil || who == nil {
		log.Printf("auth: passkey sign-in refused: %v", protocolDetail(err))
		httpx.Error(w, fail(401, "that passkey doesn't sign in to this fleet"))
		return
	}
	s.People.UsedPasskey(who.ID, cred)
	if err := s.signIn(w, who); err != nil {
		httpx.Error(w, err)
		return
	}
	httpx.Reply(w, 200, viewOf(who))
}

func protocolDetail(err error) string {
	if pe, ok := err.(*protocol.Error); ok && pe.Details != "" {
		return pe.Details
	}
	return err.Error()
}

// githubStart sends the browser to GitHub. With link=1 the account is linked to the signed-in person;
// otherwise it signs in whoever it belongs to.
func (s *Service) githubStart(w http.ResponseWriter, r *http.Request) {
	if s.GitHub == nil {
		http.Error(w, "GitHub sign-in isn't set up on this relay", 404)
		return
	}
	c := ceremony{kind: "github"}
	if r.URL.Query().Get("link") == "1" {
		p := s.Person(r)
		if p == nil {
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		c.link, c.person = true, p.ID
	}
	state := secret()
	c.data.Challenge = state
	s.remember(w, r, c)
	http.Redirect(w, r, s.at(r).GitHub.AuthCodeURL(state), http.StatusFound)
}

func (s *Service) githubCallback(w http.ResponseWriter, r *http.Request) {
	back := func(msg string) {
		http.Redirect(w, r, "/?signin="+url.QueryEscape(msg), http.StatusFound)
	}
	c, ok := s.recall(w, r, "github")
	if s.GitHub == nil || !ok || r.URL.Query().Get("state") != c.data.Challenge {
		back("GitHub sign-in expired; try again")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	tok, err := s.at(r).GitHub.Exchange(ctx, r.URL.Query().Get("code"))
	if err != nil {
		back("GitHub didn't confirm the sign-in")
		return
	}
	id, login, err := s.githubUser(ctx, tok)
	if err != nil {
		back("couldn't read the GitHub account")
		return
	}
	if c.link {
		if _, err := s.People.LinkGitHub(c.person, id, login); err != nil {
			back(err.Error())
			return
		}
		http.Redirect(w, r, "/people", http.StatusFound)
		return
	}
	p, err := s.People.ByGitHub(id, login)
	if err != nil || p == nil {
		back("the GitHub account " + login + " isn't in this fleet; ask an admin for an invite")
		return
	}
	if err := s.signIn(w, p); err != nil {
		back("couldn't sign in")
		return
	}
	http.Redirect(w, r, "/", http.StatusFound)
}

func (s *Service) githubUser(ctx context.Context, tok *oauth2.Token) (int64, string, error) {
	api := s.GitHubAPI
	if api == "" {
		api = "https://api.github.com"
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", strings.TrimRight(api, "/")+"/user", nil)
	req.Header.Set("Accept", "application/vnd.github+json")
	res, err := s.GitHub.Client(ctx, tok).Do(req)
	if err != nil {
		return 0, "", err
	}
	defer res.Body.Close()
	var u struct {
		ID    int64  `json:"id"`
		Login string `json:"login"`
	}
	if res.StatusCode != 200 || json.NewDecoder(res.Body).Decode(&u) != nil || u.ID == 0 {
		return 0, "", fmt.Errorf("GitHub /user: HTTP %d", res.StatusCode)
	}
	return u.ID, u.Login, nil
}

func (s *Service) admin(w http.ResponseWriter, r *http.Request) *Person {
	p := s.Person(r)
	switch {
	case p == nil:
		httpx.Error(w, fail(401, "not signed in"))
		return nil
	case !p.IsAdmin():
		httpx.Error(w, fail(403, "only an admin can do that"))
		return nil
	}
	return p
}

func (s *Service) listPeople(w http.ResponseWriter, r *http.Request) {
	if s.admin(w, r) == nil {
		return
	}
	ps, err := s.People.List()
	if err != nil {
		httpx.Error(w, err)
		return
	}
	out := make([]View, 0, len(ps))
	for _, p := range ps {
		out = append(out, viewOf(p))
	}
	httpx.Reply(w, 200, out)
}

func (s *Service) invite(w http.ResponseWriter, r *http.Request) {
	by := s.admin(w, r)
	if by == nil {
		return
	}
	var b struct{ Role string }
	if err := httpx.ReadJSON(r, 4096, &b); err != nil {
		httpx.Error(w, err)
		return
	}
	tok, err := s.People.Invite(b.Role, by)
	if err != nil {
		httpx.Error(w, err)
		return
	}
	// The token travels in the fragment, which browsers don't send to servers or put in logs.
	httpx.Reply(w, 201, map[string]any{"link": "/invite#" + tok, "role": b.Role,
		"expires": time.Now().Add(InviteTTL).Unix()})
}

func (s *Service) listInvites(w http.ResponseWriter, r *http.Request) {
	if s.admin(w, r) == nil {
		return
	}
	out, err := s.People.Invites()
	if err != nil {
		httpx.Error(w, err)
		return
	}
	httpx.Reply(w, 200, out)
}

func (s *Service) setInviteRole(w http.ResponseWriter, r *http.Request) {
	by := s.admin(w, r)
	if by == nil {
		return
	}
	var b struct{ Role string }
	if err := httpx.ReadJSON(r, 4096, &b); err != nil {
		httpx.Error(w, err)
		return
	}
	out, err := s.People.SetInviteRole(r.PathValue("id"), b.Role, by)
	if err != nil {
		httpx.Error(w, err)
		return
	}
	httpx.Reply(w, 200, out)
}

func (s *Service) cancelInvite(w http.ResponseWriter, r *http.Request) {
	by := s.admin(w, r)
	if by == nil {
		return
	}
	if err := s.People.CancelInvite(r.PathValue("id"), by); err != nil {
		httpx.Error(w, err)
		return
	}
	httpx.Reply(w, 204, nil)
}

func (s *Service) setRole(w http.ResponseWriter, r *http.Request) {
	by := s.admin(w, r)
	if by == nil {
		return
	}
	var b struct{ Role string }
	if err := httpx.ReadJSON(r, 4096, &b); err != nil {
		httpx.Error(w, err)
		return
	}
	p, err := s.People.SetRole(r.PathValue("id"), b.Role, by)
	if err != nil {
		httpx.Error(w, err)
		return
	}
	httpx.Reply(w, 200, viewOf(p))
}

func (s *Service) remove(w http.ResponseWriter, r *http.Request) {
	by := s.admin(w, r)
	if by == nil {
		return
	}
	id := r.PathValue("id")
	remove := func() error { return s.People.Remove(id, by) }
	if s.Removing != nil {
		inner := remove
		remove = func() error { return s.Removing(id, inner) }
	}
	if err := remove(); err != nil {
		httpx.Error(w, err)
		return
	}
	if s.Removed != nil {
		s.Removed(id)
	}
	httpx.Reply(w, 204, nil)
}

func (s *Service) noPasskeys(w http.ResponseWriter, r *http.Request) bool {
	none := s.at(r).WebAuthn == nil
	if none {
		httpx.Error(w, fail(404, "passkeys need the relay reached by a DNS name, not an IP address"))
	}
	return none
}
