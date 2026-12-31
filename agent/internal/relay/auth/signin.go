package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/httpx"
	"golang.org/x/oauth2"
)

// Sign-in links by email, passwords and Google.

const limitWindow = 15 * time.Minute

type limits struct {
	once                sync.Once
	mailByIP, mailByAdr *limiter // asking for a sign-in link
	pwByIP, pwByAdr     *limiter // password sign-in attempts; by address, only failures count
	pwChange            *limiter // wrong current passwords when changing it
}

func (s *Service) lim() *limits {
	s.limits.once.Do(func() {
		s.limits.mailByIP = &limiter{max: 10, window: limitWindow}
		s.limits.mailByAdr = &limiter{max: 3, window: limitWindow}
		s.limits.pwByIP = &limiter{max: 20, window: limitWindow}
		s.limits.pwByAdr = &limiter{max: 10, window: limitWindow}
		s.limits.pwChange = &limiter{max: 5, window: limitWindow}
	})
	return &s.limits
}

func (s *Service) ip(r *http.Request) string {
	if s.ClientIP != nil {
		return s.ClientIP(r)
	}
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

// hash runs argon2id at most two at a time, so a burst of sign-ins can't take a small relay's memory.
func (s *Service) hash(f func()) {
	s.mu.Lock()
	if s.hashing == nil {
		s.hashing = make(chan struct{}, 2)
	}
	ch := s.hashing
	s.mu.Unlock()
	ch <- struct{}{}
	defer func() { <-ch }()
	f()
}

// send mails in the background, so how long a request takes says nothing about whether the address is known.
func (s *Service) send(to, subject, body string) {
	go func() {
		if err := s.Mail.Send(context.Background(), to, subject, body); err != nil {
			log.Printf("auth: mail to %s: %v", to, err)
		}
	}()
}

func mailLink(origin, token string) string {
	return strings.TrimRight(origin, "/") + "/signin/email#" + token
}

// emailStart sends a sign-in link to an address someone in the fleet confirmed. The answer is the same
// whether anyone has it, so it can't be used to learn who is in the fleet.
func (s *Service) emailStart(w http.ResponseWriter, r *http.Request) {
	if s.Mail == nil {
		httpx.Error(w, fail(404, "this relay can't send mail"))
		return
	}
	var b struct{ Email string }
	if err := httpx.ReadJSON(r, 4096, &b); err != nil {
		httpx.Error(w, err)
		return
	}
	email := CleanEmail(b.Email)
	if email == "" {
		httpx.Error(w, fail(400, "that isn't an email address"))
		return
	}
	now := time.Now()
	if !s.lim().mailByIP.allow(s.ip(r), now) {
		httpx.Error(w, fail(429, "too many sign-in links asked for; try again in a few minutes"))
		return
	}
	if s.lim().mailByAdr.allow(strings.ToLower(email), now) {
		p, token, err := s.People.SignInLink(email)
		if err != nil {
			httpx.Error(w, err)
			return
		}
		if p != nil {
			s.send(p.Email, "Sign in to your fleet", fmt.Sprintf("Hello %s,\n\nOpen this link to sign in to your fleet at %s:\n\n%s\n\n"+
				"It works once, for 15 minutes. If you didn't ask for it, ignore this email.\n", p.Name, s.at(r).Origin, mailLink(s.at(r).Origin, token)))
		}
	}
	httpx.Reply(w, 202, map[string]any{"sent": true})
}

// emailFinish uses a link from an email: a sign-in link signs in; a confirming link confirms the address.
func (s *Service) emailFinish(w http.ResponseWriter, r *http.Request) {
	var b struct{ Token string }
	if err := httpx.ReadJSON(r, 4096, &b); err != nil {
		httpx.Error(w, err)
		return
	}
	p, kind, err := s.People.UseLink(b.Token)
	if err != nil {
		httpx.Error(w, err)
		return
	}
	if kind == "signin" {
		if err := s.signIn(w, p); err != nil {
			httpx.Error(w, err)
			return
		}
	}
	httpx.Reply(w, 200, map[string]any{"kind": kind, "person": viewOf(p)})
}

// passwordSignIn signs in with an email address and password.
func (s *Service) passwordSignIn(w http.ResponseWriter, r *http.Request) {
	var b struct{ Email, Password string }
	if err := httpx.ReadJSON(r, 4096, &b); err != nil {
		httpx.Error(w, err)
		return
	}
	now, key := time.Now(), strings.ToLower(strings.TrimSpace(b.Email))
	if !s.lim().pwByIP.allow(s.ip(r), now) || s.lim().pwByAdr.full(key, now) {
		httpx.Error(w, fail(429, "too many tries; wait 15 minutes, or sign in another way"))
		return
	}
	p, err := s.People.ByEmail(strings.TrimSpace(b.Email))
	if err != nil {
		httpx.Error(w, err)
		return
	}
	ok := false
	s.hash(func() {
		if p != nil && p.Password != "" {
			ok = CheckPassword(p.Password, b.Password)
		} else {
			CheckPassword(dummy(), b.Password)
		}
	})
	if !ok {
		s.lim().pwByAdr.allow(key, now)
		httpx.Error(w, fail(401, "that email address and password don't match"))
		return
	}
	if err := s.signIn(w, p); err != nil {
		httpx.Error(w, err)
		return
	}
	httpx.Reply(w, 200, viewOf(p))
}

func (s *Service) me(w http.ResponseWriter, r *http.Request) *Person {
	p := s.Person(r)
	if p == nil {
		httpx.Error(w, fail(401, "not signed in"))
	}
	return p
}

// setEmail gives the signed-in person an address; with mail, a link to confirm it goes there.
func (s *Service) setEmail(w http.ResponseWriter, r *http.Request) {
	p := s.me(w, r)
	if p == nil {
		return
	}
	var b struct{ Email string }
	if err := httpx.ReadJSON(r, 4096, &b); err != nil {
		httpx.Error(w, err)
		return
	}
	email := CleanEmail(b.Email)
	if email == "" {
		httpx.Error(w, fail(400, "that isn't an email address"))
		return
	}
	if s.Mail != nil && !s.lim().mailByIP.allow(s.ip(r), time.Now()) {
		httpx.Error(w, fail(429, "too many emails asked for; try again in a few minutes"))
		return
	}
	token, err := s.People.SetEmail(p.ID, email, s.Mail != nil)
	if err != nil {
		httpx.Error(w, err)
		return
	}
	if token != "" {
		s.send(email, "Confirm your email address", fmt.Sprintf("Hello %s,\n\nOpen this link to confirm this address for your fleet at %s:\n\n%s\n\n"+
			"It works once, for 15 minutes. If you didn't ask for it, ignore this email.\n", p.Name, s.at(r).Origin, mailLink(s.at(r).Origin, token)))
	}
	p, _ = s.People.Get(p.ID)
	httpx.Reply(w, 200, map[string]any{"sent": token != "", "person": viewOf(p)})
}

func (s *Service) removeEmail(w http.ResponseWriter, r *http.Request) {
	p := s.me(w, r)
	if p == nil {
		return
	}
	if _, err := s.People.SetEmail(p.ID, "", s.Mail != nil); err != nil {
		httpx.Error(w, err)
		return
	}
	p, _ = s.People.Get(p.ID)
	httpx.Reply(w, 200, viewOf(p))
}

// setPassword sets or changes the signed-in person's password. Changing one needs the current one, and
// signs the person out everywhere else.
func (s *Service) setPassword(w http.ResponseWriter, r *http.Request) {
	p := s.me(w, r)
	if p == nil {
		return
	}
	var b struct{ Current, Password string }
	if err := httpx.ReadJSON(r, 4096, &b); err != nil {
		httpx.Error(w, err)
		return
	}
	if msg := PasswordOK(b.Password); msg != "" {
		httpx.Error(w, fail(400, msg))
		return
	}
	if p.Password != "" {
		now := time.Now()
		if s.lim().pwChange.full(p.ID, now) {
			httpx.Error(w, fail(429, "too many tries; wait 15 minutes"))
			return
		}
		ok := false
		s.hash(func() { ok = CheckPassword(p.Password, b.Current) })
		if !ok {
			s.lim().pwChange.allow(p.ID, now)
			httpx.Error(w, fail(403, "your current password isn't that"))
			return
		}
	}
	var h string
	s.hash(func() { h = HashPassword(b.Password) })
	p, err := s.People.SetPassword(p.ID, h)
	if err != nil {
		httpx.Error(w, err)
		return
	}
	keep := ""
	if c, err := r.Cookie(CookieName); err == nil {
		keep = c.Value
	}
	if err := s.People.EndOtherSessions(p.ID, keep); err != nil {
		httpx.Error(w, err)
		return
	}
	httpx.Reply(w, 200, viewOf(p))
}

func (s *Service) removePassword(w http.ResponseWriter, r *http.Request) {
	p := s.me(w, r)
	if p == nil {
		return
	}
	p, err := s.People.RemovePassword(p.ID, s.Mail != nil)
	if err != nil {
		httpx.Error(w, err)
		return
	}
	httpx.Reply(w, 200, viewOf(p))
}

// unlink takes GitHub or Google away from the signed-in person.
func (s *Service) unlink(w http.ResponseWriter, r *http.Request) {
	p := s.me(w, r)
	if p == nil {
		return
	}
	p, err := s.People.Unlink(p.ID, r.PathValue("what"), s.Mail != nil)
	if err != nil {
		httpx.Error(w, err)
		return
	}
	httpx.Reply(w, 200, viewOf(p))
}

// googleStart sends the browser to Google, with PKCE. With link=1 the account is linked to the signed-in
// person; otherwise it signs in whoever linked it.
func (s *Service) googleStart(w http.ResponseWriter, r *http.Request) {
	if s.Google == nil {
		http.Error(w, "Google sign-in isn't set up on this relay", 404)
		return
	}
	c := ceremony{kind: "google", verifier: oauth2.GenerateVerifier()}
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
	http.Redirect(w, r, s.at(r).Google.AuthCodeURL(state, oauth2.S256ChallengeOption(c.verifier)), http.StatusFound)
}

func (s *Service) googleCallback(w http.ResponseWriter, r *http.Request) {
	back := func(msg string) {
		http.Redirect(w, r, "/signin?signin="+url.QueryEscape(msg), http.StatusFound)
	}
	c, ok := s.recall(w, r, "google")
	if s.Google == nil || !ok || r.URL.Query().Get("state") != c.data.Challenge {
		back("Google sign-in expired; try again")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	tok, err := s.at(r).Google.Exchange(ctx, r.URL.Query().Get("code"), oauth2.VerifierOption(c.verifier))
	if err != nil {
		back("Google didn't confirm the sign-in")
		return
	}
	sub, email, err := s.googleUser(ctx, tok)
	if err != nil {
		back("couldn't read the Google account")
		return
	}
	if c.link {
		if _, err := s.People.LinkGoogle(c.person, sub, email); err != nil {
			back(err.Error())
			return
		}
		http.Redirect(w, r, "/people", http.StatusFound)
		return
	}
	p, err := s.People.ByGoogle(sub)
	if err != nil || p == nil {
		back("that Google account isn't linked to anyone in this fleet; sign in another way and link it, or ask an admin for an invite")
		return
	}
	if err := s.signIn(w, p); err != nil {
		back("couldn't sign in")
		return
	}
	http.Redirect(w, r, "/", http.StatusFound)
}

func (s *Service) googleUser(ctx context.Context, tok *oauth2.Token) (string, string, error) {
	u := s.GoogleUserinfo
	if u == "" {
		u = "https://openidconnect.googleapis.com/v1/userinfo"
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", u, nil)
	res, err := s.Google.Client(ctx, tok).Do(req)
	if err != nil {
		return "", "", err
	}
	defer res.Body.Close()
	var info struct {
		Sub           string `json:"sub"`
		Email         string `json:"email"`
		EmailVerified bool   `json:"email_verified"`
	}
	if res.StatusCode != 200 || json.NewDecoder(http.MaxBytesReader(nil, res.Body, 64*1024)).Decode(&info) != nil || info.Sub == "" {
		return "", "", fmt.Errorf("google userinfo: HTTP %d", res.StatusCode)
	}
	if !info.EmailVerified || CleanEmail(info.Email) == "" {
		info.Email = ""
	}
	return info.Sub, info.Email, nil
}
