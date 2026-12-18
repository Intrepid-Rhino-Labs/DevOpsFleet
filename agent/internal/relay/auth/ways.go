package auth

import (
	"crypto/subtle"
	"net/mail"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/machines"
)

// The other ways to sign in: an emailed link, a password and Google, each a person adds for themself.

const (
	LinkTTL        = 15 * time.Minute
	MinPassword    = 12 // characters
	MaxPassword    = 256
	maxEmailLength = 254
)

// A link is an emailed one-time token: to sign in, or to confirm the address it went to.
type link struct {
	Hash    string `json:"hash"`
	Kind    string `json:"kind"` // signin | verify
	Person  string `json:"person"`
	Email   string `json:"email"`
	Expires int64  `json:"expires"`
}

// CleanEmail is addr as a bare address (no name, no angle brackets), or "" when it isn't one.
func CleanEmail(addr string) string {
	addr = strings.TrimSpace(addr)
	if addr == "" || len(addr) > maxEmailLength || strings.ContainsAny(addr, "\r\n<>,;\"") {
		return ""
	}
	a, err := mail.ParseAddress(addr)
	if err != nil || a.Name != "" || a.Address != addr || !strings.Contains(addr[strings.LastIndex(addr, "@")+1:], ".") {
		return ""
	}
	return addr
}

func emailTaken(f *peopleFile, email string, except *Person) bool {
	return slices.ContainsFunc(f.People, func(o *Person) bool { return o != except && strings.EqualFold(o.Email, email) })
}

// SetEmail gives the person an address, not yet confirmed. With mail, the returned token is for the link
// that confirms it; "" takes the address away, if the person still has another way in.
func (s *People) SetEmail(id, email string, mail bool) (string, error) {
	var token string
	_, err := s.update(id, func(f *peopleFile, p *Person) error {
		if email == "" {
			old := *p
			old.Email, old.EmailVerified = "", false
			if !old.Signs(mail) {
				return fail(409, "add another way to sign in first")
			}
			if p.Password != "" {
				return fail(409, "your password signs in with this address; remove the password first")
			}
			p.Email, p.EmailVerified = "", false
			return nil
		}
		if CleanEmail(email) != email {
			return fail(400, "that isn't an email address")
		}
		if emailTaken(f, email, p) {
			return fail(409, "someone in this fleet already uses that address")
		}
		if !strings.EqualFold(p.Email, email) {
			p.EmailVerified = false
		}
		p.Email = email
		if mail && !p.EmailVerified {
			token = s.newLink(f, "verify", p, email)
		}
		return nil
	})
	return token, err
}

// newLink mints a link of kind for p, replacing the person's earlier ones of that kind.
func (s *People) newLink(f *peopleFile, kind string, p *Person, email string) string {
	f.Links = slices.DeleteFunc(f.Links, func(l link) bool { return l.Person == p.ID && l.Kind == kind })
	token := secret()
	f.Links = append(f.Links, link{Hash: machines.TokenHash(token), Kind: kind, Person: p.ID, Email: email,
		Expires: s.now().Add(LinkTTL).Unix()})
	return token
}

// SignInLink mints a sign-in link for whoever has confirmed email: the person and the token, or nil when no
// one has.
func (s *People) SignInLink(email string) (*Person, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.load()
	if err != nil {
		return nil, "", err
	}
	i := slices.IndexFunc(f.People, func(p *Person) bool { return p.EmailVerified && strings.EqualFold(p.Email, email) })
	if i < 0 {
		return nil, "", nil
	}
	token := s.newLink(f, "signin", f.People[i], f.People[i].Email)
	return f.People[i], token, s.save(f)
}

// UseLink uses a link once. A sign-in link returns its person. A confirming link marks the address
// confirmed, if it is still the person's, and returns them; it doesn't sign in.
func (s *People) UseLink(token string) (*Person, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.load()
	if err != nil {
		return nil, "", err
	}
	h := machines.TokenHash(token)
	i := slices.IndexFunc(f.Links, func(l link) bool { return subtle.ConstantTimeCompare([]byte(l.Hash), []byte(h)) == 1 })
	if i < 0 {
		return nil, "", fail(404, "this link has been used or has expired; ask for a new one")
	}
	l := f.Links[i]
	f.Links = slices.Delete(f.Links, i, i+1)
	j := slices.IndexFunc(f.People, func(p *Person) bool { return p.ID == l.Person })
	if j < 0 || !strings.EqualFold(f.People[j].Email, l.Email) || (l.Kind == "signin" && !f.People[j].EmailVerified) {
		s.save(f)
		return nil, "", fail(404, "this link has been used or has expired; ask for a new one")
	}
	p := f.People[j]
	if l.Kind == "verify" {
		p.EmailVerified = true
	}
	return p, l.Kind, s.save(f)
}

// ByEmail is whoever gave email, confirmed or not, or nil.
func (s *People) ByEmail(email string) (*Person, error) {
	ps, err := s.List()
	if err != nil {
		return nil, err
	}
	for _, p := range ps {
		if p.Email != "" && strings.EqualFold(p.Email, email) {
			return p, nil
		}
	}
	return nil, nil
}

// PasswordOK says what's wrong with a new password, or "".
func PasswordOK(pw string) string {
	switch n := utf8.RuneCountInString(pw); {
	case !utf8.ValidString(pw):
		return "a password is text"
	case n < MinPassword:
		return "a password has at least 12 characters"
	case len(pw) > MaxPassword:
		return "a password has at most 256 bytes"
	}
	return ""
}

// SetPassword stores hash as the person's password; they sign in with it and their email address.
func (s *People) SetPassword(id, hash string) (*Person, error) {
	return s.update(id, func(_ *peopleFile, p *Person) error {
		if p.Email == "" {
			return fail(409, "add your email address first: a password signs in with it")
		}
		p.Password = hash
		return nil
	})
}

// RemovePassword takes the password away, if the person still has another way in.
func (s *People) RemovePassword(id string, mail bool) (*Person, error) {
	return s.update(id, func(_ *peopleFile, p *Person) error {
		old := *p
		old.Password = ""
		if !old.Signs(mail) {
			return fail(409, "add another way to sign in first")
		}
		p.Password = ""
		return nil
	})
}

// ByGoogle finds who a Google account belongs to.
func (s *People) ByGoogle(sub string) (*Person, error) {
	ps, err := s.List()
	if err != nil || sub == "" {
		return nil, err
	}
	for _, p := range ps {
		if p.GoogleSub == sub {
			return p, nil
		}
	}
	return nil, nil
}

// LinkGoogle lets the person sign in with this Google account from now on.
func (s *People) LinkGoogle(personID, sub, email string) (*Person, error) {
	return s.update(personID, func(f *peopleFile, p *Person) error {
		if slices.ContainsFunc(f.People, func(o *Person) bool { return o != p && o.GoogleSub == sub }) {
			return fail(409, "that Google account already signs in as someone else here")
		}
		p.GoogleSub, p.GoogleEmail = sub, email
		return nil
	})
}

// Unlink takes away GitHub or Google, if the person still has another way in.
func (s *People) Unlink(personID, what string, mail bool) (*Person, error) {
	return s.update(personID, func(_ *peopleFile, p *Person) error {
		old := *p
		switch {
		case what == "github" && (p.GitHubID != 0 || p.GitHubLogin != ""):
			old.GitHubID, old.GitHubLogin = 0, ""
		case what == "google" && p.GoogleSub != "":
			old.GoogleSub, old.GoogleEmail = "", ""
		default:
			return fail(404, "you haven't linked that")
		}
		if !old.Signs(mail) {
			return fail(409, "add another way to sign in first")
		}
		*p = old
		return nil
	})
}

// EndOtherSessions signs the person out everywhere but keep (a session token, or "" for everywhere).
func (s *People) EndOtherSessions(personID, keep string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ss, err := s.loadSessions()
	if err != nil {
		return err
	}
	k := machines.TokenHash(keep)
	for h, v := range ss {
		if v.Person == personID && (keep == "" || h != k) {
			delete(ss, h)
		}
	}
	return s.saveSessions(ss)
}
