// Package auth is the relay's own sign-in, in place of oauth2-proxy: people with roles, sessions, a one-time
// setup code that makes the first person the owner, invites, passkeys and GitHub.
package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/machines"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/store"
	"github.com/go-webauthn/webauthn/webauthn"
)

// Roles, from most to least: the owner (one), admins, contributors, who may add Macs and nothing more, and members.
// No role lets anyone use a Mac: its own owner does (machines.Owners).
const (
	Owner       = "owner"
	Admin       = "admin"
	Contributor = "contributor"
	Member      = "member"
)

const (
	SessionTTL = 12 * time.Hour
	SetupTTL   = 24 * time.Hour
	InviteTTL  = 7 * 24 * time.Hour
)

// Person is one person who may sign in.
type Person struct {
	ID          string                `json:"id"`
	Name        string                `json:"name"`
	Role        string                `json:"role"`
	Handle      []byte                `json:"handle"` // the passkey user handle: random, never shown
	GitHubID    int64                 `json:"github_id,omitempty"`
	GitHubLogin string                `json:"github_login,omitempty"`
	Passkeys    []webauthn.Credential `json:"passkeys,omitempty"`
	Created     int64                 `json:"created"`
	By          string                `json:"by,omitempty"`
	// VaultName is the name the dashboard seals saved screen sign-ins with. It never changes once set: for
	// someone moved from the old relay it is their GitHub login, which their saved sign-ins were sealed
	// with; for others, their name.
	VaultName string `json:"vault_name,omitempty"`
	// Email is the address the person gave: what a password signs in with, and, once a link sent to it was
	// opened (EmailVerified), where sign-in links go.
	Email         string `json:"email,omitempty"`
	EmailVerified bool   `json:"email_verified,omitempty"`
	// Google is the Google account (its subject id) the person linked, and that account's address for display.
	GoogleSub   string `json:"google_sub,omitempty"`
	GoogleEmail string `json:"google_email,omitempty"`
	// Password is an argon2id hash in PHC form; never sent anywhere.
	Password string `json:"password,omitempty"`
}

// Vault is the person's vault name.
func (p *Person) Vault() string {
	if p.VaultName != "" {
		return p.VaultName
	}
	return p.Name
}

func (p *Person) WebAuthnID() []byte                         { return p.Handle }
func (p *Person) WebAuthnName() string                       { return p.Name }
func (p *Person) WebAuthnDisplayName() string                { return p.Name }
func (p *Person) WebAuthnCredentials() []webauthn.Credential { return p.Passkeys }

// IsAdmin: the owner and admins manage people, and update and delete anyone's Macs.
func (p *Person) IsAdmin() bool { return p != nil && (p.Role == Owner || p.Role == Admin) }

// AddsMacs: everyone but members may add a Mac, which is then theirs.
func (p *Person) AddsMacs() bool { return p.IsAdmin() || (p != nil && p.Role == Contributor) }

// invitable is whether someone can be given role: there is one owner.
func invitable(role string) bool { return role == Admin || role == Contributor || role == Member }

// Signs is whether the person has a way to sign in other than the session they have now. A sign-in link
// counts only where the relay can send mail.
func (p *Person) Signs(mail bool) bool {
	return len(p.Passkeys) > 0 || p.GitHubID != 0 || p.GitHubLogin != "" || p.GoogleSub != "" || p.Password != "" ||
		(mail && p.Email != "" && p.EmailVerified)
}

type invite struct {
	Hash    string `json:"hash"`
	Role    string `json:"role"`
	By      string `json:"by"`
	Expires int64  `json:"expires"`
}

type setup struct {
	Hash    string `json:"hash"`
	Expires int64  `json:"expires"`
}

type session struct {
	Person  string `json:"person"`
	Expires int64  `json:"expires"`
}

type peopleFile struct {
	People  []*Person `json:"people"`
	Invites []invite  `json:"invites"`
	Setup   *setup    `json:"setup,omitempty"`
	Links   []link    `json:"links,omitempty"`
}

// People is people.json and sessions.json behind one lock.
type People struct {
	Dir store.Dir
	Now func() time.Time

	mu sync.Mutex
}

func (s *People) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *People) load() (*peopleFile, error) {
	f := &peopleFile{}
	_, err := store.Load(s.Dir.Path("people.json"), f)
	now := s.now().Unix()
	f.Invites = slices.DeleteFunc(f.Invites, func(i invite) bool { return i.Expires <= now })
	f.Links = slices.DeleteFunc(f.Links, func(l link) bool { return l.Expires <= now })
	if f.Setup != nil && f.Setup.Expires <= now {
		f.Setup = nil
	}
	return f, err
}

func (s *People) save(f *peopleFile) error {
	if f.People == nil {
		f.People = []*Person{}
	}
	if f.Invites == nil {
		f.Invites = []invite{}
	}
	return store.Save(s.Dir.Path("people.json"), f, 0o600)
}

func (s *People) loadSessions() (map[string]session, error) {
	m := map[string]session{}
	_, err := store.Load(s.Dir.Path("sessions.json"), &m)
	now := s.now().Unix()
	for k, v := range m {
		if v.Expires <= now {
			delete(m, k)
		}
	}
	return m, err
}

func (s *People) saveSessions(m map[string]session) error {
	return store.Save(s.Dir.Path("sessions.json"), m, 0o600)
}

func secret() string {
	b := make([]byte, 32)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func fail(code int, msg string) error { return &machines.Error{Code: code, Msg: msg} }

// Name rules: short visible text, as machine labels are.
func validName(n string) bool { return machines.PlainText(n) }

// HasOwner says whether setup is done.
func (s *People) HasOwner() (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.load()
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(f.People, func(p *Person) bool { return p.Role == Owner }), nil
}

// NewSetupCode mints the one-time code that makes its bearer the owner, replacing any earlier one. With an
// owner already, it is a recovery code: it makes its bearer an owner-level person again only if the
// owner has lost every way in, which is the operator's call on the host, so it is allowed either way.
func (s *People) NewSetupCode() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.load()
	if err != nil {
		return "", err
	}
	code := secret()[:20]
	f.Setup = &setup{Hash: machines.TokenHash(code), Expires: s.now().Add(SetupTTL).Unix()}
	return code, s.save(f)
}

// ClaimSetup uses the setup code. Without an owner yet, it creates the owner named name. With one, it hands
// the owner role back to the existing owner's record (recovery) and the name is ignored.
func (s *People) ClaimSetup(code, name string) (*Person, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.load()
	if err != nil {
		return nil, err
	}
	if f.Setup == nil || subtle.ConstantTimeCompare([]byte(f.Setup.Hash), []byte(machines.TokenHash(code))) != 1 {
		return nil, fail(403, "that setup code isn't valid; run fleet-relay setup-code on the relay for a new one")
	}
	f.Setup = nil
	if i := slices.IndexFunc(f.People, func(p *Person) bool { return p.Role == Owner }); i >= 0 {
		return f.People[i], s.save(f)
	}
	if !validName(name) {
		return nil, fail(400, "a name is short, plain text")
	}
	p := s.newPerson(name, Owner, "setup")
	f.People = append(f.People, p)
	return p, s.save(f)
}

func (s *People) newPerson(name, role, by string) *Person {
	h := make([]byte, 32)
	rand.Read(h)
	return &Person{ID: randomHex(8), Name: name, Role: role, Handle: h, Created: s.now().Unix(), By: by}
}

// Invite mints a link for a new person with role, from by (an admin).
func (s *People) Invite(role string, by *Person) (string, error) {
	if !by.IsAdmin() {
		return "", fail(403, "only an admin can invite people")
	}
	if !invitable(role) {
		return "", fail(400, "role must be admin, contributor or member")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.load()
	if err != nil {
		return "", err
	}
	token := secret()
	f.Invites = append(f.Invites, invite{Hash: machines.TokenHash(token), Role: role, By: by.Name,
		Expires: s.now().Add(InviteTTL).Unix()})
	return token, s.save(f)
}

// AcceptInvite uses an invite once, creating the person named name.
func (s *People) AcceptInvite(token, name string) (*Person, error) {
	if !validName(name) {
		return nil, fail(400, "a name is short, plain text")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.load()
	if err != nil {
		return nil, err
	}
	h := machines.TokenHash(token)
	i := slices.IndexFunc(f.Invites, func(v invite) bool { return subtle.ConstantTimeCompare([]byte(v.Hash), []byte(h)) == 1 })
	if i < 0 {
		return nil, fail(404, "this invite has been used or has expired; ask for a new one")
	}
	if slices.ContainsFunc(f.People, func(p *Person) bool { return strings.EqualFold(p.Name, name) }) {
		return nil, fail(409, "someone in this fleet already has that name")
	}
	inv := f.Invites[i]
	f.Invites = slices.Delete(f.Invites, i, i+1)
	p := s.newPerson(name, inv.Role, inv.By)
	f.People = append(f.People, p)
	return p, s.save(f)
}

// InviteView is an unused invite, as admins see it. The link itself is shown only when it's made.
type InviteView struct {
	ID      string `json:"id"`
	Role    string `json:"role"`
	By      string `json:"by"`
	Expires int64  `json:"expires"`
}

// view names an invite by the start of its token's hash, which can't be turned back into the token.
func (i invite) view() InviteView {
	return InviteView{i.Hash[:min(16, len(i.Hash))], i.Role, i.By, i.Expires}
}

// Invites returns the invites that can still be used.
func (s *People) Invites() ([]InviteView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.load()
	out := []InviteView{}
	for _, i := range f.Invites {
		out = append(out, i.view())
	}
	return out, err
}

// changeInvite changes one unused invite, for an admin.
func (s *People) changeInvite(id string, by *Person, change func(f *peopleFile, i int)) error {
	if !by.IsAdmin() {
		return fail(403, "only an admin can change invites")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.load()
	if err != nil {
		return err
	}
	i := slices.IndexFunc(f.Invites, func(v invite) bool { return v.view().ID == id })
	if i < 0 {
		return fail(404, "this invite has been used or deleted, or has expired")
	}
	change(f, i)
	return s.save(f)
}

// SetInviteRole changes the role an unused invite gives. Its link stays the same. Any admin may: they could as
// well cancel it and make another.
func (s *People) SetInviteRole(id, role string, by *Person) (InviteView, error) {
	if !invitable(role) {
		return InviteView{}, fail(400, "role must be admin, contributor or member")
	}
	var out InviteView
	err := s.changeInvite(id, by, func(f *peopleFile, i int) {
		f.Invites[i].Role = role
		out = f.Invites[i].view()
	})
	return out, err
}

// CancelInvite makes an unused invite's link stop working.
func (s *People) CancelInvite(id string, by *Person) error {
	return s.changeInvite(id, by, func(f *peopleFile, i int) { f.Invites = slices.Delete(f.Invites, i, i+1) })
}

// List returns everyone.
func (s *People) List() ([]*Person, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.load()
	return f.People, err
}

// Get returns the person with id, or nil.
func (s *People) Get(id string) (*Person, error) {
	ps, err := s.List()
	if err != nil {
		return nil, err
	}
	for _, p := range ps {
		if p.ID == id {
			return p, nil
		}
	}
	return nil, nil
}

// update applies change to the person with id and saves.
func (s *People) update(id string, change func(f *peopleFile, p *Person) error) (*Person, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.load()
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(f.People, func(p *Person) bool { return p.ID == id })
	if i < 0 {
		return nil, fail(404, "no such person")
	}
	if err := change(f, f.People[i]); err != nil {
		return nil, err
	}
	return f.People[i], s.save(f)
}

// SetRole changes someone's role between admin, contributor and member. Only the owner may.
func (s *People) SetRole(id, role string, by *Person) (*Person, error) {
	if by == nil || by.Role != Owner {
		return nil, fail(403, "only the owner can change roles")
	}
	if !invitable(role) {
		return nil, fail(400, "role must be admin, contributor or member")
	}
	return s.update(id, func(_ *peopleFile, p *Person) error {
		if p.Role == Owner {
			return fail(400, "the owner stays the owner")
		}
		p.Role = role
		return nil
	})
}

// Remove takes someone out of the fleet and ends their sessions. The owner removes anyone but themself; an
// admin removes members and contributors.
func (s *People) Remove(id string, by *Person) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.load()
	if err != nil {
		return err
	}
	i := slices.IndexFunc(f.People, func(p *Person) bool { return p.ID == id })
	if i < 0 {
		return fail(404, "no such person")
	}
	p := f.People[i]
	switch {
	case p.Role == Owner:
		return fail(400, "the owner can't be removed")
	case by == nil || !by.IsAdmin() || (by.Role == Admin && p.Role == Admin):
		return fail(403, "only the owner removes admins")
	}
	f.People = slices.Delete(f.People, i, i+1)
	if err := s.save(f); err != nil {
		return err
	}
	ss, err := s.loadSessions()
	if err != nil {
		return err
	}
	for k, v := range ss {
		if v.Person == id {
			delete(ss, k)
		}
	}
	return s.saveSessions(ss)
}

// AddPasskey keeps a new passkey for the person.
func (s *People) AddPasskey(id string, c *webauthn.Credential) (*Person, error) {
	return s.update(id, func(_ *peopleFile, p *Person) error {
		p.Passkeys = append(p.Passkeys, *c)
		return nil
	})
}

// UsedPasskey records a passkey's new sign count after a sign-in.
func (s *People) UsedPasskey(id string, c *webauthn.Credential) error {
	_, err := s.update(id, func(_ *peopleFile, p *Person) error {
		for i := range p.Passkeys {
			if string(p.Passkeys[i].ID) == string(c.ID) {
				p.Passkeys[i].Authenticator.SignCount = c.Authenticator.SignCount
			}
		}
		return nil
	})
	return err
}

// ByHandle finds who a discoverable passkey belongs to.
func (s *People) ByHandle(handle []byte) (*Person, error) {
	ps, err := s.List()
	if err != nil {
		return nil, err
	}
	for _, p := range ps {
		if subtle.ConstantTimeCompare(p.Handle, handle) == 1 {
			return p, nil
		}
	}
	return nil, nil
}

// ByGitHub finds who a GitHub account belongs to: by its id, or by its login for a person moved from the
// old relay's allowlist, which only knew logins (the id is kept from then on).
func (s *People) ByGitHub(id int64, login string) (*Person, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.load()
	if err != nil {
		return nil, err
	}
	for _, p := range f.People {
		if p.GitHubID == id {
			return p, nil
		}
	}
	for _, p := range f.People {
		if p.GitHubID == 0 && p.GitHubLogin != "" && strings.EqualFold(p.GitHubLogin, login) {
			p.GitHubID, p.GitHubLogin = id, login
			return p, s.save(f)
		}
	}
	return nil, nil
}

// LinkGitHub lets the person sign in with this GitHub account from now on.
func (s *People) LinkGitHub(personID string, id int64, login string) (*Person, error) {
	return s.update(personID, func(f *peopleFile, p *Person) error {
		for _, o := range f.People {
			if o != p && o.GitHubID == id {
				return fail(409, "that GitHub account already signs in as someone else here")
			}
		}
		p.GitHubID, p.GitHubLogin = id, login
		return nil
	})
}

// Import adds people moved from the old relay: GitHub logins, the first as owner. People already here are
// kept as they are.
func (s *People) Import(logins []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := s.load()
	if err != nil {
		return err
	}
	hasOwner := slices.ContainsFunc(f.People, func(p *Person) bool { return p.Role == Owner })
	for i, l := range logins {
		if slices.ContainsFunc(f.People, func(p *Person) bool { return strings.EqualFold(p.GitHubLogin, l) }) {
			continue
		}
		role := Admin // everyone on the old allowlist could do everything
		if i == 0 && !hasOwner {
			role, hasOwner = Owner, true
		}
		p := s.newPerson(l, role, "moved from the old relay")
		p.GitHubLogin, p.VaultName = l, l
		f.People = append(f.People, p)
	}
	return s.save(f)
}

// NewSession signs the person in, returning the cookie's value.
func (s *People) NewSession(personID string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ss, err := s.loadSessions()
	if err != nil {
		return "", err
	}
	token := secret()
	ss[machines.TokenHash(token)] = session{Person: personID, Expires: s.now().Add(SessionTTL).Unix()}
	return token, s.saveSessions(ss)
}

// Session returns who token signs in, or nil.
func (s *People) Session(token string) (*Person, error) {
	if token == "" {
		return nil, nil
	}
	s.mu.Lock()
	ss, err := s.loadSessions()
	s.mu.Unlock()
	if err != nil {
		return nil, err
	}
	v, ok := ss[machines.TokenHash(token)]
	if !ok {
		return nil, nil
	}
	return s.Get(v.Person)
}

// EndSession signs a session out.
func (s *People) EndSession(token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ss, err := s.loadSessions()
	if err != nil {
		return err
	}
	delete(ss, machines.TokenHash(token))
	return s.saveSessions(ss)
}
