package auth

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/machines"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/store"
	"github.com/go-webauthn/webauthn/webauthn"
)

func newPeople(t *testing.T) (*People, *time.Time) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	return &People{Dir: store.Dir(t.TempDir()), Now: func() time.Time { return now }}, &now
}

func status(err error) int {
	if e, ok := machines.AsError(err); ok {
		return e.Code
	}
	if err != nil {
		return -1
	}
	return 0
}

func setupOwner(t *testing.T, s *People) *Person {
	t.Helper()
	code, err := s.NewSetupCode()
	if err != nil {
		t.Fatal(err)
	}
	p, err := s.ClaimSetup(code, "Owner")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSetupMakesTheFirstPersonOwnerOnce(t *testing.T) {
	s, now := newPeople(t)
	if has, _ := s.HasOwner(); has {
		t.Fatal("owner before setup")
	}
	code, _ := s.NewSetupCode()
	if _, err := s.ClaimSetup("wrong", "Owner"); status(err) != 403 {
		t.Fatalf("wrong code: %v", err)
	}
	if _, err := s.ClaimSetup(code, "a\nb"); status(err) != 400 {
		t.Fatalf("bad name: %v", err)
	}
	p, err := s.ClaimSetup(code, "Owner")
	if err != nil || p.Role != Owner || len(p.Handle) != 32 {
		t.Fatalf("claim = %+v, %v", p, err)
	}
	if _, err := s.ClaimSetup(code, "Someone"); status(err) != 403 {
		t.Fatalf("a used code: %v", err)
	}
	// A new code from the host recovers the owner instead of making a second one.
	code2, _ := s.NewSetupCode()
	again, err := s.ClaimSetup(code2, "Mallory")
	if err != nil || again.ID != p.ID || again.Name != "Owner" {
		t.Fatalf("recovery = %+v, %v", again, err)
	}
	// Codes expire.
	code3, _ := s.NewSetupCode()
	*now = now.Add(SetupTTL + time.Second)
	if _, err := s.ClaimSetup(code3, "x"); status(err) != 403 {
		t.Fatalf("expired code: %v", err)
	}
	if info, _ := os.Stat(s.Dir.Path("people.json")); info.Mode().Perm() != 0o600 {
		t.Fatalf("people.json mode %v", info.Mode())
	}
}

func TestInvitesAndRoles(t *testing.T) {
	s, _ := newPeople(t)
	owner := setupOwner(t, s)
	tok, err := s.Invite(Admin, owner)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Invite(Owner, owner); status(err) != 400 {
		t.Fatalf("inviting an owner: %v", err)
	}
	admin, err := s.AcceptInvite(tok, "Ada")
	if err != nil || admin.Role != Admin || admin.By != "Owner" {
		t.Fatalf("accept = %+v, %v", admin, err)
	}
	if _, err := s.AcceptInvite(tok, "Again"); status(err) != 404 {
		t.Fatalf("an invite works once: %v", err)
	}
	mtok, _ := s.Invite(Member, admin)
	if _, err := s.AcceptInvite(mtok, "ada"); status(err) != 409 {
		t.Fatalf("a name in use: %v", err)
	}
	member, err := s.AcceptInvite(mtok, "Max")
	if err != nil || member.Role != Member || member.IsAdmin() {
		t.Fatalf("member = %+v, %v", member, err)
	}
	if _, err := s.Invite(Member, member); status(err) != 403 {
		t.Fatalf("a member invites: %v", err)
	}
	// Roles: only the owner changes them, and never the owner's own.
	if _, err := s.SetRole(member.ID, Admin, admin); status(err) != 403 {
		t.Fatalf("an admin changes roles: %v", err)
	}
	if _, err := s.SetRole(owner.ID, Member, owner); status(err) != 400 {
		t.Fatalf("demoting the owner: %v", err)
	}
	if p, err := s.SetRole(member.ID, Admin, owner); err != nil || p.Role != Admin {
		t.Fatalf("promote = %+v, %v", p, err)
	}
	s.SetRole(member.ID, Member, owner)
	// Removal: an admin removes members only, nobody removes the owner.
	if err := s.Remove(admin.ID, admin); status(err) != 403 {
		t.Fatalf("an admin removes an admin: %v", err)
	}
	if err := s.Remove(owner.ID, owner); status(err) != 400 {
		t.Fatalf("removing the owner: %v", err)
	}
	tokM, _ := s.NewSession(member.ID)
	if err := s.Remove(member.ID, admin); err != nil {
		t.Fatal(err)
	}
	if p, _ := s.Session(tokM); p != nil {
		t.Fatal("a removed person's session still signs in")
	}
}

func TestAContributorAddsMacsAndNothingMore(t *testing.T) {
	s, _ := newPeople(t)
	owner := setupOwner(t, s)
	join := func(role, name string, by *Person) *Person {
		t.Helper()
		tok, err := s.Invite(role, by)
		if err != nil {
			t.Fatal(err)
		}
		p, err := s.AcceptInvite(tok, name)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	admin := join(Admin, "Ada", owner)
	cy, max := join(Contributor, "Cy", admin), join(Member, "Max", admin)
	if !cy.AddsMacs() || cy.IsAdmin() || max.AddsMacs() || !admin.AddsMacs() || !owner.AddsMacs() || (*Person)(nil).AddsMacs() {
		t.Fatal("who may add Macs")
	}
	if _, err := s.Invite(Member, cy); status(err) != 403 {
		t.Fatal("a contributor invites:", err)
	}
	if err := s.Remove(max.ID, cy); status(err) != 403 {
		t.Fatal("a contributor removes someone:", err)
	}
	if _, err := s.SetRole(max.ID, "boss", owner); status(err) != 400 {
		t.Fatal(err)
	}
	if p, err := s.SetRole(max.ID, Contributor, owner); err != nil || !p.AddsMacs() {
		t.Fatal(err)
	}
	if err := s.Remove(cy.ID, admin); err != nil {
		t.Fatal("an admin can't remove a contributor:", err)
	}
}

func TestAnUnusedInviteCanBeChangedOrCancelled(t *testing.T) {
	s, now := newPeople(t)
	owner := setupOwner(t, s)
	tok, _ := s.Invite(Admin, owner)
	other, _ := s.Invite(Member, owner)
	list, err := s.Invites()
	if err != nil || len(list) != 2 || list[0].Role != Admin || list[0].By != "Owner" || list[0].Expires != now.Add(InviteTTL).Unix() {
		t.Fatalf("invites = %+v, %v", list, err)
	}
	id, second := list[0].ID, list[1].ID
	if strings.Contains(tok, id) || id == second {
		t.Fatalf("ids = %q, %q", id, second)
	}
	max := &Person{Role: Member}
	if _, err := s.SetInviteRole(id, Member, max); status(err) != 403 {
		t.Fatalf("a member changes an invite: %v", err)
	}
	if err := s.CancelInvite(id, max); status(err) != 403 {
		t.Fatalf("a member cancels an invite: %v", err)
	}
	if _, err := s.SetInviteRole(id, Owner, owner); status(err) != 400 {
		t.Fatalf("an invite for an owner: %v", err)
	}
	if v, err := s.SetInviteRole(id, Contributor, owner); err != nil || v.Role != Contributor || v.ID != id {
		t.Fatalf("change = %+v, %v", v, err)
	}
	if err := s.CancelInvite(second, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AcceptInvite(other, "Max"); status(err) != 404 {
		t.Fatalf("a cancelled invite: %v", err)
	}
	// The link sent before the change still works, and gives the role it has now.
	if p, err := s.AcceptInvite(tok, "Cy"); err != nil || p.Role != Contributor {
		t.Fatalf("accept = %+v, %v", p, err)
	}
	if err := s.CancelInvite(id, owner); status(err) != 404 {
		t.Fatalf("cancelling a used invite: %v", err)
	}
	s.Invite(Member, owner)
	*now = now.Add(InviteTTL + time.Second)
	if list, _ := s.Invites(); len(list) != 0 {
		t.Fatalf("expired invites are listed: %+v", list)
	}
}

func TestInvitesExpire(t *testing.T) {
	s, now := newPeople(t)
	owner := setupOwner(t, s)
	tok, _ := s.Invite(Member, owner)
	*now = now.Add(InviteTTL + time.Second)
	if _, err := s.AcceptInvite(tok, "Late"); status(err) != 404 {
		t.Fatalf("expired invite: %v", err)
	}
}

func TestSessions(t *testing.T) {
	s, now := newPeople(t)
	owner := setupOwner(t, s)
	tok, err := s.NewSession(owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := s.Session(tok); p == nil || p.ID != owner.ID {
		t.Fatalf("session = %+v", p)
	}
	if p, _ := s.Session("nope"); p != nil {
		t.Fatal("an unknown token signs in")
	}
	*now = now.Add(SessionTTL + time.Second)
	if p, _ := s.Session(tok); p != nil {
		t.Fatal("an expired session signs in")
	}
	*now = now.Add(-SessionTTL)
	tok2, _ := s.NewSession(owner.ID)
	s.EndSession(tok2)
	if p, _ := s.Session(tok2); p != nil {
		t.Fatal("a signed-out session signs in")
	}
	b, _ := os.ReadFile(s.Dir.Path("sessions.json"))
	if len(tok2) > 0 && contains(string(b), tok2) {
		t.Fatal("sessions.json holds a token itself, not its hash")
	}
}

func contains(s, sub string) bool {
	return len(sub) > 0 && len(s) >= len(sub) && (s == sub || indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func TestGitHubAndImportedLogins(t *testing.T) {
	s, _ := newPeople(t)
	if err := s.Import([]string{"OldOwner", "helper"}); err != nil {
		t.Fatal(err)
	}
	ps, _ := s.List()
	if len(ps) != 2 || ps[0].Role != Owner || ps[1].Role != Admin {
		t.Fatalf("imported = %+v", ps)
	}
	// The first GitHub sign-in matches the login, case aside, and keeps the id.
	p, err := s.ByGitHub(42, "oldowner")
	if err != nil || p == nil || p.GitHubID != 42 {
		t.Fatalf("by login = %+v, %v", p, err)
	}
	// From then on the id decides: a renamed account still matches, and another account with the old
	// login does not.
	if p, _ := s.ByGitHub(42, "renamed"); p == nil || p.Role != Owner {
		t.Fatalf("by id = %+v", p)
	}
	if p, _ := s.ByGitHub(77, "OldOwner"); p != nil {
		t.Fatalf("another account with the login = %+v", p)
	}
	if _, err := s.LinkGitHub(ps[1].ID, 42, "x"); status(err) != 409 {
		t.Fatalf("linking an account someone else uses: %v", err)
	}
	if _, err := s.Import([]string{"OldOwner", "new"}), error(nil); err != nil {
		t.Fatal(err)
	}
	ps, _ = s.List()
	if len(ps) != 3 || ps[2].Role != Admin {
		t.Fatalf("a second import adds only new logins, none as owner: %+v", ps)
	}
}

func TestPasskeysAreKeptAndFoundByHandle(t *testing.T) {
	s, _ := newPeople(t)
	owner := setupOwner(t, s)
	c := &webauthn.Credential{ID: []byte("cred-1"), PublicKey: []byte("pk")}
	if _, err := s.AddPasskey(owner.ID, c); err != nil {
		t.Fatal(err)
	}
	p, _ := s.ByHandle(owner.Handle)
	if p == nil || len(p.Passkeys) != 1 || !p.Signs(false) {
		t.Fatalf("by handle = %+v", p)
	}
	c.Authenticator.SignCount = 9
	s.UsedPasskey(owner.ID, c)
	p, _ = s.Get(owner.ID)
	if p.Passkeys[0].Authenticator.SignCount != 9 {
		t.Fatalf("sign count = %d", p.Passkeys[0].Authenticator.SignCount)
	}
}
