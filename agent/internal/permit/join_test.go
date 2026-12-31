package permit

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

type joining struct {
	*company
	inv *Invite
	new ssh.Signer
	j   *Join
	req []byte
}

func invited(t testing.TB, what Joiner) joining {
	t.Helper()
	c := start(t)
	x := joining{company: c, inv: must[*Invite](t)(c.Invite(what, now)), new: key(t)}
	x.j = must[*Join](t)(Answer(x.inv.Code(), x.new, "Mini", now))
	x.req = must[[]byte](t)(x.j.Request())
	return x
}

func TestAMacJoinsByInvitation(t *testing.T) {
	x := invited(t, JoinMac)
	who := must[*Newcomer](t)(x.inv.Receive(x.req, now))
	if who.Name != "Mini" || who.Compare != x.j.Compare() || !same(who.Key, x.new.PublicKey()) {
		t.Fatalf("%+v", who)
	}
	must[*Newcomer](t)(x.inv.Receive(x.req, now)) // sent twice is still one answer
	must[*Newcomer](t)(x.inv.Approve(x.j.Compare(), now))
	tr := must[*Trust](t)(x.j.Accept(CompanyCode(x.Company()), now))
	p := must[*ssh.Certificate](t)(Grant(x.bob, x.Company(), x.dev.PublicKey(), x.new.PublicKey(), "ada", []Use{Terminal}, now, now.Add(time.Hour)))
	_, err := tr.CheckPermission(p, x.new.PublicKey(), now)
	refused(t, err, "hasn't come yet")
	ok(t, tr.Take(x.News(), now))
	must[*Permission](t)(tr.CheckPermission(p, x.new.PublicKey(), now))

	// The owner approves it, and only then is it on the list.
	raw := must[[]byte](t)(x.SignNewMac(x.new.PublicKey(), "Mini", x.ann))
	m, by, err := x.app.List().ReadNewMac(raw)
	ok(t, err)
	if m.Name != "Mini" || by != "Ann" || !same(m.Public(), x.new.PublicKey()) {
		t.Fatal(m, by)
	}
	_, err = x.Choose("Mini")
	refused(t, err, "0 Macs")
	x.change(t, now, func(d *Draft) error { return d.ApproveMac(raw) })
	must[Choice](t)(x.Choose("Mini"))
}

// Codex, third design, 6: which company a new Mac belongs to is compared too, and it's never moved to another.
func TestANewMacJoinsOnlyTheCompanyItsPersonMeans(t *testing.T) {
	x, evil := invited(t, JoinMac), invited(t, JoinMac)
	_, err := evil.j.Accept(CompanyCode(x.Company()), now) // the code that the owner gave out
	refused(t, err, "isn't the company you mean")
	path := filepath.Join(t.TempDir(), "trust")
	mine := must[*Trust](t)(x.j.Accept(CompanyCode(x.Company()), now))
	ok(t, mine.KeepIn(path))
	ok(t, mine.Close())
	refused(t, must[*Trust](t)(evil.j.Accept(CompanyCode(evil.Company()), now)).KeepIn(path), "already there")
	if must[*Trust](t)(Load(path)).Company() != x.Company() {
		t.Fatal("it changed companies")
	}
}

// The invitation says how new the list is, so a relay can't start a newcomer off with an old one.
func TestANewcomerRefusesAListFromBeforeItsInvitation(t *testing.T) {
	x := invited(t, JoinMac)
	tr := must[*Trust](t)(x.j.Accept(CompanyCode(x.Company()), now))
	refused(t, tr.Take(News{List: x.first}, now), "older than when")
	old := must[[]byte](t)(recordKind.seal(record{x.Company(), 5, keyText(x.dev.PublicKey())}, must[ssh.Signer](t)(readPaper(x.paper))))
	refused(t, tr.Take(News{Record: old}, now), "replaced before")
	// The same for a whole list from that owner, by itself.
	l := x.app.List().body
	l.Record, l.Admins, l.Number = old, []Named{}, l.Number+1000
	refused(t, tr.Take(News{List: must[[]byte](t)(listKind.sealBody(marshal(l), x.dev))}, now), "replaced before")
	if tr.list != nil {
		t.Fatal("it was taken")
	}
	ok(t, tr.Take(x.News(), now))
	_, err := x.joins(t).Invite(JoinMac, now) // and nobody invites who doesn't know the list
	refused(t, err, "hasn't come yet")
	_, err = x.Invite(JoinMac, now.Add(40*day))
	refused(t, err, "list has ended")
}

func TestTheRelayCantSwapAKeyWhileAMacJoins(t *testing.T) {
	x, thief := invited(t, JoinMac), key(t)
	var m tagged
	ok(t, json.Unmarshal(x.req, &m))
	swapped := must[[]byte](t)(requestKind.seal(joinRequest{JoinMac, x.Company(), keyText(thief.PublicKey()), "Mini"}, thief))
	for _, raw := range [][]byte{marshal(tagged{swapped, m.Tag}), marshal(tagged{swapped, tag(make([]byte, secretSize), swapped)}), marshal(tagged{swapped, nil})} {
		_, err := x.inv.Receive(raw, now)
		refused(t, err, "doesn't come from this invitation")
	}
	must[*Newcomer](t)(x.inv.Receive(x.req, now))
}

func TestSomeoneWhoSawTheInvitationCantTakeTheMacsPlace(t *testing.T) {
	for _, thiefFirst := range []bool{true, false} {
		x := invited(t, JoinMac)
		stolen := must[[]byte](t)(must[*Join](t)(Answer(x.inv.Code(), key(t), "Mini", now)).Request())
		one, two := x.req, stolen
		if thiefFirst {
			one, two = stolen, x.req
		}
		must[*Newcomer](t)(x.inv.Receive(one, now))
		_, err := x.inv.Receive(two, now)
		refused(t, err, "someone else has seen it")
		_, err = x.inv.Receive(one, now)
		refused(t, err, "someone else has seen it")
		_, err = x.inv.Approve(x.j.Compare(), now)
		refused(t, err, "someone else has seen it")
	}
	x := invited(t, JoinMac) // if the real Mac's answer never arrives, its code is still not the thief's
	must[*Newcomer](t)(x.inv.Receive(must[[]byte](t)(must[*Join](t)(Answer(x.inv.Code(), key(t), "Mini", now)).Request()), now))
	_, err := x.inv.Approve(x.j.Compare(), now)
	refused(t, err, "codes are different")
}

// Codex, third design, 15: the invitation itself says when it ends, so the newcomer refuses an old one too.
func TestAnInvitationWorksOnceAndNotForLong(t *testing.T) {
	x := invited(t, JoinMac)
	_, err := Answer(x.inv.Code(), x.new, "Mini", now.Add(inviteLife))
	refused(t, err, "has ended")
	_, err = Answer(x.inv.Code(), x.new, "Mini", now.Add(-time.Hour)) // no invitation lasts this long
	refused(t, err, "has ended")
	_, err = x.inv.Approve(x.j.Compare(), now)
	refused(t, err, "nobody has answered")
	late := invited(t, JoinMac)
	_, err = late.inv.Receive(late.req, now.Add(inviteLife))
	refused(t, err, "has ended")
	_, err = late.inv.Receive(late.req, now) // for good
	refused(t, err, "has ended")
	must[*Newcomer](t)(x.inv.Receive(x.req, now))
	must[*Newcomer](t)(x.inv.Approve(x.j.Compare(), now)) // what was refused before didn't use it up
	_, err = x.inv.Receive(x.req, now)
	refused(t, err, "was used")
	_, err = x.inv.Approve(x.j.Compare(), now)
	refused(t, err, "was used")
	_, err = x.Invite("relay", now)
	refused(t, err, "for a Mac, a device or an admin")
}

func TestAnswersThatAreRefused(t *testing.T) {
	x, other := invited(t, JoinMac), key(t)
	k := keyText(x.new.PublicKey())
	bad := must[ssh.Signer](t)(ssh.NewSignerFromKey(must[*rsa.PrivateKey](t)(rsa.GenerateKey(rand.Reader, 2048))))
	for why, c := range map[string]struct {
		r  joinRequest
		by ssh.Signer
	}{
		"answers a different invitation":    {joinRequest{JoinDevice, x.Company(), k, "Mini"}, x.new},
		"isn't signed by the key it brings": {joinRequest{JoinMac, x.Company(), k, "Mini"}, other},
		"name can't be read":                {joinRequest{JoinMac, x.Company(), k, "a\x1b[2J"}, x.new},
		"only Ed25519 and P-256":            {joinRequest{JoinMac, x.Company(), keyText(bad.PublicKey()), "Mini"}, bad},
	} {
		raw := must[[]byte](t)(requestKind.seal(c.r, c.by))
		_, err := x.inv.Receive(marshal(tagged{raw, tag(x.inv.secret, raw)}), now)
		refused(t, err, why)
	}
	for _, raw := range [][]byte{[]byte("{"), bytes.Repeat([]byte(" "), 2*requestKind.max+1), append(bytes.Clone(x.req), ' ')} {
		_, err := x.inv.Receive(raw, now)
		refused(t, err, "can't be read")
	}
	must[*Newcomer](t)(x.inv.Receive(x.req, now)) // none of those spoiled it
	code := x.inv.Code()
	for _, bad := range []string{"", "fleet-mac-", "fleet-mac-AAAA", strings.Replace(code, "mac", "relay", 1), strings.TrimPrefix(code, "fleet-"), code + "AA", code[:len(code)-4] + "!!!!"} {
		_, err := Answer(bad, x.new, "Mini", now)
		refused(t, err, "isn't an invitation")
	}
	_, err := Answer(code, bad, "Mini", now)
	refused(t, err, "only Ed25519 and P-256")
	_, err = Answer(code, x.new, "a\nb", now)
	refused(t, err, "short printable")
	_, err = must[*Join](t)(Answer(code, no{x.new}, "Mini", now)).Request()
	refused(t, err, "no")
}

// Someone has seen the invitation, so they can tag whatever they like. They still can't join as another key.
func FuzzJoin(f *testing.F) {
	x, eve := invited(f, JoinMac), key(f)
	fresh := func() *Invite {
		return &Invite{For: JoinMac, company: x.inv.company, secret: x.inv.secret, ends: x.inv.ends}
	}
	must[*Newcomer](f)(fresh().Receive(x.req, now))
	var m tagged
	var s signed
	if json.Unmarshal(x.req, &m) != nil || json.Unmarshal(m.Signed, &s) != nil {
		f.Fatal("no body")
	}
	f.Add(x.req)
	f.Add(s.Body)
	f.Fuzz(func(t *testing.T, b []byte) {
		if who, err := fresh().Receive(b, now); err == nil && !same(who.Key, x.new.PublicKey()) {
			t.Fatal("took an answer that wasn't the Mac's")
		}
		raw := must[[]byte](t)(requestKind.sealBody(b, eve))
		if who, err := fresh().Receive(marshal(tagged{raw, tag(x.inv.secret, raw)}), now); err == nil && !same(who.Key, eve.PublicKey()) {
			t.Fatal("eve answered as someone else")
		}
		Answer(string(b), x.new, "Mini", now)
	})
}
