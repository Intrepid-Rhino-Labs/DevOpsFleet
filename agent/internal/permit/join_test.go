package permit

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

type joining struct {
	company
	inv *Invite
	new ssh.Signer
	j   *Join
	req []byte
}

func invite(t *testing.T, what Joiner) joining {
	t.Helper()
	c := start(t)
	x := joining{company: c, inv: must[*Invite](t)(c.Invite(what, now)), new: ed(t)}
	x.j = must[*Join](t)(Answer(x.inv.Code(), x.new, "Studio"))
	x.req = must[[]byte](t)(x.j.Request())
	return x
}

func (x joining) approve(t *testing.T) []byte {
	t.Helper()
	must[*Newcomer](t)(x.inv.Receive(x.req, now))
	return must[[]byte](t)(x.inv.Approve(x.Trust, x.bob, x.j.Compare(), now))
}

func TestAMacJoinsByInvitation(t *testing.T) {
	x := invite(t, JoinMac)
	who := must[*Newcomer](t)(x.inv.Receive(x.req, now))
	if who.Name != "Studio" || who.Compare != x.j.Compare() || !same(who.Key, x.new.PublicKey()) {
		t.Fatalf("%+v", who)
	}
	must[*Newcomer](t)(x.inv.Receive(x.req, now)) // sent twice is still one answer
	ok := must[[]byte](t)(x.inv.Approve(x.Trust, x.ann, x.j.Compare(), now))
	tr, cert, err := x.j.Finish(ok, [][]byte{x.raw}, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := x.CheckMac(cert, MacName(x.new.PublicKey()), now); err != nil {
		t.Fatal(err)
	}
	p := must[*ssh.Certificate](t)(Grant(x.bob, x.dev.PublicKey(), x.new.PublicKey(), "ada", []Use{Terminal}, now, now.Add(time.Hour)))
	if _, err := tr.CheckPermission(p, x.new.PublicKey(), now); err != nil {
		t.Fatal(err)
	}
}

func TestADeviceJoinsAndCanThenBecomeAnAdmin(t *testing.T) {
	x := invite(t, JoinDevice)
	tr, cert, err := x.j.Finish(x.approve(t), [][]byte{x.raw}, now)
	if err != nil || cert != nil {
		t.Fatal(err, cert)
	}
	next := must[[]byte](t)(x.Propose(pubs(x.ann, x.bob, x.new), []ssh.Signer{x.ann}))
	next = must[[]byte](t)(x.CoSign(next, x.bob))
	for _, each := range []*Trust{tr, x.Trust} {
		if err := each.Advance(next); err != nil {
			t.Fatal(err)
		}
	}
}

func TestTheRelayCantSwapAKeyWhileAMacJoins(t *testing.T) {
	x, thief := invite(t, JoinMac), ed(t)
	// It has every message, but not the secret in the invitation.
	var m tagged
	json.Unmarshal(x.req, &m)
	swapped := must[[]byte](t)(seal(requestKind, joinRequest{JoinMac, x.Company(), keyText(thief.PublicKey()), "Studio"}, []ssh.Signer{thief}))
	for _, raw := range [][]byte{
		must[[]byte](t)(json.Marshal(tagged{swapped, m.Tag})),
		must[[]byte](t)(json.Marshal(tagged{swapped, tag(requestKind, make([]byte, secretSize), swapped)})),
		must[[]byte](t)(json.Marshal(tagged{swapped, nil})),
	} {
		_, err := x.inv.Receive(raw, now)
		refused(t, err, "doesn't come from this invitation")
	}
	ok := x.approve(t)
	json.Unmarshal(ok, &m)
	_, _, err := x.j.Finish(must[[]byte](t)(json.Marshal(tagged{append(m.Signed, ' '), m.Tag})), [][]byte{x.raw}, now)
	refused(t, err, "doesn't come from this invitation")
	_, _, err = x.j.Finish(x.req, [][]byte{x.raw}, now) // its own message sent back
	refused(t, err, "doesn't come from this invitation")
	// Its own company, with admins it made up.
	o := start(t)
	_, _, err = x.j.Finish(ok, [][]byte{o.raw}, now)
	refused(t, err, "another company's list")
}

func TestSomeoneWhoSawTheInvitationCantTakeTheMacsPlace(t *testing.T) {
	for _, thiefFirst := range []bool{true, false} {
		x := invite(t, JoinMac)
		stolen := must[[]byte](t)(must[*Join](t)(Answer(x.inv.Code(), ed(t), "Studio")).Request())
		one, two := x.req, stolen
		if thiefFirst {
			one, two = stolen, x.req
		}
		must[*Newcomer](t)(x.inv.Receive(one, now))
		_, err := x.inv.Receive(two, now)
		refused(t, err, "someone else has seen it")
		_, err = x.inv.Receive(one, now)
		refused(t, err, "someone else has seen it")
		_, err = x.inv.Approve(x.Trust, x.ann, x.j.Compare(), now)
		refused(t, err, "someone else has seen it")
	}
	// If the real Mac's answer never arrives, the code on its screen is still not the thief's.
	x := invite(t, JoinMac)
	must[*Newcomer](t)(x.inv.Receive(must[[]byte](t)(must[*Join](t)(Answer(x.inv.Code(), ed(t), "Studio")).Request()), now))
	_, err := x.inv.Approve(x.Trust, x.ann, x.j.Compare(), now)
	refused(t, err, "codes are different")
}

func TestAnInvitationWorksOnceAndNotForLong(t *testing.T) {
	x := invite(t, JoinMac)
	_, err := x.inv.Approve(x.Trust, x.ann, x.j.Compare(), now)
	refused(t, err, "nobody has answered")
	_, err = x.inv.Receive(x.req, now.Add(inviteLife))
	refused(t, err, "has ended")
	must[*Newcomer](t)(x.inv.Receive(x.req, now))
	_, err = x.inv.Approve(x.Trust, x.ann, x.j.Compare(), now.Add(inviteLife))
	refused(t, err, "has ended")
	_, err = x.inv.Approve(x.Trust, x.dev, x.j.Compare(), now)
	refused(t, err, "only one of the admins")
	_, err = x.inv.Approve(start(t).Trust, x.ann, x.j.Compare(), now)
	refused(t, err, "another company's")
	_, err = x.inv.Approve(x.Trust, noSigner{x.ann}, x.j.Compare(), now)
	refused(t, err, "cancelled")
	x.approve(t) // none of those used it up
	_, err = x.inv.Receive(x.req, now)
	refused(t, err, "was used")
	_, err = x.inv.Approve(x.Trust, x.ann, x.j.Compare(), now)
	refused(t, err, "was used")
	_, err = x.Invite("relay", now)
	refused(t, err, "for a Mac or a device")
	y := invite(t, JoinDevice)
	must[*Newcomer](t)(y.inv.Receive(y.req, now))
	_, err = y.inv.Approve(y.Trust, noSigner{y.ann}, y.j.Compare(), now)
	refused(t, err, "cancelled")
}

func TestAnswersThatAreRefused(t *testing.T) {
	x, other := invite(t, JoinMac), ed(t)
	k := keyText(x.new.PublicKey())
	r2, _ := rsa.GenerateKey(rand.Reader, 2048)
	bad, _ := ssh.NewSignerFromKey(r2)
	for why, c := range map[string]struct {
		r  joinRequest
		by ssh.Signer
	}{
		"answers a different invitation":   {joinRequest{JoinDevice, x.Company(), k, "Studio"}, x.new},
		"isn't signed by the key it bring": {joinRequest{JoinMac, x.Company(), k, "Studio"}, other},
		"name can't be read":               {joinRequest{JoinMac, x.Company(), k, "a\x1b[2J"}, x.new},
		"key can't be read":                {joinRequest{JoinMac, x.Company(), "x", "Studio"}, x.new},
		"only Ed25519 and P-256":           {joinRequest{JoinMac, x.Company(), keyText(bad.PublicKey()), "Studio"}, x.new},
	} {
		_, err := x.inv.Receive(must[[]byte](t)(sealTagged(requestKind, x.inv.secret, c.r, c.by)), now)
		refused(t, err, why)
	}
	_, err := x.inv.Receive([]byte("{"), now)
	refused(t, err, "can't be read")
	_, err = x.inv.Receive(bytes.Repeat([]byte(" "), 2*maxSigned+1), now)
	refused(t, err, "too long")
	must[*Newcomer](t)(x.inv.Receive(x.req, now)) // none of those spoiled it
	for _, code := range []string{"", "fleet-mac-", "fleet-mac-AAAA", strings.Replace(x.inv.Code(), "mac", "relay", 1),
		strings.TrimPrefix(x.inv.Code(), "fleet-"), x.inv.Code() + "AA", x.inv.Code()[:len(x.inv.Code())-4] + "!!!!"} {
		_, err := Answer(code, x.new, "Studio")
		refused(t, err, "isn't an invitation")
	}
	_, err = Answer(x.inv.Code(), bad, "Studio")
	refused(t, err, "only Ed25519 and P-256")
	_, err = Answer(x.inv.Code(), x.new, "a\nb")
	refused(t, err, "short printable")
}

func TestAnApprovalLeadsOnlyToTheListInUse(t *testing.T) {
	x, cat := invite(t, JoinMac), key(t)
	// Ann leaves, and a device was removed since. The newcomer has to learn both.
	if err := x.Remove(must[[]byte](t)(x.SignRemoval(x.dev.PublicKey(), x.ann, now))); err != nil {
		t.Fatal(err)
	}
	two := must[[]byte](t)(x.Propose(pubs(x.bob, cat), []ssh.Signer{x.ann, x.bob}))
	if err := x.Advance(two); err != nil {
		t.Fatal(err)
	}
	later := ed(t)
	if err := x.Remove(must[[]byte](t)(x.SignRemoval(later.PublicKey(), x.bob, now))); err != nil {
		t.Fatal(err)
	}
	ok := x.approve(t)
	_, _, err := x.j.Finish(ok, [][]byte{x.raw}, now) // the relay hides the new list
	refused(t, err, "aren't the admin lists in use")
	_, _, err = x.j.Finish(ok, nil, now)
	refused(t, err, "are missing")
	_, _, err = x.j.Finish(ok, [][]byte{x.raw, x.raw}, now)
	refused(t, err, "another company's")
	tr, _, err := x.j.Finish(ok, [][]byte{x.raw, two}, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []ssh.Signer{x.dev, later} {
		p := must[*ssh.Certificate](t)(Grant(x.bob, d.PublicKey(), x.new.PublicKey(), "ada", []Use{Terminal}, now, now.Add(time.Hour)))
		_, err = tr.CheckPermission(p, x.new.PublicKey(), now)
		refused(t, err, "access was removed")
	}
}

func TestApprovalsThatAreRefused(t *testing.T) {
	x, other := invite(t, JoinMac), ed(t)
	lists := [][]byte{x.raw}
	good := joinApproval{JoinMac, x.Company(), keyText(x.new.PublicKey()), x.hash, []string{},
		must[*ssh.Certificate](t)(SignMac(x.ann, x.new.PublicKey(), now)).Marshal()}
	try := func(by ssh.Signer, change func(*joinApproval)) error {
		a := good
		change(&a)
		_, _, err := x.j.Finish(must[[]byte](t)(sealTagged(approvalKind, x.inv.secret, a, by)), lists, now)
		return err
	}
	if err := try(x.ann, func(*joinApproval) {}); err != nil {
		t.Fatal(err)
	}
	// Someone who saw the invitation knows its secret, and is still no admin.
	refused(t, try(other, func(*joinApproval) {}), "isn't signed by one of the company's admins")
	refused(t, try(x.ann, func(a *joinApproval) { a.Key = keyText(other.PublicKey()) }), "for someone else")
	refused(t, try(x.ann, func(a *joinApproval) { a.For = JoinDevice }), "for someone else")
	refused(t, try(x.ann, func(a *joinApproval) { a.Cert = []byte("x") }), "certificate can't be read")
	refused(t, try(x.ann, func(a *joinApproval) { a.Removed = make([]string, maxRemoved+1) }), "too many keys")
	refused(t, try(x.ann, func(a *joinApproval) {
		a.Cert = must[*ssh.Certificate](t)(SignMac(other, x.new.PublicKey(), now)).Marshal()
	}), "one of the company's admins")
	// A key that was removed can't come back by joining.
	x.removed[ssh.FingerprintSHA256(x.new.PublicKey())] = true
	must[*Newcomer](t)(x.inv.Receive(x.req, now))
	_, err := x.inv.Approve(x.Trust, x.ann, x.j.Compare(), now)
	refused(t, err, "it needs a new one")
}

// saysNoOnce refuses the first signature it's asked for and makes the rest.
type saysNoOnce struct {
	ssh.Signer
	asked *int
}

func (s saysNoOnce) Sign(r io.Reader, data []byte) (*ssh.Signature, error) {
	if *s.asked++; *s.asked == 1 {
		return nil, errors.New("cancelled")
	}
	return s.Signer.Sign(r, data)
}

// Approving a Mac takes two signatures. Saying no to the first can't send the Mac a certificate nobody signed.
func TestAnAdminCanSayNoToEitherSignature(t *testing.T) {
	for _, by := range []func(ssh.Signer) ssh.Signer{
		func(k ssh.Signer) ssh.Signer { return noSigner{k} },
		func(k ssh.Signer) ssh.Signer { return saysNoOnce{k, new(int)} },
	} {
		x := invite(t, JoinMac)
		must[*Newcomer](t)(x.inv.Receive(x.req, now))
		_, err := x.inv.Approve(x.Trust, by(x.ann), x.j.Compare(), now)
		refused(t, err, "cancelled")
	}
}

func TestEachAdminSignsOnTheirOwnDevice(t *testing.T) {
	ann, bob, eve := key(t), key(t), key(t)
	raw := must[[]byte](t)(DraftCompany(pubs(ann, bob), ann))
	_, err := Found(raw, "")
	refused(t, err, "every admin signs")
	_, err = SignCompany(raw, eve)
	refused(t, err, "only one of the admins")
	_, err = SignCompany(raw, ann)
	refused(t, err, "signed this already")
	_, err = SignCompany([]byte("{"), bob)
	refused(t, err, "can't be read")
	_, err = DraftCompany(pubs(ann), ann)
	refused(t, err, "2 to 32 admins")
	_, _, err = NewCompany(nil)
	refused(t, err, "2 to 32 admins")
	c := must[*Trust](t)(Found(must[[]byte](t)(SignCompany(raw, bob)), ""))

	next := must[[]byte](t)(c.Propose(pubs(bob, eve), []ssh.Signer{ann}))
	_, err = SignCompany(next, bob)
	refused(t, err, "isn't a company's first list")
	ch := must[*Change](t)(c.Review(next))
	if ch.Version != 2 || ch.Signed != 1 || len(ch.Adds) != 1 || !same(ch.Adds[0], eve.PublicKey()) || len(ch.TakesOut) != 1 || !same(ch.TakesOut[0], ann.PublicKey()) {
		t.Fatalf("%+v", ch)
	}
	refused(t, c.Advance(next), "takes 2")
	_, err = c.CoSign(next, eve)
	refused(t, err, "only one of the admins")
	_, err = c.CoSign(next, ann)
	refused(t, err, "signed this already")
	_, err = c.CoSign(next, noSigner{bob})
	refused(t, err, "cancelled")
	_, err = c.CoSign(raw, bob)
	refused(t, err, "another company's")
	_, err = c.Review(raw)
	refused(t, err, "another company's")
	if err := c.Advance(must[[]byte](t)(c.CoSign(next, bob))); err != nil {
		t.Fatal(err)
	}
}

// Nothing sent to either side while joining makes it panic, or is taken without the secret.
func FuzzJoin(f *testing.F) {
	ann, bob, mac := key(f), key(f), ed(f)
	raw, id, err := NewCompany([]ssh.Signer{ann, bob})
	if err != nil {
		f.Fatal(err)
	}
	tr, _ := Found(raw, id)
	inv, _ := tr.Invite(JoinMac, now)
	j, err := Answer(inv.Code(), mac, "Studio")
	if err != nil {
		f.Fatal(err)
	}
	req, _ := j.Request()
	f.Add(req)
	f.Fuzz(func(t *testing.T, b []byte) {
		if _, err := inv.Receive(b, now); err == nil {
			var got, sent tagged
			json.Unmarshal(b, &got)
			json.Unmarshal(req, &sent)
			if !bytes.Equal(got.Signed, sent.Signed) {
				t.Fatal("took an answer that wasn't the Mac's")
			}
		}
		if _, _, err := j.Finish(b, [][]byte{b}, now); err == nil {
			t.Fatal("joined on something no admin sent")
		}
		Answer(string(b), mac, "Studio")
	})
}
