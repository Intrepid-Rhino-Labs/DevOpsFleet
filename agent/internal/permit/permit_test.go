package permit

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

var now = time.Unix(1_800_000_000, 0)

func key(t testing.TB) ssh.Signer {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromSigner(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func ed(t testing.TB) ssh.Signer {
	t.Helper()
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	s, err := ssh.NewSignerFromSigner(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func pubs(ks ...ssh.Signer) (out []ssh.PublicKey) {
	for _, k := range ks {
		out = append(out, k.PublicKey())
	}
	return
}

func must[T any](t testing.TB) func(T, error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func refused(t *testing.T, err error, why string) {
	t.Helper()
	if err == nil {
		t.Fatalf("accepted; want refused: %s", why)
	}
	if !strings.Contains(err.Error(), why) {
		t.Fatalf("refused for another reason: %q, want %q", err, why)
	}
}

type company struct {
	ann, bob, dev, mac ssh.Signer
	raw                []byte
	*Trust
}

func start(t *testing.T) company {
	t.Helper()
	c := company{ann: key(t), bob: key(t), dev: key(t), mac: ed(t)}
	raw, id, err := NewCompany([]ssh.Signer{c.ann, c.bob})
	if err != nil {
		t.Fatal(err)
	}
	c.raw, c.Trust = raw, must[*Trust](t)(Found(raw, id))
	return c
}

func (c company) grant(t *testing.T, change func(*ssh.Certificate)) *ssh.Certificate {
	t.Helper()
	p := must[*ssh.Certificate](t)(Grant(c.ann, c.dev.PublicKey(), c.mac.PublicKey(), "ada", []Use{Terminal, Screen}, now, now.Add(24*time.Hour)))
	if change != nil {
		change(p)
		if err := p.SignCert(rand.Reader, c.ann); err != nil {
			t.Fatal(err)
		}
	}
	return p
}

func TestAPermissionAllowsWhatItSaysAndNothingElse(t *testing.T) {
	c := start(t)
	p := must[*Permission](t)(c.CheckPermission(c.grant(t, nil), c.mac.PublicKey(), now))
	if !p.May(Terminal) || !p.May(Screen) || p.May(Offload) || p.May(Slots) || p.Person != "ada" || !same(p.Device, c.dev.PublicKey()) {
		t.Fatalf("%+v", p)
	}
	if (*Permission)(nil).May(Terminal) {
		t.Fatal("no permission allows a terminal")
	}
	if !p.Ends.Equal(now.Add(24 * time.Hour)) {
		t.Fatal(p.Ends)
	}
}

func TestPermissionsTheMacRefuses(t *testing.T) {
	c, other := start(t), key(t)
	mac := c.mac.PublicKey()
	at := func(d time.Duration) uint64 { return uint64(now.Add(d).Unix()) }
	for _, tc := range []struct {
		name, why string
		key       func() ssh.PublicKey
	}{
		{"only a key", "has no permission", func() ssh.PublicKey { return c.dev.PublicKey() }},
		{"an admin's own key", "has no permission", func() ssh.PublicKey { return c.ann.PublicKey() }},
		{"signed by someone else", "one of the company's admins", func() ssh.PublicKey {
			p := c.grant(t, nil)
			p.SignCert(rand.Reader, other)
			return p
		}},
		{"signed by the device itself", "one of the company's admins", func() ssh.PublicKey {
			p := c.grant(t, nil)
			p.SignCert(rand.Reader, c.dev)
			return p
		}},
		{"an admin named, but not their signature", "signature does not verify", func() ssh.PublicKey {
			p := c.grant(t, nil)
			p.SignCert(rand.Reader, other)
			p.SignatureKey = c.ann.PublicKey()
			return p
		}},
		{"changed after signing", "signature does not verify", func() ssh.PublicKey {
			p := c.grant(t, nil)
			p.CriticalOptions[usesOption] = "offload,screen,terminal"
			return p
		}},
		{"another device's key put in", "signature does not verify", func() ssh.PublicKey {
			p := c.grant(t, nil)
			p.Key = other.PublicKey()
			return p
		}},
		{"a Mac's certificate", "isn't a permission", func() ssh.PublicKey {
			return c.grant(t, func(p *ssh.Certificate) { p.CertType = ssh.HostCert })
		}},
		{"for another Mac", "not in the set of valid principals", func() ssh.PublicKey {
			return c.grant(t, func(p *ssh.Certificate) { p.ValidPrincipals = []string{MacName(other.PublicKey())} })
		}},
		{"for no Mac, which SSH can read as any", "must name one Mac", func() ssh.PublicKey {
			p := c.grant(t, nil) // Go won't sign one, so the signature is wrong too: this has to be noticed first
			p.ValidPrincipals = nil
			return p
		}},
		{"for two Macs", "must name one Mac", func() ssh.PublicKey {
			return c.grant(t, func(p *ssh.Certificate) { p.ValidPrincipals = append(p.ValidPrincipals, MacName(other.PublicKey())) })
		}},
		{"ended", "expired", func() ssh.PublicKey {
			return c.grant(t, func(p *ssh.Certificate) { p.ValidBefore = at(0) })
		}},
		{"not started", "not yet valid", func() ssh.PublicKey {
			return c.grant(t, func(p *ssh.Certificate) { p.ValidAfter = at(time.Second) })
		}},
		{"never ends", "too long", func() ssh.PublicKey {
			return c.grant(t, func(p *ssh.Certificate) { p.ValidBefore = ssh.CertTimeInfinity })
		}},
		{"a second over 30 days", "too long", func() ssh.PublicKey {
			return c.grant(t, func(p *ssh.Certificate) { p.ValidAfter, p.ValidBefore = at(0), at(MaxLife+time.Second) })
		}},
		{"an unknown option that must be understood", "unsupported critical option", func() ssh.PublicKey {
			return c.grant(t, func(p *ssh.Certificate) { p.CriticalOptions["force-command"] = "true" })
		}},
		{"an unknown extension", "doesn't know", func() ssh.PublicKey {
			return c.grant(t, func(p *ssh.Certificate) { p.Extensions = map[string]string{"permit-pty": ""} })
		}},
		{"no uses", "uses can't be read", func() ssh.PublicKey {
			return c.grant(t, func(p *ssh.Certificate) { p.CriticalOptions = nil })
		}},
		{"an unknown use", "uses can't be read", func() ssh.PublicKey {
			return c.grant(t, func(p *ssh.Certificate) { p.CriticalOptions[usesOption] = "everything" })
		}},
		{"uses out of order", "uses can't be read", func() ssh.PublicKey {
			return c.grant(t, func(p *ssh.Certificate) { p.CriticalOptions[usesOption] = "terminal,screen" })
		}},
		{"a name that could forge a log line", "name can't be read", func() ssh.PublicKey {
			return c.grant(t, func(p *ssh.Certificate) { p.KeyId = "ada\nroot" })
		}},
		{"an RSA key", "only Ed25519 and P-256", func() ssh.PublicKey {
			k, _ := rsa.GenerateKey(rand.Reader, 2048)
			r, _ := ssh.NewPublicKey(&k.PublicKey)
			return c.grant(t, func(p *ssh.Certificate) { p.Key = r })
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// As it arrives: read back from the wire, not the value built here.
			k, err := ssh.ParsePublicKey(tc.key().Marshal())
			if err != nil {
				t.Fatal(err)
			}
			_, err = c.CheckPermission(k, mac, now)
			refused(t, err, tc.why)
		})
	}
	if _, err := c.CheckPermission(c.grant(t, func(p *ssh.Certificate) { p.ValidAfter, p.ValidBefore = at(0), at(MaxLife) }), mac, now); err != nil {
		t.Fatal("exactly 30 days:", err)
	}
}

func TestGrantAndSignMacRefuseToSignWhatWouldBeRefused(t *testing.T) {
	c := start(t)
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	r, _ := ssh.NewPublicKey(&k.PublicKey)
	g := func(dev ssh.PublicKey, who string, uses []Use, ends time.Time) error {
		_, err := Grant(c.ann, dev, c.mac.PublicKey(), who, uses, now, ends)
		return err
	}
	d, day := c.dev.PublicKey(), now.Add(24*time.Hour)
	refused(t, g(d, "ada", nil, day), "at least one use")
	refused(t, g(d, "ada", []Use{Terminal, Terminal}, day), "named twice")
	refused(t, g(d, "", []Use{Terminal}, day), "short printable")
	refused(t, g(d, strings.Repeat("a", 65), []Use{Terminal}, day), "short printable")
	refused(t, g(d, "ada", []Use{Terminal}, now), "ends within")
	refused(t, g(d, "ada", []Use{Terminal}, now.Add(MaxLife)), "ends within")
	refused(t, g(r, "ada", []Use{Terminal}, day), "only Ed25519 and P-256")
	_, err := SignMac(c.ann, r, now)
	refused(t, err, "only Ed25519 and P-256")
}

func TestAClientReachesOnlyTheMacItMeant(t *testing.T) {
	c, laptop, other := start(t), ed(t), key(t)
	want := MacName(c.mac.PublicKey())
	sign := func(by, mac ssh.Signer, change func(*ssh.Certificate)) *ssh.Certificate {
		m := must[*ssh.Certificate](t)(SignMac(by, mac.PublicKey(), now))
		if change != nil {
			change(m)
			m.SignCert(rand.Reader, by)
		}
		return m
	}
	if err := c.CheckMac(sign(c.bob, c.mac, nil), want, now); err != nil {
		t.Fatal(err)
	}
	refused(t, c.CheckMac(c.mac.PublicKey(), want, now), "isn't signed by the company")
	refused(t, c.CheckMac(sign(other, c.mac, nil), want, now), "one of the company's admins")
	refused(t, c.CheckMac(sign(c.ann, laptop, nil), want, now), "not in the set of valid principals")
	refused(t, c.CheckMac(c.grant(t, nil), want, now), "isn't a Mac's")
	refused(t, c.CheckMac(sign(c.ann, laptop, func(m *ssh.Certificate) { m.ValidPrincipals = []string{want} }), want, now), "names a different Mac")
	refused(t, c.CheckMac(sign(c.ann, c.mac, func(m *ssh.Certificate) { m.ValidPrincipals = nil }), want, now), "must name one Mac")
	refused(t, c.CheckMac(sign(c.ann, c.mac, func(m *ssh.Certificate) { m.CriticalOptions = map[string]string{usesOption: "terminal"} }), want, now), "doesn't know")
	refused(t, c.CheckMac(sign(c.ann, c.mac, func(m *ssh.Certificate) { m.Extensions = map[string]string{"x": ""} }), want, now), "doesn't know")
}

func TestChangingTheAdminsTakesTwoOfThem(t *testing.T) {
	c, cat := start(t), key(t)
	three := pubs(c.ann, c.bob, cat)
	propose := func(admins []ssh.PublicKey, by ...ssh.Signer) []byte { return must[[]byte](t)(c.Propose(admins, by)) }

	refused(t, c.Advance(propose(three)), "takes 2")
	refused(t, c.Advance(propose(three, c.ann)), "takes 2")
	refused(t, c.Advance(propose(three, c.ann, c.ann)), "signed twice")
	refused(t, c.Advance(propose(three, c.ann, cat)), "takes 2") // the newcomer doesn't count
	if c.Version() != 1 {
		t.Fatal("a refused list changed something")
	}
	if err := c.Advance(propose(three, c.ann, c.bob)); err != nil || c.Version() != 2 {
		t.Fatal(err)
	}
	// The new admin's word counts now, and an admin who left no longer does, for permissions they already gave as well.
	fromAnn := c.grant(t, nil)
	if err := c.Advance(propose(pubs(c.bob, cat), c.bob, cat)); err != nil {
		t.Fatal(err)
	}
	_, err := c.CheckPermission(fromAnn, c.mac.PublicKey(), now)
	refused(t, err, "one of the company's admins")
	p := must[*ssh.Certificate](t)(Grant(cat, c.dev.PublicKey(), c.mac.PublicKey(), "ada", []Use{Terminal}, now, now.Add(time.Hour)))
	if _, err := c.CheckPermission(p, c.mac.PublicKey(), now); err != nil {
		t.Fatal(err)
	}
	_, err = c.Propose(pubs(c.bob), []ssh.Signer{c.bob, cat})
	refused(t, err, "2 to 32 admins")
}

func TestAdminListsOnlyMoveForward(t *testing.T) {
	c, cat, dan := start(t), key(t), key(t)
	both := []ssh.Signer{c.ann, c.bob}
	two := must[[]byte](t)(c.Propose(pubs(c.ann, c.bob, cat), both))
	fork := must[[]byte](t)(c.Propose(pubs(c.ann, c.bob, dan), both))
	ahead := must[*Trust](t)(Found(c.raw, c.Company()))
	if err := ahead.Advance(fork); err != nil {
		t.Fatal(err)
	}
	three := must[[]byte](t)(ahead.Propose(pubs(c.ann, c.bob), both)) // follows the fork
	refused(t, c.Advance(three), "can't follow version 1")
	if err := c.Advance(two); err != nil {
		t.Fatal(err)
	}
	refused(t, c.Advance(two), "can't follow version 2")
	refused(t, c.Advance(c.raw), "another company's") // version 1 names no company
	refused(t, c.Advance(three), "follows a different list")

	o := start(t)
	theirs := must[[]byte](t)(o.Propose(pubs(o.ann, o.bob, cat), []ssh.Signer{o.ann, o.bob}))
	refused(t, c.Advance(theirs), "another company's")
}

func TestACompanyStartsFromTheListItsAdminNamed(t *testing.T) {
	c, o := start(t), start(t)
	_, err := Found(o.raw, c.Company())
	refused(t, err, "another company's")
	_, _, err = NewCompany([]ssh.Signer{c.ann})
	refused(t, err, "2 to 32 admins")
	first := func(change func(*adminList), by ...ssh.Signer) error {
		l := adminList{Version: 1, Admins: texts(pubs(c.ann, c.bob)), Removed: []string{}}
		change(&l)
		_, err := Found(must[[]byte](t)(seal(listKind, l, by)), "")
		return err
	}
	refused(t, first(func(*adminList) {}, c.ann), "every admin signs")
	refused(t, first(func(l *adminList) { l.Version = 2 }, c.ann, c.bob), "isn't a company's first list")
	refused(t, first(func(l *adminList) { l.Prev = "x" }, c.ann, c.bob), "isn't a company's first list")
	refused(t, first(func(l *adminList) { slices.Reverse(l.Admins) }, c.ann, c.bob), "in order")
	refused(t, first(func(l *adminList) { l.Admins = []string{l.Admins[0], l.Admins[0]} }, c.ann), "each once")
}

func TestARemovalLasts(t *testing.T) {
	c, cat, mac := start(t), key(t), ssh.PublicKey(nil)
	mac = c.mac.PublicKey()
	p := c.grant(t, nil)
	gone := must[[]byte](t)(c.SignRemoval(c.dev.PublicKey(), c.bob, now))
	if err := c.Remove(gone); err != nil {
		t.Fatal(err)
	}
	_, err := c.CheckPermission(p, mac, now)
	refused(t, err, "access was removed")
	// A new permission for the same key doesn't bring it back, and taking the removal in again changes nothing.
	_, err = c.CheckPermission(c.grant(t, nil), mac, now)
	refused(t, err, "access was removed")
	if err := c.Remove(gone); err != nil {
		t.Fatal(err)
	}
	// It outlasts the admin who signed it, also on a Mac that never got the removal itself.
	next := must[[]byte](t)(c.Propose(pubs(c.ann, cat), []ssh.Signer{c.ann, c.bob}))
	late := must[*Trust](t)(Found(c.raw, c.Company()))
	for _, tr := range []*Trust{c.Trust, late} {
		if err := tr.Advance(next); err != nil {
			t.Fatal(err)
		}
		_, err = tr.CheckPermission(p, mac, now)
		refused(t, err, "access was removed")
	}
	refused(t, late.Remove(must[[]byte](t)(late.SignRemoval(cat.PublicKey(), c.bob, now))), "signed by one of the admins")
	// A Mac's key can be removed too.
	m := must[*ssh.Certificate](t)(SignMac(c.ann, mac, now))
	if err := late.Remove(must[[]byte](t)(late.SignRemoval(mac, c.ann, now))); err != nil {
		t.Fatal(err)
	}
	refused(t, late.CheckMac(m, MacName(mac), now), "access was removed")
}

func TestRemovalsThatAreRefused(t *testing.T) {
	c, o, other := start(t), start(t), key(t)
	dev := c.dev.PublicKey()
	refused(t, c.Remove(must[[]byte](t)(c.SignRemoval(dev, other, now))), "signed by one of the admins")
	refused(t, c.Remove(must[[]byte](t)(seal(removalKind, removal{c.Company(), "x", 1}, nil))), "signed by one of the admins")
	refused(t, c.Remove(must[[]byte](t)(o.SignRemoval(dev, c.ann, now))), "another company's")
	refused(t, c.Remove(must[[]byte](t)(c.SignRemoval(c.bob.PublicKey(), c.ann, now))), "takes a new admin list") // one admin can't push out another
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	r, _ := ssh.NewPublicKey(&k.PublicKey)
	_, err := c.SignRemoval(r, c.ann, now)
	refused(t, err, "only Ed25519 and P-256")
	for i := range maxRemoved {
		c.removed[string(rune(i))+"x"] = true
	}
	refused(t, c.Remove(must[[]byte](t)(c.SignRemoval(dev, c.ann, now))), "too many")
}

func TestAnAdminListCantDropOrIgnoreARemoval(t *testing.T) {
	c, cat := start(t), key(t)
	both := []ssh.Signer{c.ann, c.bob}
	stale := must[[]byte](t)(c.Propose(pubs(c.ann, c.bob, c.dev), both)) // made before the removal
	if err := c.Remove(must[[]byte](t)(c.SignRemoval(c.dev.PublicKey(), c.ann, now))); err != nil {
		t.Fatal(err)
	}
	refused(t, c.Advance(stale), "removed key can't be an admin")
	_, err := c.Propose(pubs(c.ann, c.bob, c.dev), both)
	refused(t, err, "removed key can't be an admin")
	if err := c.Advance(must[[]byte](t)(c.Propose(pubs(c.ann, c.bob, cat), both))); err != nil {
		t.Fatal(err)
	}
	l := adminList{Company: c.company, Version: 3, Prev: c.hash, Admins: texts(pubs(c.ann, c.bob)), Removed: []string{}}
	refused(t, c.Advance(must[[]byte](t)(seal(listKind, l, both))), "leaves out a key")
	l.Removed = []string{"b", "a"}
	refused(t, c.Advance(must[[]byte](t)(seal(listKind, l, both))), "removed keys must be in order")
	l.Removed = make([]string, maxRemoved+1)
	refused(t, c.Advance(must[[]byte](t)(seal(listKind, l, both))), "too many keys")
}

func TestWhatCantBeReadIsRefused(t *testing.T) {
	c, cat := start(t), key(t)
	both := []ssh.Signer{c.ann, c.bob}
	good := must[[]byte](t)(c.Propose(pubs(c.ann, c.bob, cat), both))
	re := func(change func(*signed)) []byte {
		var s signed
		if err := json.Unmarshal(good, &s); err != nil {
			t.Fatal(err)
		}
		change(&s)
		return must[[]byte](t)(json.Marshal(s))
	}
	resign := func(body []byte) []byte {
		return re(func(s *signed) {
			s.Body = body
			for i, k := range both {
				sig, _ := k.Sign(rand.Reader, append([]byte(listKind), body...))
				s.Sigs[i] = signature{keyText(k.PublicKey()), ssh.Marshal(sig)}
			}
		})
	}
	var body signed
	json.Unmarshal(good, &body)
	refused(t, c.Advance([]byte("{")), "can't be read")
	refused(t, c.Remove([]byte("{")), "can't be read")
	_, err := Found([]byte("{"), "")
	refused(t, err, "can't be read")
	refused(t, c.Advance([]byte(`{"body":"","sigs":[],"more":1}`)), "it can't be read")
	refused(t, c.Advance(bytes.Repeat([]byte(" "), maxSigned+1)), "too long")
	refused(t, c.Advance(resign([]byte("nonsense"))), "what was signed can't be read")
	refused(t, c.Advance(resign(append([]byte(" "), body.Body...))), "usual form")
	refused(t, c.Advance(resign(append(slices.Clone(body.Body), " {}"...))), "usual form")
	refused(t, c.Advance(re(func(s *signed) { s.Body = bytes.Replace(s.Body, []byte(`"version":2`), []byte(`"version":3`), 1) })), "signature is wrong")
	refused(t, c.Advance(re(func(s *signed) { s.Sigs[0].Sig = []byte("x") })), "signature can't be read")
	refused(t, c.Advance(re(func(s *signed) { s.Sigs[0].Key += " a comment" })), "key can't be read")
	refused(t, c.Advance(re(func(s *signed) { s.Sigs = slices.Repeat(s.Sigs, 20) })), "too many signatures")
	// A signature for one kind of thing is no good for another.
	refused(t, c.Advance(must[[]byte](t)(seal(removalKind, adminList{Company: c.company, Version: 2, Prev: c.hash,
		Admins: texts(pubs(c.ann, c.bob, cat)), Removed: []string{}}, both))), "signature is wrong")
	if err := c.Advance(good); err != nil {
		t.Fatal(err)
	}
}

func TestWhatWasAcceptedSurvivesARestart(t *testing.T) {
	c, cat := start(t), key(t)
	path := filepath.Join(t.TempDir(), "trust.json")
	if err := c.KeepIn(path); err != nil {
		t.Fatal(err)
	}
	refused(t, c.KeepIn(path), "already there")
	gone := must[[]byte](t)(c.SignRemoval(c.dev.PublicKey(), c.ann, now))
	if err := c.Remove(gone); err != nil {
		t.Fatal(err)
	}
	two := must[[]byte](t)(c.Propose(pubs(c.ann, c.bob, cat), []ssh.Signer{c.ann, c.bob}))
	if err := c.Advance(two); err != nil {
		t.Fatal(err)
	}
	again := must[*Trust](t)(Load(path))
	if again.Version() != 2 || again.Company() != c.Company() {
		t.Fatal(again.Version(), again.Company())
	}
	_, err := again.CheckPermission(c.grant(t, nil), c.mac.PublicKey(), now)
	refused(t, err, "access was removed")
	refused(t, again.Advance(two), "can't follow version 2")
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatal(st.Mode(), err)
	}

	// What can't be saved counts all the same, isn't confirmed, and is saved as soon as it can be.
	dir := filepath.Join(t.TempDir(), "gone")
	again.path = filepath.Join(dir, "trust.json")
	lost := must[[]byte](t)(again.SignRemoval(c.mac.PublicKey(), c.ann, now))
	for range 2 {
		refused(t, again.Remove(lost), "in use, but not saved")
		_, err = again.Receipt(c.mac, nil, now)
		refused(t, err, "in use, but not saved")
	}
	refused(t, again.CheckMac(must[*ssh.Certificate](t)(SignMac(c.ann, c.mac.PublicKey(), now)), MacName(c.mac.PublicKey()), now), "access was removed")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	must[[]byte](t)(again.Receipt(c.mac, nil, now))
	if saved := must[*Trust](t)(Load(again.path)); !saved.removed[ssh.FingerprintSHA256(c.mac.PublicKey())] {
		t.Fatal("not saved when it could be")
	}
	again.path = filepath.Join(t.TempDir(), "gone", "trust.json")
	fresh := must[*Trust](t)(Found(c.raw, c.Company()))
	refused(t, fresh.KeepIn(again.path), "no such file")
	if fresh.path != "" {
		t.Fatal("kept where it couldn't save")
	}
	_, err = Load(again.path)
	refused(t, err, "no such file")
	for bad, why := range map[string]string{"": "can't be read", "{": "can't be read", `{"more":1}`: "can't be read", "{}": "is incomplete",
		`{"company":"x","hash":"","list":{},"removed":[]}`: "is incomplete"} {
		os.WriteFile(path, []byte(bad), 0o600)
		_, err := Load(path)
		refused(t, err, why)
	}
	os.WriteFile(path, []byte(`{"company":"x","hash":"y","list":{"company":"","version":1,"prev":"","admins":[],"removed":[]},"removed":[]}`), 0o600)
	_, err = Load(path)
	refused(t, err, "2 to 32 admins")
}

// noSigner is a key whose owner said no, as when Touch ID is cancelled.
type noSigner struct{ ssh.Signer }

func (noSigner) Sign(io.Reader, []byte) (*ssh.Signature, error) { return nil, errors.New("cancelled") }

func TestASignerCanSayNo(t *testing.T) {
	c := start(t)
	no := noSigner{c.bob}
	_, _, err := NewCompany([]ssh.Signer{c.ann, no})
	refused(t, err, "cancelled")
	_, err = c.Propose(pubs(c.ann, c.bob), []ssh.Signer{c.ann, no})
	refused(t, err, "cancelled")
	_, _, err = NewCompany([]ssh.Signer{c.ann, badSigner{c.bob, c.ann}})
	refused(t, err, "signature is wrong")
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	r, _ := ssh.NewSignerFromKey(k)
	l := adminList{Version: 1, Admins: texts(pubs(c.ann, r)), Removed: []string{}}
	refused(t, l.check(), "only Ed25519 and P-256")
}

// badSigner signs with another key than the one it shows.
type badSigner struct {
	ssh.Signer
	with ssh.Signer
}

func (b badSigner) Sign(r io.Reader, d []byte) (*ssh.Signature, error) { return b.with.Sign(r, d) }

// Nothing the relay could send makes either check panic.
// fixed is a key that is the same in every process. Each fuzz worker is its own process, and refuses the others'
// examples if it has made keys of its own.
func fixed(n byte) ssh.Signer {
	s, err := ssh.NewSignerFromSigner(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, ed25519.SeedSize)))
	if err != nil {
		panic(err)
	}
	return s
}

// signedAs signs any body at all, as someone who holds the key could.
func signedAs(kind string, body []byte, by ...ssh.Signer) []byte {
	s := signed{Body: body}
	for _, k := range by {
		sig, err := k.Sign(rand.Reader, append([]byte(kind), body...))
		if err != nil {
			panic(err)
		}
		s.Sigs = append(s.Sigs, signature{keyText(k.PublicKey()), ssh.Marshal(sig)})
	}
	b, _ := json.Marshal(s)
	return b
}

func FuzzOpen(f *testing.F) {
	ann, bob, dev, x := fixed(1), fixed(2), fixed(3), fixed(4)
	raw, id, err := NewCompany([]ssh.Signer{ann, bob})
	if err != nil {
		f.Fatal(err)
	}
	c := must[*Trust](f)(Found(raw, id))
	body := func(b []byte) []byte {
		var s signed
		if err := json.Unmarshal(b, &s); err != nil {
			f.Fatal(err)
		}
		return s.Body
	}
	two := body(must[[]byte](f)(c.Propose(pubs(ann, bob, x), []ssh.Signer{ann, bob})))
	gone := body(must[[]byte](f)(c.SignRemoval(dev.PublicKey(), ann, now)))
	if err := must[*Trust](f)(Found(raw, id)).Advance(signedAs(listKind, two, ann, bob)); err != nil {
		f.Fatal("the examples aren't good ones: ", err)
	}
	if err := must[*Trust](f)(Found(raw, id)).Remove(signedAs(removalKind, gone, ann)); err != nil {
		f.Fatal("the examples aren't good ones: ", err)
	}
	f.Add(raw)
	f.Add(two)
	f.Add(gone)
	f.Add([]byte(`{"body":"e30=","sigs":[{"key":"","sig":""}]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		tr := must[*Trust](t)(Found(raw, id))
		// As it is, and signed by too few or by others.
		for _, no := range [][]byte{b, signedAs(listKind, b, ann), signedAs(listKind, b, ann, x), signedAs(removalKind, b, ann, bob)} {
			if tr.Advance(no) == nil {
				t.Fatal("changed the admins")
			}
		}
		for _, no := range [][]byte{b, signedAs(removalKind, b, x), signedAs(listKind, b, ann)} {
			if tr.Remove(no) == nil {
				t.Fatal("removed what no admin did")
			}
		}
		if other, err := Found(b, id); err == nil && other.Company() != id {
			t.Fatal("another company")
		}
		// Even the admins can't make a list or a removal that breaks the rules.
		if tr.Remove(signedAs(removalKind, b, ann)) == nil && (len(tr.removed) != 1 || tr.removed[ssh.FingerprintSHA256(bob.PublicKey())]) {
			t.Fatal("removed an admin", tr.removed)
		}
		was := len(tr.removed)
		if tr.Advance(signedAs(listKind, b, ann, bob)) == nil && (tr.list.Version != 2 || tr.list.check() != nil || len(tr.removed) < was) {
			t.Fatal("took a list that breaks the rules", tr.list)
		}
	})
}
