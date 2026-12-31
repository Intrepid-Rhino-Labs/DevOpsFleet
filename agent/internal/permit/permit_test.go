package permit

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

var now = time.Unix(1_800_000_000, 0)

const day = 24 * time.Hour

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

func must[T any](t testing.TB) func(T, error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func ok(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func refused(t testing.TB, err error, why string) {
	t.Helper()
	if err == nil {
		t.Fatalf("accepted; want refused: %s", why)
	}
	if !strings.Contains(err.Error(), why) {
		t.Fatalf("refused for another reason: %q, want %q", err, why)
	}
}

// company is an owner with two admins, one Mac and one person's device. The Trust is the Mac's.
type company struct {
	owner, mine, ann, bob, dev, mac ssh.Signer
	paper, path                     string
	app                             *Owner
	first                           []byte // a list from before there were admins
	*Trust
}

func start(t testing.TB) *company {
	t.Helper()
	c := &company{owner: key(t), mine: key(t), ann: key(t), bob: key(t), dev: key(t), mac: key(t), path: filepath.Join(t.TempDir(), "owner")}
	s := must[*Setup](t)(NewCompany())
	c.paper = s.Paper
	var err error
	c.app, c.first, err = s.Finish(c.paper[strings.LastIndex(c.paper, "-")+1:], c.owner, c.mine.PublicKey(), c.path, now)
	ok(t, err)
	t.Cleanup(func() { c.app.Close() })
	c.Trust = c.joins(t)
	c.change(t, now, func(d *Draft) error {
		return errors.Join(d.AddAdmin(c.ann.PublicKey(), "Ann"), d.AddAdmin(c.bob.PublicKey(), "Bob"), d.AddMac(c.mac.PublicKey(), "Studio"))
	})
	return c
}

// joins is a Mac or device that trusts the company and knows nothing else yet.
func (c *company) joins(t testing.TB) *Trust {
	t.Helper()
	i := must[*Invite](t)(c.app.Invite(JoinMac, now))
	i.least = [2]uint64{}
	return must[*Trust](t)(must[*Join](t)(Answer(i.Code(), key(t), "x", now)).Accept(CompanyCode(c.app.Company()), now))
}

// change has the owner change the list, and the Mac hear of it.
func (c *company) change(t testing.TB, at time.Time, f func(*Draft) error) []byte {
	t.Helper()
	raw := must[[]byte](t)(c.app.Change(at, f))
	ok(t, c.Take(News{List: raw}, at))
	return raw
}

func (c *company) grantBy(t testing.TB, by ssh.Signer, at time.Time, change func(*ssh.Certificate)) *ssh.Certificate {
	t.Helper()
	p := must[*ssh.Certificate](t)(Grant(by, c.app.Company(), c.dev.PublicKey(), c.mac.PublicKey(), "ada", []Use{Terminal, Screen}, at, at.Add(day)))
	if change != nil {
		change(p)
		ok(t, p.SignCert(rand.Reader, by))
	}
	return p
}

func (c *company) ask(p ssh.PublicKey, at time.Time) error {
	_, err := c.CheckPermission(p, c.mac.PublicKey(), at)
	return err
}

func TestAPermissionAllowsWhatItSaysAndNothingElse(t *testing.T) {
	c := start(t)
	for _, by := range []ssh.Signer{c.owner, c.ann, c.bob} {
		p := must[*Permission](t)(c.CheckPermission(c.grantBy(t, by, now, nil), c.mac.PublicKey(), now))
		if !p.May(Terminal) || !p.May(Screen) || p.May(Offload) || p.May(Slots) || p.Person != "ada" || !same(p.Device, c.dev.PublicKey()) || p.Kept {
			t.Fatalf("%+v", p)
		}
		if !p.Ends.Equal(now.Add(day)) {
			t.Fatal(p.Ends)
		}
	}
	if (*Permission)(nil).May(Terminal) {
		t.Fatal("no permission allows a terminal")
	}
}

func TestPermissionsTheMacRefuses(t *testing.T) {
	c, other := start(t), key(t)
	rsaKey := must[*rsa.PrivateKey](t)(rsa.GenerateKey(rand.Reader, 2048))
	rsaPub := must[ssh.PublicKey](t)(ssh.NewPublicKey(&rsaKey.PublicKey))
	edit := func(f func(*ssh.Certificate)) ssh.PublicKey { return c.grantBy(t, c.ann, now, f) }
	byHolder := edit(func(p *ssh.Certificate) {}).(*ssh.Certificate)
	ok(t, byHolder.SignCert(rand.Reader, c.dev))
	forAny := edit(func(p *ssh.Certificate) {}).(*ssh.Certificate) // signed by hand: the SSH package refuses to
	forAny.ValidPrincipals, forAny.Signature = nil, nil
	b := forAny.Marshal()
	forAny.Signature = must[*ssh.Signature](t)(c.ann.Sign(rand.Reader, b[:len(b)-4]))
	unsigned := c.grantBy(t, c.ann, now, nil)
	unsigned.KeyId = "eve" // after it was signed
	for name, x := range map[string]struct {
		key ssh.PublicKey
		why string
	}{
		"a bare key":              {c.dev.PublicKey(), "has no permission"},
		"an admin's bare key":     {c.ann.PublicKey(), "has no permission"},
		"a host certificate":      {edit(func(p *ssh.Certificate) { p.CertType = ssh.HostCert }), "isn't a permission"},
		"signed by a stranger":    {c.grantBy(t, other, now, nil), "isn't signed by the owner or an admin"},
		"signed by its holder":    {byHolder, "isn't signed by the owner or an admin"},
		"changed after":           {unsigned, "signature"},
		"for another Mac":         {edit(func(p *ssh.Certificate) { p.ValidPrincipals = []string{MacName(other.PublicKey())} }), "principal"},
		"for two Macs":            {edit(func(p *ssh.Certificate) { p.ValidPrincipals = append(p.ValidPrincipals, "x") }), "must name one Mac"},
		"for any Mac":             {forAny, "must name one Mac"},
		"for another company":     {edit(func(p *ssh.Certificate) { p.CriticalOptions[companyOption] = CompanyOf(other.PublicKey()) }), "another company"},
		"for no company":          {edit(func(p *ssh.Certificate) { delete(p.CriticalOptions, companyOption) }), "another company"},
		"another critical option": {edit(func(p *ssh.Certificate) { p.CriticalOptions["force-command"] = "x" }), "unsupported critical option"},
		"an extension":            {edit(func(p *ssh.Certificate) { p.Extensions = map[string]string{"permit-pty": ""} }), "parts this Fleet doesn't know"},
		"no uses":                 {edit(func(p *ssh.Certificate) { delete(p.CriticalOptions, usesOption) }), "uses can't be read"},
		"uses in another order":   {edit(func(p *ssh.Certificate) { p.CriticalOptions[usesOption] = "terminal,screen" }), "uses can't be read"},
		"a use twice":             {edit(func(p *ssh.Certificate) { p.CriticalOptions[usesOption] = "screen,screen" }), "uses can't be read"},
		"an unknown use":          {edit(func(p *ssh.Certificate) { p.CriticalOptions[usesOption] = "root" }), "uses can't be read"},
		"a name with a newline":   {edit(func(p *ssh.Certificate) { p.KeyId = "a\nb" }), "name can't be read"},
		"another kind of key":     {edit(func(p *ssh.Certificate) { p.Key = rsaPub }), "only Ed25519 and P-256"},
		"not started":             {edit(func(p *ssh.Certificate) { p.ValidAfter = uint64(now.Add(time.Second).Unix()) }), "hasn't started"},
		"ended":                   {edit(func(p *ssh.Certificate) { p.ValidBefore = uint64(now.Unix()) }), "has ended"},
		"30 days long":            {edit(func(p *ssh.Certificate) { p.ValidBefore = p.ValidAfter + uint64(MaxLife/time.Second) + 1 }), "lasts too long"},
		"never ends":              {edit(func(p *ssh.Certificate) { p.ValidBefore = ssh.CertTimeInfinity }), "lasts too long"},
		"ends before it starts":   {edit(func(p *ssh.Certificate) { p.ValidBefore = p.ValidAfter - 1 }), "lasts too long"},
	} {
		t.Run(name, func(t *testing.T) { refused(t, c.ask(x.key, now), x.why) })
	}
	ok(t, c.ask(c.grantBy(t, c.ann, now, nil), now))
}

func TestGrantRefusesToSignWhatWouldBeRefused(t *testing.T) {
	c := start(t)
	grant := func(by ssh.Signer, dev, mac ssh.PublicKey, name string, uses []Use, ends time.Time) error {
		_, err := Grant(by, c.Company(), dev, mac, name, uses, now, ends)
		return err
	}
	dev, mac, one := c.dev.PublicKey(), c.mac.PublicKey(), []Use{Terminal}
	ok(t, grant(c.ann, dev, mac, "ada", one, now.Add(MaxLife-Backdate)))
	refused(t, grant(c.ann, dev, mac, "ada", one, now.Add(MaxLife)), "within 29 days")
	refused(t, grant(c.ann, dev, mac, "ada", one, now), "within 29 days")
	refused(t, grant(c.ann, dev, mac, "", one, now.Add(day)), "name")
	refused(t, grant(c.ann, dev, mac, "ada", nil, now.Add(day)), "at least one use")
	refused(t, grant(c.ann, dev, mac, "ada", []Use{"root"}, now.Add(day)), "unknown or named twice")
	refused(t, grant(c.ann, nil, mac, "ada", one, now.Add(day)), "only Ed25519")
	refused(t, grant(c.ann, c.ann.PublicKey(), mac, "ada", one, now.Add(day)), "one job")
	refused(t, grant(c.ann, mac, mac, "ada", one, now.Add(day)), "one job")
	refused(t, grant(no{c.ann}, dev, mac, "ada", one, now.Add(day)), "no")
}

// no is a signer whose person says no.
type no struct{ ssh.Signer }

func (no) Sign(io.Reader, []byte) (*ssh.Signature, error) { return nil, errors.New("no") }

// Codex, third design, 1: a key that was removed, or that has another job, can't come back as a device's.
func TestAKeyHasOneJobAndARemovedOneHasNone(t *testing.T) {
	c, old, oldMac := start(t), key(t), key(t)
	c.change(t, now, func(d *Draft) error {
		return errors.Join(d.AddAdmin(old.PublicKey(), "Old"), d.AddMac(oldMac.PublicKey(), "Mini"))
	})
	c.change(t, now, func(d *Draft) error { return errors.Join(d.Remove(old.PublicKey()), d.Remove(oldMac.PublicKey())) })
	recovery := must[ssh.Signer](t)(readPaper(c.paper))
	for name, x := range map[string]struct {
		as  ssh.Signer
		why string
	}{
		"a former admin's": {old, "was removed"},
		"a former Mac's":   {oldMac, "was removed"},
		"an admin's":       {c.bob, "one job"},
		"the owner's":      {c.owner, "one job"},
		"the recovery key": {recovery, "one job"},
		"this Mac's own":   {c.mac, "one job"},
	} {
		t.Run(name, func(t *testing.T) {
			refused(t, c.ask(c.grantBy(t, c.ann, now, func(p *ssh.Certificate) { p.Key = x.as.PublicKey() }), now), x.why)
		})
	}
	mini := key(t)
	c.change(t, now, func(d *Draft) error { return d.AddMac(mini.PublicKey(), "Mini") })
	refused(t, c.ask(c.grantBy(t, c.ann, now, func(p *ssh.Certificate) { p.Key = mini.PublicKey() }), now), "one job")
	refused(t, c.ask(c.grantBy(t, old, now, nil), now), "isn't signed by the owner or an admin")
}

// Codex, third design, 3: whoever holds a key that signs is reached only by those that key's holder lets in.
func TestAMacThatHoldsASigningKey(t *testing.T) {
	c := start(t)
	path := filepath.Join(t.TempDir(), "trust")
	ok(t, c.KeepIn(path))
	by := func(k ssh.Signer) error { return c.ask(c.grantBy(t, k, now, nil), now) }
	ok(t, c.Guard(c.bob.PublicKey()))
	ok(t, by(c.owner))
	ok(t, by(c.bob))
	refused(t, by(c.ann), "only the owner lets people in")
	ok(t, c.Guard(nil))
	ok(t, by(c.owner))
	refused(t, by(c.bob), "only the owner lets people in")
	c.Trust = restart(t, c.Trust, path)
	refused(t, by(c.bob), "only the owner lets people in")
	c.change(t, now, func(d *Draft) error { return nil }) // nothing that's sent changes it
	refused(t, by(c.bob), "only the owner lets people in")
}

// Codex, third design, 5: the device checks its own permission, and that it's for the Mac the person chose.
func TestADeviceChecksItsPermissionAndTheMac(t *testing.T) {
	c, mini := start(t), key(t)
	c.change(t, now, func(d *Draft) error { return d.AddMac(mini.PublicKey(), "Mini") })
	studio := must[Choice](t)(c.Choose("Studio"))
	if !same(studio.Key, c.mac.PublicKey()) || !studio.Confirmed {
		t.Fatal(studio)
	}
	clock := func() time.Time { return now }
	try := func(p *ssh.Certificate, dev ssh.Signer, mac Choice) error {
		x, err := c.Accompany(p, dev.PublicKey(), mac.Key, clock, time.Hour, func(error) {})
		if err == nil {
			x.Close()
		}
		return err
	}
	good := c.grantBy(t, c.ann, now, nil)
	ok(t, try(good, c.dev, studio))
	refused(t, try(good, c.dev, must[Choice](t)(c.Choose("Mini"))), "principal")
	refused(t, try(good, c.mine, studio), "for another device")
	refused(t, try(nil, c.dev, studio), "for another device")
	altered := c.grantBy(t, c.ann, now, nil)
	altered.ValidPrincipals = []string{MacName(mini.PublicKey())}
	refused(t, try(altered, c.dev, must[Choice](t)(c.Choose("Mini"))), "signature")
	refused(t, try(c.grantBy(t, key(t), now, nil), c.dev, studio), "isn't signed by")
	_, err := c.Choose("Laptop")
	refused(t, err, "0 Macs named Laptop")

	laptop := key(t).PublicKey() // not on the owner's list yet
	_, err = ChooseNew(laptop, "Laptop", Compare(mini.PublicKey()))
	refused(t, err, "codes are different")
	_, err = ChooseNew(nil, "Laptop", "")
	refused(t, err, "only Ed25519")
	if x := must[Choice](t)(ChooseNew(laptop, "Laptop", Compare(laptop))); x.Confirmed || !same(x.Key, laptop) {
		t.Fatal(x)
	}
}

func TestARemovedMacLetsNobodyInAndNobodyGoesThere(t *testing.T) {
	c := start(t)
	p := c.grantBy(t, c.owner, now, nil)
	ended := make(chan error, 2)
	clock := func() time.Time { return now }
	must[*Pass](t)(c.Admit(p, c.mac.PublicKey(), clock, time.Hour, func(err error) { ended <- err }))
	must[*Pass](t)(c.Accompany(p, c.dev.PublicKey(), c.mac.PublicKey(), clock, time.Hour, func(err error) { ended <- err }))
	c.change(t, now, func(d *Draft) error { return d.Remove(c.mac.PublicKey()) })
	for range 2 {
		refused(t, <-ended, "this Mac was removed") // both already, when change returned
	}
	refused(t, c.ask(p, now), "this Mac was removed")
}

func TestOnlyTheKindsOfKeyFleetMakes(t *testing.T) {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	s := must[ssh.Signer](t)(ssh.NewSignerFromSigner(k))
	ok(t, plainKey(s.PublicKey()))
	ok(t, plainKey(key(t).PublicKey()))
	refused(t, plainKey(nil), "only Ed25519")
	p384 := must[*ecdsa.PrivateKey](t)(ecdsa.GenerateKey(elliptic.P384(), rand.Reader))
	refused(t, plainKey(must[ssh.PublicKey](t)(ssh.NewPublicKey(&p384.PublicKey))), "only Ed25519")
}
