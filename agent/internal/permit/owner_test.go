package permit

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestTheRecoveryKeyOnPaper(t *testing.T) {
	s := must[*Setup](t)(NewCompany())
	k := must[ssh.Signer](t)(readPaper(strings.ToLower(strings.ReplaceAll(s.Paper, "-", " "))))
	if !same(k.PublicKey(), s.recovery.PublicKey()) {
		t.Fatal("another key")
	}
	for i, r := range s.Paper {
		other := byte('A')
		if r == '-' {
			continue
		}
		if r == 'A' {
			other = 'B'
		}
		if _, err := readPaper(s.Paper[:i] + string(other) + s.Paper[i+1:]); err == nil {
			t.Fatal("a typing mistake wasn't noticed at", i)
		}
	}
	_, err := readPaper(s.Paper[:20])
	refused(t, err, "isn't a whole")
	if g := strings.Split(s.Paper, "-"); len(g) != 7 || len(g[6]) != 8 {
		t.Fatal("the last group is too short to show that it was printed: ", s.Paper)
	}
	path := filepath.Join(t.TempDir(), "owner")
	_, _, err = s.Finish("x", key(t), key(t).PublicKey(), path, now)
	refused(t, err, "isn't the end")
	last := s.Paper[strings.LastIndex(s.Paper, "-")+1:]
	owner := key(t)
	_, _, err = s.Finish(last, owner, owner.PublicKey(), path, now) // the owner's key can't be their device's too
	refused(t, err, "only a device")
	bad := must[ssh.Signer](t)(ssh.NewSignerFromKey(must[*rsa.PrivateKey](t)(rsa.GenerateKey(rand.Reader, 2048))))
	_, _, err = s.Finish(last, bad, key(t).PublicKey(), path, now)
	refused(t, err, "only Ed25519 and P-256")
	o, _, err := s.Finish(last, owner, key(t).PublicKey(), path, now) // and that leaves nothing in the way
	ok(t, err)
	defer o.Close()
	if s.Paper != "" || s.recovery != nil {
		t.Fatal("the recovery key is still in memory")
	}
}

// The owner's own devices are kept from the start.
func TestAnAdminCantRemoveTheOwnersDevice(t *testing.T) {
	c := start(t)
	p := must[*ssh.Certificate](t)(Grant(c.owner, c.Company(), c.mine.PublicKey(), c.mac.PublicKey(), "me", []Use{Terminal}, now, now.Add(day)))
	r := c.removalBy(t, c.ann, c.mine.PublicKey())
	ok(t, c.Take(News{Removals: [][]byte{r}}, now))
	ok(t, c.ask(p, now))
	_, err := c.app.Change(now, func(d *Draft) error { return d.ApproveRemoval(r) })
	refused(t, err, "keeps that device")
	c.change(t, now, func(d *Draft) error { return d.Remove(c.mine.PublicKey()) }) // the owner can
	refused(t, c.ask(p, now), "was removed")
}

// Codex, third design, 8: nothing that an admin sends gets on the list before the owner approves it.
func TestTheOwnerApprovesWhatAdminsSend(t *testing.T) {
	c, eve := start(t), key(t)
	r := c.removalBy(t, c.ann, c.dev.PublicKey())
	ok(t, c.Take(News{Removals: [][]byte{r}}, now))
	c.change(t, now, func(*Draft) error { return nil }) // the daily renewal
	if d := c.app.List(); len(d.Removed) != 0 {
		t.Fatal(d.Removed)
	}
	refused(t, c.ask(c.grantBy(t, c.bob, now, nil), now), "an admin removed") // it counts by itself all the while
	c.change(t, now, func(d *Draft) error { return d.ApproveRemoval(r) })
	refused(t, c.ask(c.grantBy(t, c.bob, now, nil), now), "that key was removed")
	if len(c.waiting) != 0 {
		t.Fatal("it's still kept apart")
	}
	c.change(t, now, func(d *Draft) error { return d.ApproveRemoval(r) }) // twice is once
	bad := func(f func(*Draft) error, why string) {
		t.Helper()
		_, err := c.app.Change(now, f)
		refused(t, err, why)
	}
	removes := func(by ssh.Signer, k ssh.PublicKey) func(*Draft) error {
		raw := c.removalBy(t, by, k)
		return func(d *Draft) error { return d.ApproveRemoval(raw) }
	}
	bad(removes(eve, eve.PublicKey()), "one of the admins")
	for _, k := range []ssh.Signer{c.owner, c.bob, c.mac} {
		bad(removes(c.ann, k.PublicKey()), "only devices")
	}
	bad(func(d *Draft) error { return d.ApproveRemoval([]byte("x")) }, "can't be read")
	mac := func(by ssh.Signer, company string, k string) func(*Draft) error {
		raw := must[[]byte](t)(newMacKind.seal(newMac{company, Named{k, "Mini"}}, by))
		return func(d *Draft) error { return d.ApproveMac(raw) }
	}
	k := keyText(eve.PublicKey())
	bad(mac(eve, c.Company(), k), "signed by the owner or an admin")
	bad(mac(c.ann, "x", k), "another company's")
	bad(mac(c.ann, c.Company(), "x"), "can't be read")
	bad(func(d *Draft) error { return d.ApproveMac([]byte("x")) }, "can't be read")
	c.change(t, now, mac(c.owner, c.Company(), k))
	_, err := c.SignNewMac(nil, "x", c.ann)
	refused(t, err, "only Ed25519")
	_, err = c.SignNewMac(eve.PublicKey(), "", c.ann)
	refused(t, err, "name")
}

// Codex, third design, 16.
func TestARemovedKeyNeverComesBack(t *testing.T) {
	c := start(t)
	c.change(t, now, func(d *Draft) error { return errors.Join(d.Remove(c.ann.PublicKey()), d.Remove(c.mac.PublicKey())) })
	for _, f := range []func(*Draft) error{
		func(d *Draft) error { return d.AddAdmin(c.ann.PublicKey(), "Ann") },
		func(d *Draft) error { return d.AddMac(c.ann.PublicKey(), "Mini") },
		func(d *Draft) error { return d.AddMac(c.mac.PublicKey(), "Studio") },
	} {
		_, err := c.app.Change(now, f)
		refused(t, err, "it needs a new one")
	}
	c.change(t, now, func(d *Draft) error { return d.AddAdmin(key(t).PublicKey(), "Ann") })
}

func TestChangesTheOwnersAppRefuses(t *testing.T) {
	c, x := start(t), key(t).PublicKey()
	recovery := must[ssh.Signer](t)(readPaper(c.paper)).PublicKey()
	for why, f := range map[string]func(*Draft) error{
		"on the list already":         func(d *Draft) error { return d.AddAdmin(c.ann.PublicKey(), "Ann") },
		"a Mac named Studio already":  func(d *Draft) error { return d.AddMac(x, "Studio") },
		"that one is a device's":      func(d *Draft) error { return d.AddAdmin(c.mine.PublicKey(), "Me") },
		"each key has one job":        func(d *Draft) error { return d.AddMac(c.ann.PublicKey(), "Mini") },
		"key has one job":             func(d *Draft) error { return d.AddAdmin(recovery, "R") },
		"only the recovery key":       func(d *Draft) error { return d.Remove(c.owner.PublicKey()) },
		"only a device is kept":       func(d *Draft) error { return d.Keep(c.mac.PublicKey()) },
		"short printable":             func(d *Draft) error { return d.AddMac(x, "\n") },
		"only Ed25519 and P-256 keys": func(d *Draft) error { return d.Keep(nil) },
		"only Ed25519 and P-256":      func(d *Draft) error { return d.Remove(nil) },
		"only Ed25519":                func(d *Draft) error { return d.AddAdmin(nil, "x") },
	} {
		before := marshal(c.app.List().body)
		_, err := c.app.Change(now, f)
		refused(t, err, why)
		if !bytes.Equal(before, marshal(c.app.List().body)) {
			t.Fatal("something changed all the same")
		}
	}
}

// Codex, third design, 2: a change is saved before it's signed, so no list goes out that the app could forget.
func TestTheOwnersAppAfterACrash(t *testing.T) {
	c := start(t)
	c.app.key = no{c.owner} // it stops after saving, before signing
	_, err := c.app.Change(now, func(d *Draft) error { return d.Remove(c.dev.PublicKey()) })
	refused(t, err, "no")
	_, err = OpenOwner(c.path, c.owner, News{}, now)
	refused(t, err, "already open")
	ok(t, c.app.Close())
	c.app = must[*Owner](t)(OpenOwner(c.path, c.owner, c.News(), now))
	ok(t, c.Take(News{List: must[[]byte](t)(c.app.Current())}, now))
	refused(t, c.ask(c.grantBy(t, c.ann, now, nil), now), "that key was removed")
	// Every list has a higher number, even if the clock stands still or goes back.
	_, n := c.Known()
	for _, at := range []time.Time{now, now.Add(-time.Hour), now.Add(time.Hour)} {
		raw := must[[]byte](t)(c.app.Renew(at))
		l := must[*ownersList](t)(readList(raw, c.Company()))
		if l.Number <= n {
			t.Fatal(l.Number, n)
		}
		n = l.Number
	}
	if n < uint64(now.Add(time.Hour).Unix()) {
		t.Fatal("the number is below the time")
	}
	// If it can't be saved, nothing is signed.
	ok(t, os.Chmod(filepath.Dir(c.path), 0o500))
	defer os.Chmod(filepath.Dir(c.path), 0o700)
	if raw, err := c.app.Renew(now); err == nil || raw != nil {
		t.Fatal("signed what wasn't saved")
	}
}

func TestAnOldCopyOfTheOwnersAppAsksFirst(t *testing.T) {
	c := start(t)
	old := must[[]byte](t)(os.ReadFile(c.path))
	newest := News{List: c.change(t, now, func(d *Draft) error { return d.Remove(c.dev.PublicKey()) })}
	reopen := func(file []byte, n News, at time.Time) *Owner {
		t.Helper()
		c.app.Close()
		ok(t, os.WriteFile(c.path, file, 0o600))
		c.app = must[*Owner](t)(OpenOwner(c.path, c.owner, n, at))
		return c.app
	}
	o := reopen(old, newest, now)
	_, err := o.Renew(now)
	refused(t, err, "an old copy of the list")
	_, err = o.Current()
	refused(t, err, "an old copy of the list")
	if len(o.List().Removed) != 1 {
		t.Fatal("it doesn't show the newest")
	}
	o = reopen(must[[]byte](t)(os.ReadFile(c.path)), News{}, now) // closing and opening it doesn't get around that
	if o.Doubt() == "" {
		t.Fatal("forgotten")
	}
	must[[]byte](t)(o.Reviewed(now, func(*Draft) error { return nil }))
	must[[]byte](t)(o.Renew(now))
	// With nobody to say what's newest, its age tells.
	if o = reopen(old, News{}, now.Add(6*day)); o.Doubt() != "" {
		t.Fatal(o.Doubt())
	}
	if o = reopen(old, News{}, now.Add(8*day)); !strings.Contains(o.Doubt(), "for a week") {
		t.Fatal(o.Doubt())
	}
	// Two copies that signed different lists with one number.
	d := c.app.List()
	ok(t, d.Remove(key(t).PublicKey()))
	if o = reopen(old, News{List: must[[]byte](t)(listKind.sealBody(marshal(d.body), c.owner))}, now); !strings.Contains(o.Doubt(), "another copy") {
		t.Fatal(o.Doubt())
	}
	c.app.Close()
	var s ownerState
	ok(t, json.Unmarshal(must[[]byte](t)(read(c.path)), &s))
	s.Record = []byte("x")
	ok(t, write(c.path, marshal(s)))
	_, err = OpenOwner(c.path, c.owner, News{}, now)
	refused(t, err, "can't be read")
	// If a doubt can't be saved, it could be forgotten.
	ok(t, os.WriteFile(c.path, old, 0o600))
	ok(t, os.Chmod(filepath.Dir(c.path), 0o500))
	_, err = OpenOwner(c.path, c.owner, newest, now)
	ok(t, os.Chmod(filepath.Dir(c.path), 0o700))
	refused(t, err, "permission denied")
	_, err = OpenOwner(c.path, c.ann, News{}, now)
	refused(t, err, "isn't this owner's key")
	ok(t, os.WriteFile(c.path, old[:50], 0o600))
	_, err = OpenOwner(c.path, c.owner, News{}, now)
	refused(t, err, "can't be read")
	_, err = OpenOwner(c.path+"x", c.owner, News{}, now)
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
}

func TestAWrongClockSignsNothing(t *testing.T) {
	c := start(t)
	var others []time.Time
	c.app.Clocks = func() []time.Time { return others }
	_, err := c.app.Renew(now)
	refused(t, err, "no other clock")
	others = []time.Time{now.Add(-day), now.Add(maxDrift), now.Add(day)} // one that lies doesn't decide
	must[[]byte](t)(c.app.Renew(now))
	for _, by := range []time.Duration{maxDrift + time.Second, -maxDrift - time.Second} {
		others = []time.Time{now.Add(by)}
		_, err = c.app.Renew(now)
		refused(t, err, "clock is wrong")
	}
}

// The owner's Mac is stolen. The recovery key names a new owner, and the thief's lists stop counting at once.
func TestRecovery(t *testing.T) {
	c, next, path := start(t), key(t), filepath.Join(t.TempDir(), "new")
	thief := c.change(t, now, func(d *Draft) error { return d.AddAdmin(key(t).PublicKey(), "Eve") })
	p := c.grantBy(t, c.owner, now, nil)
	ok(t, c.ask(p, now))
	for why, k := range map[string]ssh.Signer{"needs a new one": c.owner, "one job": c.ann, "can't be the owner's": must[ssh.Signer](t)(readPaper(c.paper))} {
		_, err := Recover(c.paper, k, c.News(), path, now)
		refused(t, err, why)
	}
	_, err := Recover("x", next, c.News(), path, now)
	refused(t, err, "isn't a whole")
	// Nothing leaves that isn't saved, and no second copy may be at work.
	ok(t, os.Mkdir(path+".lock", 0o700))
	_, err = Recover(c.paper, next, c.News(), path, now)
	refused(t, err, "is a directory")
	ok(t, os.Remove(path+".lock"))
	ok(t, os.WriteFile(path+".lock", nil, 0o600))
	ok(t, os.Chmod(filepath.Dir(path), 0o500))
	_, err = Recover(c.paper, next, c.News(), path, now)
	ok(t, os.Chmod(filepath.Dir(path), 0o700))
	refused(t, err, "permission denied")
	// This computer's clock is behind, and the record's number goes up all the same.
	for _, n := range []News{{Record: c.app.Record()}, {List: thief}} {
		early := must[*Owner](t)(Recover(c.paper, next, n, filepath.Join(t.TempDir(), "o"), now.Add(-day)))
		if r := must[*ownerRecord](t)(readRecord(early.Record(), c.Company())); r.compare(c.Trust.owner) <= 0 {
			t.Fatal("the new owner doesn't count")
		}
		early.Close()
	}
	o := must[*Owner](t)(Recover(c.paper, next, c.News(), path, now))
	defer func() { o.Close() }()
	_, err = Recover(c.paper, next, c.News(), path, now)
	refused(t, err, "already open")
	// Interrupted here, it goes on with the same record.
	rec := o.Record()
	ok(t, o.Close())
	_, err = Recover(c.paper, next, c.News(), path, now)
	refused(t, err, "already there")
	o = must[*Owner](t)(OpenOwner(path, next, c.News(), now))
	if !bytes.Equal(rec, o.Record()) {
		t.Fatal("another record")
	}
	_, err = o.Renew(now)
	refused(t, err, "may be a thief's")
	ok(t, c.Take(News{Record: rec}, now)) // before there's a list
	refused(t, c.ask(p, now), "hasn't come yet")
	ok(t, c.Take(News{List: thief}, now))
	refused(t, c.ask(p, now), "hasn't come yet")
	raw := must[[]byte](t)(o.Reviewed(now, func(d *Draft) error {
		for _, a := range d.Admins {
			if a.Name == "Eve" {
				return d.Remove(a.Public())
			}
		}
		return errors.New("Eve isn't shown")
	}))
	ok(t, c.Take(News{List: raw}, now))
	refused(t, c.ask(p, now), "isn't signed by")
	refused(t, c.ask(c.grantBy(t, c.ann, now, func(p *ssh.Certificate) { p.Key = c.owner.PublicKey() }), now), "was removed")
	ok(t, c.ask(c.grantBy(t, next, now, nil), now))
	ok(t, c.ask(c.grantBy(t, c.ann, now, nil), now)) // the admins go on
	c.app.Close()
	for _, n := range []News{{Record: rec}, {List: raw}} {
		_, err = OpenOwner(c.path, c.owner, n, now)
		refused(t, err, "has named another owner")
	}
}

// Codex, third design, 11: the recovery key is used twice at once. Every Mac settles on the same owner.
func TestTheRecoveryKeyUsedTwice(t *testing.T) {
	c := start(t)
	var recs, lists [2][]byte
	for i := range recs {
		o := must[*Owner](t)(Recover(c.paper, key(t), c.News(), filepath.Join(t.TempDir(), "o"), now.Add(time.Hour)))
		defer o.Close()
		recs[i] = o.Record()
		lists[i] = must[[]byte](t)(o.Reviewed(now.Add(time.Duration(1+i)*time.Hour), func(*Draft) error { return nil }))
	}
	at := now.Add(3 * time.Hour)
	var want []string
	for _, order := range [][]News{{{Record: recs[0]}, {Record: recs[1]}, {List: lists[0]}, {List: lists[1]}}, {{List: lists[1]}, {List: lists[0]}, {Record: recs[1]}},
		{{List: lists[0]}, {List: lists[1]}}, {{Record: recs[1]}, {List: lists[1]}, {Record: recs[0]}, {List: lists[0]}}} {
		m := c.joins(t)
		for _, n := range order {
			ok(t, m.Take(n, at))
		}
		if got := m.receipt().Hashes; want == nil {
			want = got
		} else if got[0] != want[0] || got[1] != want[1] {
			t.Fatal("two Macs have different owners")
		}
	}
}
