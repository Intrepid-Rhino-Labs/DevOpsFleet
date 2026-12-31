package permit

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	mrand "math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func (c *company) removalBy(t testing.TB, by ssh.Signer, k ssh.PublicKey) []byte {
	t.Helper()
	return must[[]byte](t)(c.SignRemoval(k, by, now))
}

func TestTheNewestListCounts(t *testing.T) {
	c := start(t)
	a := must[[]byte](t)(c.app.Renew(now))
	b := must[[]byte](t)(c.app.Change(now, func(d *Draft) error { return d.Remove(c.dev.PublicKey()) }))
	p := c.grantBy(t, c.ann, now, nil)
	for _, order := range [][][]byte{{a, b}, {b, a}, {b, a, b, a, c.first}} {
		m := c.joins(t)
		for _, l := range order {
			ok(t, m.Take(News{List: l}, now))
		}
		_, err := m.CheckPermission(p, c.mac.PublicKey(), now)
		refused(t, err, "that key was removed")
	}
	// Even after it has ended, an older one doesn't come back.
	m := c.joins(t)
	ok(t, m.Take(News{List: b}, now.Add(60*day)))
	ok(t, m.Take(News{List: a}, now))
	_, err := m.CheckPermission(p, c.mac.PublicKey(), now)
	refused(t, err, "that key was removed")
}

func TestNobodyGetsInWithoutACurrentList(t *testing.T) {
	c := start(t)
	fresh := c.joins(t)
	_, err := fresh.CheckPermission(c.grantBy(t, c.owner, now, nil), c.mac.PublicKey(), now)
	refused(t, err, "hasn't come yet")
	last := now.Add(MaxLife - Backdate)
	ok(t, c.ask(c.grantBy(t, c.ann, last.Add(-time.Hour), nil), last.Add(-time.Second)))
	refused(t, c.ask(c.grantBy(t, c.ann, last, nil), last), "the owner's list has ended")
	c.change(t, last, func(*Draft) error { return nil })
	ok(t, c.ask(c.grantBy(t, c.ann, last, nil), last))
}

// Codex, third design, 7: clocks that each are a few minutes wrong, in the worst way, don't stretch 30 days.
func TestThirtyDaysHoldsWithClocksThatDiffer(t *testing.T) {
	c := start(t)
	c.change(t, now.Add(maxDrift), func(*Draft) error { return nil }) // the owner's clock is ahead
	at := now.Add(30*day - maxDrift)                                  // the Mac's is behind
	refused(t, c.ask(c.grantBy(t, c.ann, at, nil), at), "the owner's list has ended")
}

func TestAListFromTheFutureWaits(t *testing.T) {
	c := start(t)
	ahead := must[[]byte](t)(c.app.Renew(now.Add(40 * day)))
	refused(t, c.Take(News{List: ahead}, now), "hasn't started")
	ok(t, c.ask(c.grantBy(t, c.ann, now, nil), now)) // and the good one is still there
	ok(t, c.Take(News{List: ahead}, now.Add(40*day)))
}

func TestAClockThatIsSetBackRevivesNothing(t *testing.T) {
	c, path := start(t), filepath.Join(t.TempDir(), "trust")
	ok(t, c.KeepIn(path))
	p := c.grantBy(t, c.ann, now, nil)
	ok(t, c.ask(p, now.Add(day-time.Second)))
	refused(t, c.ask(p, now.Add(day)), "the permission has ended")
	refused(t, c.ask(p, now.Add(day-time.Second)), "the permission has ended")
	c.Trust = restart(t, c.Trust, path)
	refused(t, c.ask(p, now.Add(day-time.Second)), "the permission has ended")
	refused(t, c.ask(c.grantBy(t, c.ann, now.Add(28*day), nil), now.Add(29*day)), "list has ended")
	refused(t, c.ask(c.grantBy(t, c.ann, now.Add(28*day), nil), now.Add(28*day)), "list has ended")
	// A permission that nobody signed can't move the time on.
	c = start(t)
	refused(t, c.ask(c.grantBy(t, key(t), now.Add(-2*day), nil), now), "isn't signed by")
	bad := c.grantBy(t, c.ann, now.Add(-2*day), nil)
	bad.KeyId = "x"
	refused(t, c.ask(bad, now), "signature")
	if c.floor != now.Add(-Backdate).Unix() {
		t.Fatal(c.floor)
	}
}

// Codex, third design, 12.
func TestTwoListsWithOneNumberLetNobodyIn(t *testing.T) {
	c := start(t)
	p := c.grantBy(t, c.owner, now, nil)
	forge := func(f func(*Draft)) []byte { // what two copies of the owner's key and data could make
		d := c.app.List()
		d.Number += 5
		f(d)
		return must[[]byte](t)(listKind.sealBody(marshal(d.body), c.owner))
	}
	a, b := forge(func(*Draft) {}), forge(func(d *Draft) { ok(t, d.Remove(c.dev.PublicKey())) })
	for _, order := range [][][]byte{{a, b}, {b, a}, {a, b, a, b}} {
		m, path := c.joins(t), filepath.Join(t.TempDir(), "trust")
		ok(t, m.KeepIn(path))
		for _, l := range order {
			ok(t, m.Take(News{List: l}, now))
		}
		for _, m := range []*Trust{m, must[*Trust](t)(Load(another(t, path)))} {
			_, err := m.CheckPermission(p, c.mac.PublicKey(), now)
			refused(t, err, "two different owner's lists")
		}
		ok(t, m.Take(News{List: must[[]byte](t)(c.app.Renew(now.Add(time.Minute)))}, now.Add(time.Minute)))
		_, err := m.CheckPermission(p, c.mac.PublicKey(), now.Add(time.Minute))
		ok(t, err)
	}
	// The same list signed again isn't another one.
	again := c.joins(t)
	for range 2 {
		ok(t, again.Take(News{List: must[[]byte](t)(c.app.Current())}, now.Add(time.Minute)))
	}
	if again.clash {
		t.Fatal("one list, signed twice, counts as two")
	}
}

func TestListsThatAreRefused(t *testing.T) {
	c, eve := start(t), key(t)
	base := c.app.List().body
	sign := func(by ssh.Signer, f func(*body)) []byte {
		b := base
		b.Number++
		f(&b)
		return must[[]byte](t)(listKind.sealBody(marshal(b), by))
	}
	eves := must[[]byte](t)(recordKind.seal(record{c.Company(), 1 << 60, keyText(eve.PublicKey())}, eve))
	other := start(t)
	n := func(k ssh.PublicKey) Named { return Named{keyText(k), "x"} }
	many := make([]string, MaxRemoved+spare+1)
	for i := range many {
		many[i] = fmt.Sprint(i)
	}
	for name, x := range map[string]struct {
		raw []byte
		why string
	}{
		"signed by an admin":           {sign(c.ann, func(*body) {}), "the owner didn't sign"},
		"a stranger with a record":     {sign(eve, func(b *body) { b.Record = eves }), "recovery key"},
		"another company's":            {must[[]byte](t)(other.app.Current()), "recovery key"},
		"a record that isn't one":      {sign(c.owner, func(b *body) { b.Record = []byte("x") }), "can't be read"},
		"longer than 29 days":          {sign(c.owner, func(b *body) { b.End++ }), "at most 29 days"},
		"ends before it starts":        {sign(c.owner, func(b *body) { b.End = b.Start }), "at most 29 days"},
		"starts before time":           {sign(c.owner, func(b *body) { b.Start, b.End = -5, 5 }), "at most 29 days"},
		"too many removed":             {sign(c.owner, func(b *body) { b.Removed = many }), "too much"},
		"the owner as an admin":        {sign(c.owner, func(b *body) { b.Admins = []Named{n(c.owner.PublicKey())} }), "one job"},
		"an admin who is a Mac":        {sign(c.owner, func(b *body) { b.Macs = []Named{n(c.ann.PublicKey())} }), "one job"},
		"a removed owner":              {sign(c.owner, func(b *body) { b.Removed = []string{fingerprint(c.owner.PublicKey())} }), "the owner needs a new one"},
		"a removed admin":              {sign(c.owner, func(b *body) { b.Removed = []string{fingerprint(c.ann.PublicKey())} }), "can't have a job"},
		"a fingerprint that isn't":     {sign(c.owner, func(b *body) { b.Removed = []string{"SHA256:x"} }), "fingerprint"},
		"a kept one that isn't":        {sign(c.owner, func(b *body) { b.Kept = []string{"x"} }), "fingerprint"},
		"a key that isn't":             {sign(c.owner, func(b *body) { b.Macs = []Named{{"x", "x"}} }), "a key can't be read"},
		"a name with a newline":        {sign(c.owner, func(b *body) { b.Macs = []Named{{keyText(eve.PublicKey()), "a\n"}} }), "name"},
		"the same twice":               {sign(c.owner, func(b *body) { b.Kept = append(slices.Clone(b.Kept), b.Kept...) }), "each once"},
		"no admins said":               {sign(c.owner, func(b *body) { b.Admins = nil }), "each once"},
		"junk":                         {[]byte("junk"), "can't be read"},
		"more than is read":            {bytes.Repeat([]byte("x"), listKind.max+1), "too long"},
		"a removal in place of a list": {c.removalBy(t, c.owner, eve.PublicKey()), "signature is wrong"},
	} {
		t.Run(name, func(t *testing.T) { refused(t, c.Take(News{List: x.raw}, now), x.why) })
	}
	ok(t, c.ask(c.grantBy(t, c.ann, now, nil), now))
	ok(t, c.Take(News{List: sign(c.owner, func(*body) {})}, now))
}

// Repeated, misspelled or extra parts make a message invalid, inside and outside of what is signed.
func TestAMessageIsReadInOneWayOnly(t *testing.T) {
	c := start(t)
	good := must[[]byte](t)(c.app.Renew(now))
	var s signed
	ok(t, json.Unmarshal(good, &s))
	resign := func(b string) []byte { return must[[]byte](t)(listKind.sealBody([]byte(b), c.owner)) }
	for name, raw := range map[string][]byte{
		"after it":          append(slices.Clone(good), ' '),
		"a repeated part":   []byte(strings.Replace(string(good), `{"body"`, `{"key":"x","body"`, 1)),
		"another part":      []byte(strings.Replace(string(good), `{"body"`, `{"x":1,"body"`, 1)),
		"in capitals":       []byte(strings.Replace(string(good), `"key"`, `"KEY"`, 1)),
		"repeated inside":   resign(strings.Replace(string(s.Body), `{"record"`, `{"number":1,"record"`, 1)),
		"after it, inside":  resign(string(s.Body) + "{}"),
		"in capitals, too":  resign(strings.Replace(string(s.Body), `"admins"`, `"Admins"`, 1)),
		"another one there": resign(strings.Replace(string(s.Body), `{"record"`, `{"x":1,"record"`, 1)),
	} {
		if err := c.Take(News{List: raw}, now); err == nil {
			t.Errorf("read one with %s", name)
		}
	}
	ok(t, c.Take(News{List: good}, now))
}

func TestAnAdminsRemoval(t *testing.T) {
	c, phone := start(t), key(t)
	p := c.grantBy(t, c.bob, now, nil)
	ended := make(chan error, 1)
	pass := must[*Pass](t)(c.Admit(p, c.mac.PublicKey(), func() time.Time { return now }, time.Hour, func(err error) { ended <- err }))
	if !pass.Live() {
		t.Fatal("it isn't live")
	}
	r := c.removalBy(t, c.ann, c.dev.PublicKey())
	ok(t, c.Take(News{Removals: [][]byte{r, r}}, now))
	refused(t, <-ended, "an admin removed that device")
	if pass.Live() {
		t.Fatal("still live")
	}
	refused(t, pass.Start(func(*Permission) error { t.Error("started"); return nil }), "has ended")
	refused(t, c.ask(p, now), "an admin removed that device")
	// The owner can keep a device, and then no admin's word counts against it.
	c.change(t, now, func(d *Draft) error { return d.Keep(c.dev.PublicKey()) })
	if x := must[*Permission](t)(c.CheckPermission(p, c.mac.PublicKey(), now)); !x.Kept {
		t.Fatal("it isn't kept")
	}
	// A former admin's removals stop counting.
	ok(t, c.Take(News{Removals: [][]byte{c.removalBy(t, c.ann, phone.PublicKey())}}, now))
	forPhone := c.grantBy(t, c.bob, now, func(p *ssh.Certificate) { p.Key = phone.PublicKey() })
	refused(t, c.ask(forPhone, now), "an admin removed")
	c.change(t, now, func(d *Draft) error { return d.Remove(c.ann.PublicKey()) })
	ok(t, c.ask(forPhone, now))
	refused(t, c.Take(News{Removals: [][]byte{c.removalBy(t, c.ann, phone.PublicKey())}}, now), "signed by one of the admins")
	refused(t, c.ask(c.grantBy(t, c.ann, now, nil), now), "isn't signed by")
}

func TestRemovalsThatAreRefused(t *testing.T) {
	c, eve, other := start(t), key(t), start(t)
	take := func(raw []byte) error { return c.Take(News{Removals: [][]byte{raw}}, now) }
	refused(t, take(c.removalBy(t, eve, c.dev.PublicKey())), "signed by one of the admins")
	refused(t, take(c.removalBy(t, c.owner, c.dev.PublicKey())), "signed by one of the admins") // the owner's go on the list
	refused(t, take(other.removalBy(t, c.ann, c.dev.PublicKey())), "another company's")
	refused(t, take(must[[]byte](t)(removalKind.seal(removal{c.Company(), "x", 0}, c.ann))), "fingerprint")
	refused(t, take(must[[]byte](t)(removalKind.seal(removal{c.Company(), strings.Repeat("x", 5000), 0}, c.ann))), "too long")
	_, err := c.SignRemoval(nil, c.ann, now)
	refused(t, err, "only Ed25519")
	ok(t, c.ask(c.grantBy(t, c.bob, now, nil), now))
}

// Codex, third design, 10: when one admin sends more than there is room for, every Mac keeps the same ones.
func TestOneAdminsRemovalsHaveALimit(t *testing.T) {
	c := start(t)
	const extra = 40
	raws := make([][]byte, MaxWaiting+extra)
	for i := range raws {
		b := make([]byte, 32)
		b[0], b[1] = byte(i), byte(i>>8)
		k := "SHA256:" + strings.TrimRight(b64std(b), "=")
		raws[i] = must[[]byte](t)(removalKind.seal(removal{c.Company(), k, 0}, c.ann))
	}
	var first []string
	for i := range 4 {
		m := c.joins(t)
		ok(t, m.Take(News{List: must[[]byte](t)(c.app.Current())}, now))
		mrand.New(mrand.NewPCG(uint64(i), 1)).Shuffle(len(raws), func(a, b int) { raws[a], raws[b] = raws[b], raws[a] })
		m.Take(News{Removals: raws}, now)
		refused(t, m.Take(News{Removals: raws}, now), "more removals than there is room for") // those it left out
		r := m.receipt()
		if len(r.Waiting) != MaxWaiting || !r.More {
			t.Fatal(len(r.Waiting), r.More)
		}
		if first == nil {
			first = r.Waiting
		}
		if !slices.Equal(first, r.Waiting) {
			t.Fatal("two Macs kept different ones")
		}
		ok(t, m.Take(News{Removals: [][]byte{c.removalBy(t, c.bob, c.dev.PublicKey())}}, now)) // another admin has room of their own
		_, err := m.CheckPermission(c.grantBy(t, c.ann, now, nil), c.mac.PublicKey(), now)
		refused(t, err, "an admin removed")
	}
}

func TestWhatIsKnownSurvivesARestart(t *testing.T) {
	c, path, phone := start(t), filepath.Join(t.TempDir(), "trust"), key(t)
	ok(t, c.KeepIn(path))
	refused(t, c.joins(t).KeepIn(path), "already open")
	_, err := Load(path)
	refused(t, err, "already open")
	c.change(t, now, func(d *Draft) error { return d.Remove(phone.PublicKey()) })
	ok(t, c.Take(News{Removals: [][]byte{c.removalBy(t, c.ann, c.dev.PublicKey())}}, now))
	again := restart(t, c.Trust, path)
	if a, b := marshal(again.receipt()), marshal(c.receipt()); !bytes.Equal(a, b) {
		t.Fatalf("%s\n%s", a, b)
	}
	ok(t, again.Close())
	ok(t, again.Close())
	refused(t, again.Take(News{}, now), "it was closed")
	refused(t, c.joins(t).KeepIn(path), "already there")
	good := must[[]byte](t)(os.ReadFile(path))
	var k kept
	ok(t, json.Unmarshal(must[[]byte](t)(read(path)), &k))
	other := start(t)
	for _, x := range map[string]struct {
		change func(*kept)
		why    string
	}{
		"no company":              {func(k *kept) { k.Company = "" }, "incomplete"},
		"another record":          {func(k *kept) { k.Record = other.app.Record() }, "recovery key"},
		"another list":            {func(k *kept) { k.List = must[[]byte](t)(other.app.Current()) }, "recovery key"},
		"a list without a record": {func(k *kept) { k.Record = nil }, "another owner"},
		"a changed removal":       {func(k *kept) { k.Removals = [][]byte{[]byte("x")} }, "can't be read"},
	} {
		bad := k
		x.change(&bad)
		ok(t, write(path, marshal(bad)))
		_, err := Load(path)
		refused(t, err, x.why)
	}
	ok(t, os.WriteFile(path, good[:len(good)/2], 0o600))
	_, err = Load(path)
	refused(t, err, "can't be read")
	_, err = Load(path + "x")
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
}

func TestRecordsThatAreRefused(t *testing.T) {
	c := start(t)
	recovery := must[ssh.Signer](t)(readPaper(c.paper))
	for why, k := range map[string]string{"a key can't be read": "x", "can't be the owner's": keyText(recovery.PublicKey())} {
		refused(t, c.Take(News{Record: must[[]byte](t)(recordKind.seal(record{c.Company(), 1 << 50, k}, recovery))}, now), why)
	}
	refused(t, c.Take(News{Record: []byte("{")}, now), "can't be read")
	ok(t, c.ask(c.grantBy(t, c.ann, now, nil), now))
	if write(t.TempDir(), nil) == nil {
		t.Fatal("wrote a file where there's a folder")
	}
}

// A Mac that can't save lets nobody in, says nothing to the admins, and goes on once it can.
func TestAMacThatCantSaveLetsNobodyIn(t *testing.T) {
	c, dir := start(t), filepath.Join(t.TempDir(), "d")
	ok(t, os.Mkdir(dir, 0o700))
	path := filepath.Join(dir, "trust")
	ok(t, c.KeepIn(path))
	p := c.grantBy(t, c.ann, now, nil)
	ended := make(chan error, 1)
	must[*Pass](t)(c.Admit(p, c.mac.PublicKey(), func() time.Time { return now }, time.Hour, func(err error) { ended <- err }))
	ok(t, os.Chmod(dir, 0o500))
	defer os.Chmod(dir, 0o700)
	refused(t, c.Take(News{Removals: [][]byte{c.removalBy(t, c.ann, c.mine.PublicKey())}}, now), "not saved")
	refused(t, <-ended, "can't be saved")
	refused(t, c.ask(p, now), "can't be saved")
	if _, err := c.Receipt(c.mac, nil, now); err == nil {
		t.Fatal("it confirmed what it hadn't saved")
	}
	// Restarted now, it has forgotten, and still lets nobody in before it can save.
	copied := another(t, path)
	ok(t, os.WriteFile(copied+".lock", nil, 0o600))
	ok(t, os.Chmod(filepath.Dir(copied), 0o500))
	defer os.Chmod(filepath.Dir(copied), 0o700)
	again := must[*Trust](t)(Load(copied))
	_, err := again.CheckPermission(p, c.mac.PublicKey(), now)
	refused(t, err, "can't be saved")
	ok(t, os.Chmod(dir, 0o700))
	ok(t, c.ask(p, now))
	if r := must[*Trust](t)(Load(another(t, path))).receipt(); len(r.Waiting) != 1 {
		t.Fatal("it wasn't saved after all")
	}
	refused(t, c.joins(t).KeepIn(filepath.Join(dir, "no", "trust")), "no such file")
}

func TestARunningConnectionEndsWithItsDates(t *testing.T) {
	c := start(t)
	ended := make(chan error, 1)
	soon := must[*ssh.Certificate](t)(Grant(c.ann, c.Company(), c.dev.PublicKey(), c.mac.PublicKey(), "ada", []Use{Terminal}, now, now.Add(2*time.Second)))
	// The clock stands still, and the connection ends all the same.
	p := must[*Pass](t)(c.Admit(soon, c.mac.PublicKey(), func() time.Time { return now }, 20*time.Millisecond, func(err error) { ended <- err }))
	from := time.Now()
	refused(t, <-ended, "has ended")
	if took := time.Since(from); took < 500*time.Millisecond || took > 4*time.Second || p.Live() {
		t.Fatal(took)
	}
}

// A hostile relay with real signatures. It has every message there ever was and delivers what it likes, the Mac fails to
// save and restarts, the removed admin signs what they like, and the others never hear of it and keep renewing.
func TestNobodyTheOwnerRemovedGetsInAfterThirtyDays(t *testing.T) {
	runs := 150
	if testing.Short() {
		runs = 10
	}
	defer func(was func(*os.File) error) { flush = was }(flush)
	flush = func(*os.File) error { return nil }
	still := 0 // that they did get in before, or the test shows nothing
	for seed := range runs {
		r := mrand.New(mrand.NewPCG(uint64(seed), 7))
		c, eve, dir := start(t), key(t), filepath.Join(t.TempDir(), "d")
		ok(t, os.Mkdir(dir, 0o700))
		path := filepath.Join(dir, "trust")
		ok(t, c.Trust.KeepIn(path))
		gone := now.Add(time.Duration(1+r.IntN(20)) * day)
		sent := []News{{List: must[[]byte](t)(c.app.Change(now, func(d *Draft) error { return d.AddAdmin(eve.PublicKey(), "Eve") }))}}
		for at := now; at.Before(gone.Add(45 * day)); at = at.Add(day) {
			if at.Equal(gone) {
				sent = append(sent, News{List: must[[]byte](t)(c.app.Change(at, func(d *Draft) error {
					return errors.Join(d.Remove(eve.PublicKey()), d.Remove(c.dev.PublicKey()))
				}))})
			} else if r.IntN(3) > 0 {
				if raw, err := c.app.Change(at, func(*Draft) error { return nil }); err == nil {
					sent = append(sent, News{List: raw})
				}
			}
			if r.IntN(4) == 0 {
				sent = append(sent, News{Removals: [][]byte{c.removalBy(t, eve, c.mine.PublicKey())}})
			}
			if r.IntN(10) == 0 {
				os.Chmod(dir, 0o500)
			}
			for range r.IntN(4) {
				c.Take(sent[r.IntN(len(sent))], at)
			}
			if r.IntN(5) == 0 {
				c.Trust = restart(t, c.Trust, path)
			}
			os.Chmod(dir, 0o700)
			for who, p := range map[string]*ssh.Certificate{
				"by the removed admin":        c.grantBy(t, eve, at, func(p *ssh.Certificate) { p.Key = c.mine.PublicKey() }),
				"the removed device":          c.grantBy(t, c.ann, at, nil),
				"the removed admin's own key": c.grantBy(t, c.ann, at, func(p *ssh.Certificate) { p.Key = eve.PublicKey() }),
			} {
				if c.ask(p, at) == nil {
					if !at.Before(gone.Add(30 * day)) {
						t.Fatalf("seed %d: %s got in %v after the owner's change", seed, who, at.Sub(gone))
					}
					if at.After(gone) {
						still++
					}
				}
			}
		}
	}
	if still == 0 {
		t.Fatal("the relay never hid the change, so this tests nothing")
	}
}

func b64std(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// restart is what a Mac's restart does to what it knows.
func restart(t *testing.T, old *Trust, path string) *Trust {
	t.Helper()
	ok(t, old.Close())
	return must[*Trust](t)(Load(path))
}

// another copies the file, to look at while the first is in use.
func another(t *testing.T, path string) string {
	t.Helper()
	to := filepath.Join(t.TempDir(), "trust")
	ok(t, os.WriteFile(to, must[[]byte](t)(os.ReadFile(path)), 0o600))
	return to
}
