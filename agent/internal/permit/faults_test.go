package permit

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestAStartThatCouldntBeSavedCanBeTriedAgain(t *testing.T) {
	s := must[*Setup](t)(NewCompany())
	owner, path := key(t), filepath.Join(t.TempDir(), "owner")
	finish := func() (*Owner, []byte, error) {
		return s.Finish(s.Paper[strings.LastIndex(s.Paper, "-")+1:], owner, key(t).PublicKey(), path, now)
	}
	saves, original := 0, flush
	flush = func(f *os.File) error {
		if strings.HasPrefix(filepath.Base(f.Name()), ".saving.") {
			if saves++; saves == 2 {
				return errors.New("the disk is full")
			}
		}
		return original(f)
	}
	_, _, err := finish()
	flush = original
	refused(t, err, "the disk is full")
	o, _, err := finish()
	ok(t, err)
	ok(t, o.Close())
	ok(t, o.Close())
	_, err = o.Current()
	refused(t, err, "was closed")
}

func TestAMacThatCantStartItsFile(t *testing.T) {
	c, dir := start(t), t.TempDir()
	path, p := filepath.Join(dir, "trust"), c.grantBy(t, c.ann, now, nil)
	ended := make(chan error, 1)
	must[*Pass](t)(c.Admit(p, c.mac.PublicKey(), func() time.Time { return now }, time.Hour, func(err error) { ended <- err }))
	ok(t, os.WriteFile(path+".lock", nil, 0o600))
	ok(t, os.Chmod(dir, 0o500))
	defer os.Chmod(dir, 0o700)
	refused(t, c.KeepIn(path), "not saved")
	select {
	case <-ended:
	default:
		t.Fatal("a connection goes on, though nothing can be saved")
	}
	if c.ask(p, now) == nil {
		t.Fatal("it lets people in from memory")
	}
	ok(t, os.Chmod(dir, 0o700))
	ok(t, c.KeepIn(path))
	ok(t, c.ask(p, now))
	refused(t, c.KeepIn(path+"2"), "already") // and that changes nothing
	ok(t, c.ask(p, now))
}

// A clock that jumps ahead ends what is open, and does no harm once it's right again.
func TestAClockThatJumpsAheadDoesNoLastingHarm(t *testing.T) {
	c := start(t)
	var clock atomic.Int64
	clock.Store(now.Unix())
	p := must[*Pass](t)(c.Admit(c.grantBy(t, c.ann, now, nil), c.mac.PublicKey(), func() time.Time { return time.Unix(clock.Load(), 0) }, time.Hour, func(error) {}))
	clock.Store(now.Add(3650 * day).Unix())
	if p.Live() {
		t.Fatal("it's still open")
	}
	clock.Store(now.Unix())
	refused(t, p.Start(func(*Permission) error { return nil }), "has ended")
	later := now.Add(2 * day)
	ok(t, c.ask(c.grantBy(t, c.ann, later, nil), later))
}

// A computer with two signing keys lets in only the owner's people, in whatever order it hears that it has them.
func TestGuardForTwoKeys(t *testing.T) {
	for _, order := range [][]int{{0, 1}, {1, 0}, {1, 2}} {
		c := start(t)
		for _, i := range order {
			ok(t, c.Guard([]ssh.PublicKey{nil, c.ann.PublicKey(), c.bob.PublicKey()}[i]))
		}
		ok(t, c.ask(c.grantBy(t, c.owner, now, nil), now))
		refused(t, c.ask(c.grantBy(t, c.ann, now, nil), now), "only the owner")
		refused(t, c.ask(c.grantBy(t, c.bob, now, nil), now), "only the owner")
	}
}

// Someone who makes up many permissions that have ended crowds out only their own.
func TestEndedPermissionsAreRememberedForEachSigner(t *testing.T) {
	c := start(t)
	at := now.Add(2 * day)
	anns := c.grantBy(t, c.ann, now, nil)
	refused(t, c.ask(anns, at), "has ended")
	first := c.grantBy(t, c.bob, now.Add(-time.Hour), nil) // the one that ends first
	refused(t, c.ask(first, at), "has ended")
	for i := range maxEnded {
		refused(t, c.ask(c.grantBy(t, c.bob, now.Add(time.Duration(i)*time.Second), nil), at), "has ended")
	}
	if n := len(c.ended[keyText(c.bob.PublicKey())]); n != maxEnded {
		t.Fatal(n)
	}
	refused(t, c.ask(anns, now), "has ended")
	ok(t, c.ask(first, now)) // forgotten, for want of room
	// The list's start says that a time has passed, so nothing from before it need be remembered.
	later := now.Add(4 * day)
	c.change(t, later, func(*Draft) error { return nil })
	if len(c.ended) != 0 {
		t.Fatal(c.ended)
	}
	refused(t, c.ask(anns, now), "has ended")
}

// Nothing starts, and nothing is confirmed, before a change is saved.
func TestNobodyComesInWhileAChangeIsBeingSaved(t *testing.T) {
	c := start(t)
	ok(t, c.KeepIn(filepath.Join(t.TempDir(), "trust")))
	p := c.grantBy(t, c.ann, now, nil)
	open := must[*Pass](t)(c.Admit(p, c.mac.PublicKey(), func() time.Time { return now }, 5*time.Millisecond, func(error) {}))
	list := must[[]byte](t)(c.app.Renew(now))
	entered, release, original := make(chan struct{}), make(chan struct{}), flush
	var first atomic.Bool
	flush = func(f *os.File) error {
		if first.CompareAndSwap(false, true) {
			close(entered)
			<-release
		}
		return original(f)
	}
	done := make(chan error, 4)
	go func() { done <- c.Take(News{List: list}, now) }()
	<-entered
	go func() { done <- c.ask(p, now) }()
	go func() { done <- open.Start(func(*Permission) error { return nil }) }()
	go func() { _, err := c.Receipt(c.mac, nil, now); done <- err }()
	time.Sleep(100 * time.Millisecond)
	n, live := len(done), open.Live()
	close(release)
	for range 4 {
		ok(t, <-done)
	}
	flush = original
	if n > 0 {
		t.Fatal(n, "didn't wait")
	}
	if !live {
		t.Fatal("a slow save ended a connection that is still permitted")
	}
}

// Two copies of the owner's app signed different lists with one number. What either removed stays removed.
func TestWhatEitherCopyRemovedStaysRemoved(t *testing.T) {
	c := start(t)
	old, copied := must[[]byte](t)(os.ReadFile(c.path)), filepath.Join(t.TempDir(), "copy")
	ok(t, os.WriteFile(copied, old, 0o600))
	other := must[*Owner](t)(OpenOwner(copied, c.owner, News{}, now))
	at := now.Add(time.Minute)
	theirs := must[[]byte](t)(other.Change(at, func(d *Draft) error { return d.Remove(c.ann.PublicKey()) }))
	ok(t, other.Close())
	must[[]byte](t)(c.app.Change(at, func(d *Draft) error { return d.Remove(c.dev.PublicKey()) }))
	ok(t, c.app.Close())
	c.app = must[*Owner](t)(OpenOwner(c.path, c.owner, News{List: theirs}, at))
	l := c.app.List()
	for _, k := range []ssh.PublicKey{c.ann.PublicKey(), c.dev.PublicKey()} {
		if !slices.Contains(l.Removed, fingerprint(k)) || has(l.Admins, keyText(k)) {
			t.Fatal("a removal was lost")
		}
	}
	if c.app.Doubt() == "" {
		t.Fatal("the owner isn't asked")
	}
	must[[]byte](t)(c.app.Reviewed(at, func(*Draft) error { return nil }))
}

// The service keeps only what is genuine.
func TestTheServiceTakesNoJunk(t *testing.T) {
	c, other := start(t), start(t)
	n := News{}.Merge(News{Record: c.app.Record(), List: must[[]byte](t)(c.app.Current())})
	real := c.removalBy(t, c.ann, c.dev.PublicKey())
	var s signed
	ok(t, exact(real, &s))
	s.Key = keyText(c.bob.PublicKey()) // Ann's words under Bob's name
	bad := [][]byte{marshal(s), c.removalBy(t, key(t), c.dev.PublicKey()), other.removalBy(t, other.ann, c.dev.PublicKey())}
	got := n.Merge(News{Record: other.app.Record(), List: must[[]byte](t)(other.app.Current()), Removals: append(bad, real)})
	if string(got.Record) != string(n.Record) || string(got.List) != string(n.List) || len(got.Removals) != 1 || string(got.Removals[0]) != string(real) {
		t.Fatal(len(got.Removals), "removals, or another company's list")
	}
	if n := (News{}).Merge(News{List: must[[]byte](t)(c.app.Current())}).Merge(News{Record: other.app.Record()}); n.Record != nil || n.List == nil {
		t.Fatal("another company's record")
	}
}

// Those who were in when the list ended come in again with the next one, however its end was seen.
func TestAListsEndEndsNobodysPermission(t *testing.T) {
	for _, how := range []string{"clock", "elapsed", "elapsed, seen by Live"} {
		c := start(t)
		at := now.Add(20 * day)
		p := c.grantBy(t, c.ann, at, func(p *ssh.Certificate) { p.ValidBefore = uint64(at.Add(25 * day).Unix()) })
		clock := at
		x := must[*Pass](t)(c.Admit(p, c.mac.PublicKey(), func() time.Time { return clock }, time.Hour, func(error) {}))
		if how == "clock" {
			clock = now.Add(MaxLife)
		} else {
			passed := time.Now().Add(-time.Second)
			x.left.Store(&passed)
		}
		if how != "elapsed" && x.Live() {
			t.Fatal(how, "still live")
		}
		refused(t, x.Start(func(*Permission) error { return nil }), "ended")
		refused(t, c.ask(p, at), "list has ended")
		c.change(t, at.Add(time.Hour), func(*Draft) error { return nil })
		ok(t, c.ask(p, at.Add(time.Hour)))
	}
}

// Four admins who send too much, straight to a Mac, can't keep a fifth's removal from being sent to it.
func TestAFullMacIsntSentWhatItWontKeep(t *testing.T) {
	c := start(t)
	many := []ssh.Signer{key(t), key(t), key(t), key(t), key(t)}
	c.change(t, now, func(d *Draft) (err error) {
		for i, k := range many {
			err = errors.Join(err, d.AddAdmin(k.PublicKey(), string(rune('a'+i))))
		}
		return err
	})
	slices.SortFunc(many, func(a, b ssh.Signer) int { return strings.Compare(keyText(a.PublicKey()), keyText(b.PublicKey())) })
	n := c.News()
	var direct News
	for _, by := range many[:4] {
		var raws [][]byte
		for range 2 * MaxWaiting {
			raws = append(raws, c.removalBy(t, by, key(t).PublicKey()))
		}
		slices.SortFunc(raws, func(a, b []byte) int {
			_, x, _ := removalOf(a)
			_, y, _ := removalOf(b)
			return strings.Compare(x, y)
		})
		direct.Removals = append(direct.Removals, raws[:MaxWaiting]...)
		n = n.Merge(News{Removals: raws[MaxWaiting:]})
	}
	ok(t, c.Take(direct, now))
	last := c.removalBy(t, many[4], c.dev.PublicKey())
	n = n.Merge(News{Removals: [][]byte{last}})
	m := n.Missing(must[[]byte](t)(c.Receipt(c.mac, nil, now)))
	if len(m.Removals) != 1 || string(m.Removals[0]) != string(last) {
		t.Fatal(len(m.Removals))
	}
	ok(t, c.Take(m, now))
	refused(t, c.ask(c.grantBy(t, c.ann, now, nil), now), "removed that device")
}

func TestRemovalsThatTheOwnersListLacks(t *testing.T) {
	c := start(t)
	r, other := c.removalBy(t, c.ann, c.dev.PublicKey()), c.removalBy(t, key(t), c.dev.PublicKey())
	n := News{Removals: [][]byte{r, other, []byte("x")}}
	if u := c.app.Unlisted(n); len(u) != 1 || string(u[0]) != string(r) {
		t.Fatal(len(u))
	}
	c.change(t, now, func(d *Draft) error { return d.ApproveRemoval(r) })
	if len(c.app.Unlisted(n)) != 0 {
		t.Fatal("it's on the list")
	}
}

// The recovery key can name the same owner twice when nobody has the first record at hand.
func TestTheSameOwnerNamedTwice(t *testing.T) {
	c, k := start(t), key(t)
	first := must[*Owner](t)(Recover(c.paper, k, News{}, filepath.Join(t.TempDir(), "a"), now.Add(time.Hour)))
	path := filepath.Join(t.TempDir(), "b")
	second := must[*Owner](t)(Recover(c.paper, k, News{}, path, now.Add(2*time.Hour)))
	ok(t, second.Close())
	second = must[*Owner](t)(OpenOwner(path, k, News{Record: first.Record()}, now.Add(3*time.Hour)))
	defer second.Close()
	if slices.Contains(second.List().Removed, fingerprint(k.PublicKey())) {
		t.Fatal("the owner removed themselves")
	}
	must[[]byte](t)(second.Reviewed(now.Add(3*time.Hour), func(*Draft) error { return nil }))
	ok(t, first.Close())
}

// What is stuck in a write can't hold up a removal, and nothing more is written once the connection has ended.
func TestTheEndWaitsOnlySoLongForInput(t *testing.T) {
	c := start(t)
	p := c.grantBy(t, c.ann, now, nil)
	entered, release := make(chan struct{}, 3), make(chan struct{})
	defer close(release)
	var inputs []func(func() error) error
	for range 3 {
		x := must[*Pass](t)(c.Admit(p, c.mac.PublicKey(), func() time.Time { return now }, time.Hour, func(error) {}))
		in, _ := x.Input()
		go in(func() error { entered <- struct{}{}; <-release; return nil })
		<-entered
		other, _ := x.Input() // each connection can have several
		inputs = append(inputs, other)
	}
	from := time.Now()
	ok(t, c.Take(News{Removals: [][]byte{c.removalBy(t, c.ann, c.dev.PublicKey())}}, now))
	if took := time.Since(from); took < handOver || took > handOver+2*time.Second {
		t.Fatal(took)
	}
	for _, in := range inputs {
		refused(t, in(func() error { t.Error("it was written"); return nil }), "ended")
	}
}

// Setting the clock back after a piece was refused for its date doesn't keep the connection for the next look at it.
func TestWhatLiveSawCountsAtTheNextChange(t *testing.T) {
	c := start(t)
	clock, ended := now, 0
	x := must[*Pass](t)(c.Admit(c.grantBy(t, c.ann, now, nil), c.mac.PublicKey(), func() time.Time { return clock }, time.Hour, func(error) { ended++ }))
	clock = now.Add(2 * day)
	if x.Live() {
		t.Fatal("control: it hasn't ended")
	}
	clock = now
	c.change(t, now, func(*Draft) error { return nil })
	if ended != 1 {
		t.Fatal("it stays open")
	}
}

// A permission that ends by elapsed time ends alone.
func TestElapsedTimeEndsOnePermission(t *testing.T) {
	c := start(t)
	p := c.grantBy(t, c.ann, now, nil)
	x := must[*Pass](t)(c.Admit(p, c.mac.PublicKey(), func() time.Time { return now }, time.Hour, func(error) {}))
	passed := time.Now().Add(-time.Second)
	x.left.Store(&passed)
	refused(t, x.Start(func(*Permission) error { return nil }), "has ended")
	refused(t, c.ask(p, now), "permission has ended")
	ok(t, c.ask(c.grantBy(t, c.bob, now, nil), now))
	// Asking again changes nothing, so there's nothing to save.
	was := c.version
	refused(t, c.ask(p, now), "permission has ended")
	if c.version != was {
		t.Fatal("it's saved each time that someone tries")
	}
}

// An end that only the regular look at a connection saw is saved too.
func TestAnEndSeenByTheTickIsSaved(t *testing.T) {
	c, path := start(t), filepath.Join(t.TempDir(), "trust")
	ok(t, c.KeepIn(path))
	p := c.grantBy(t, c.ann, now, nil)
	var clock atomic.Int64
	must[*Pass](t)(c.Admit(p, c.mac.PublicKey(), func() time.Time { return now.Add(time.Duration(clock.Load())) }, 5*time.Millisecond, func(error) {}))
	clock.Store(int64(2 * day))
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		later := must[*Trust](t)(Load(another(t, path)))
		_, err := later.CheckPermission(p, c.mac.PublicKey(), now)
		ok(t, later.Close())
		if err != nil {
			refused(t, err, "permission has ended")
			return
		}
		if time.Now().After(end) {
			t.Fatal("it was never saved")
		}
	}
}

func TestAClosedTrustIsntKept(t *testing.T) {
	c, path := start(t), filepath.Join(t.TempDir(), "trust")
	ok(t, c.Close())
	refused(t, c.KeepIn(path), "it was closed")
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	refused(t, c.ask(c.grantBy(t, c.ann, now, nil), now), "nobody gets in")
}

// An owner who was replaced is retired when the app first hears of them, from the record or from the list alone.
func TestAnEarlierOwnerHeardOfLater(t *testing.T) {
	c := start(t)
	for how, n := range map[string]News{"record": {Record: c.app.Record()}, "list": {List: must[[]byte](t)(c.app.Current())}} {
		k, path := key(t), filepath.Join(t.TempDir(), "o")
		o := must[*Owner](t)(Recover(c.paper, k, News{}, path, now.Add(time.Hour)))
		ok(t, o.Close())
		o = must[*Owner](t)(OpenOwner(path, k, n, now.Add(time.Hour)))
		if !slices.Contains(o.List().Removed, fingerprint(c.owner.PublicKey())) {
			t.Error(how, "the earlier owner isn't retired")
		}
		ok(t, o.Close())
	}
}
