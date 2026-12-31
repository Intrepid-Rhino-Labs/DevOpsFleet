// Tests from the third review, by two Claude sessions that had not seen how the code was made. Each failed before. One is left out: Macs that
// hear of an approval and of a recovery that forgot it in different orders can differ, which the design states.
package permit

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// review3Removals are n removals by one signer, of keys that nobody has.
func review3Removals(t *testing.T, c *company, by ssh.Signer, n int) (raws [][]byte) {
	t.Helper()
	for i := range n {
		b := make([]byte, 32)
		binary.BigEndian.PutUint32(b, uint32(i))
		raws = append(raws, must[[]byte](t)(removalKind.seal(removal{Company: c.Company(), Key: "SHA256:" + b64std(b)[:43]}, by)))
	}
	return raws
}

// The service repeats what a Mac's receipt lacks. What the Mac will never keep fills every one of those messages.
func TestReview3OneAdminHidesAnothersRemovalFromTheService(t *testing.T) {
	try := func(t *testing.T, many int, first bool, before func(c *company)) {
		c := start(t)
		flood := review3Removals(t, c, c.ann, many)
		if before != nil {
			before(c)
		}
		bobs := c.removalBy(t, c.bob, c.dev.PublicKey())
		all := append(slices.Clone(flood), bobs)
		if first {
			all = append([][]byte{bobs}, flood...)
		}
		service := News{Record: c.app.Record(), List: must[[]byte](t)(c.app.Current())}.Merge(News{Removals: all})
		mac := c.joins(t)
		var last News
		for range 8 {
			last = service.Missing(must[[]byte](t)(mac.Receipt(c.mac, nil, now)))
			mac.Take(must[News](t)(ReadNews(last.Bytes())), now)
		}
		r := must[*Receipt](t)(mac.CheckReceipt(must[[]byte](t)(mac.Receipt(c.mac, nil, now)), c.mac.PublicKey()))
		_, err := mac.CheckPermission(c.grantBy(t, c.owner, now, nil), c.mac.PublicKey(), now)
		if err == nil {
			t.Fatalf("after 8 rounds Bob's removal never came: device admitted, in receipt=%v, still sending %d others", r.Waiting(c.dev.PublicKey()), len(last.Removals))
		}
		refused(t, err, "an admin removed")
	}
	t.Run("control: Bob's comes first", func(t *testing.T) { try(t, 5000, true, nil) })
	t.Run("an admin sends 5000", func(t *testing.T) { try(t, 5000, false, nil) })
	t.Run("the owner has removed that admin", func(t *testing.T) {
		try(t, 4000, false, func(c *company) {
			c.change(t, now, func(d *Draft) error { return d.Remove(c.ann.PublicKey()) })
		})
	})
}

// Finding 5 of the review, with one more change: the slow save is an earlier one's.
func TestReview3ARemovalWaitsForAnEarlierSlowSave(t *testing.T) {
	c := start(t)
	ok(t, c.KeepIn(filepath.Join(t.TempDir(), "trust")))
	p := must[*Pass](t)(c.Admit(c.grantBy(t, c.owner, now, nil), c.mac.PublicKey(), func() time.Time { return now }, 10*time.Millisecond, func(error) {}))
	defer p.Close()
	other, mine := c.removalBy(t, c.bob, key(t).PublicKey()), c.removalBy(t, c.bob, c.dev.PublicKey())
	entered, release := make(chan struct{}), make(chan struct{})
	original, first := flush, true
	flush = func(f *os.File) error { // called with the lock held, so one at a time
		if first {
			first = false
			close(entered)
			<-release
		}
		return original(f)
	}
	one, two := make(chan error, 1), make(chan error, 1)
	go func() { one <- c.Take(News{Removals: [][]byte{other}}, now) }()
	<-entered
	go func() { two <- c.Take(News{Removals: [][]byte{mine}}, now) }()
	time.Sleep(2 * time.Second)
	live := p.Live()
	close(release)
	e1, e2 := <-one, <-two
	flush = original
	ok(t, e1)
	ok(t, e2)
	if p.Live() {
		t.Fatal("control: the removal doesn't count at all")
	}
	if live {
		t.Fatal("input still passed on 2 s after the Mac was given the removal, and while what it knows wasn't saved")
	}
}

// This computer's file has a removal that the newer list lacks. Opening it throws that away.
func TestReview3OpeningForgetsWhatTheOwnerApprovedHere(t *testing.T) {
	c := start(t)
	old := must[[]byte](t)(os.ReadFile(c.path))
	path := filepath.Join(t.TempDir(), "copy")
	ok(t, os.WriteFile(path, old, 0o600))
	must[[]byte](t)(c.app.Change(now.Add(time.Minute), func(d *Draft) error { return d.Remove(c.dev.PublicKey()) }))
	ok(t, c.app.Close())
	two := must[*Owner](t)(OpenOwner(path, c.owner, News{}, now.Add(time.Hour)))
	newer := News{List: must[[]byte](t)(two.Renew(now.Add(time.Hour)))}
	ok(t, two.Close())
	c.app = must[*Owner](t)(OpenOwner(c.path, c.owner, newer, now.Add(2*time.Hour)))
	has := slices.Contains(c.app.List().Removed, fingerprint(c.dev.PublicKey()))
	disk := must[[]byte](t)(read(c.path))
	var s ownerState
	ok(t, exact(disk, &s))
	if !has {
		t.Fatalf("the removal approved here is gone from the list to review and from the disk (%v); all it says is %q",
			!strings.Contains(string(s.Body), fingerprint(c.dev.PublicKey())), c.app.Doubt())
	}
}

// What a thief or a full list says must not stop the recovery key.
func TestReview3AnOldListStopsRecovery(t *testing.T) {
	t.Run("a full list", func(t *testing.T) {
		c := start(t)
		c.change(t, now, func(d *Draft) error {
			for i := range MaxRemoved {
				b := make([]byte, 32)
				binary.BigEndian.PutUint32(b, uint32(i))
				d.Removed = append(d.Removed, "SHA256:"+b64std(b)[:43])
			}
			slices.Sort(d.Removed)
			return nil
		})
		o, err := Recover(c.paper, key(t), c.News(), filepath.Join(t.TempDir(), "o"), now)
		if err != nil {
			t.Fatal("the recovery key names nobody: ", err)
		}
		o.Close()
	})
	t.Run("a thief gives the last owner's key a job", func(t *testing.T) {
		c, second := start(t), key(t)
		o := must[*Owner](t)(Recover(c.paper, second, c.News(), filepath.Join(t.TempDir(), "o"), now))
		defer o.Close()
		// The new record is public. The thief has the first owner's key.
		thief := must[[]byte](t)(c.app.Change(now, func(d *Draft) error { return d.AddAdmin(second.PublicKey(), "x") }))
		third, err := Recover(c.paper, key(t), News{Record: o.Record(), List: thief}, filepath.Join(t.TempDir(), "o"), now.Add(time.Hour))
		if err != nil {
			t.Fatal("the recovery key names nobody: ", err)
		}
		third.Close()
	})
}

// Finding 7 of the review: a device's news in turns. The turn is the device's, not each Mac's, and is forgotten.
func TestReview3NewsInTurnsMissesTheSameOnes(t *testing.T) {
	c := start(t)
	path := filepath.Join(t.TempDir(), "device")
	admins := []ssh.Signer{c.ann, c.bob}
	c.change(t, now, func(d *Draft) error {
		for range 6 {
			k := key(t)
			admins = append(admins, k)
			if err := d.AddAdmin(k.PublicKey(), "more"); err != nil {
				return err
			}
		}
		return nil
	})
	for _, a := range admins {
		ok(t, c.Take(News{Removals: review3Removals(t, c, a, MaxWaiting)}, now))
	}
	ok(t, c.KeepIn(path))
	all := len(c.receipt().Waiting)
	t.Run("two Macs in turn", func(t *testing.T) {
		one, two := c.joins(t), c.joins(t)
		for range 3 { // going by each Mac's own receipt
			ok(t, one.Take(c.NewsFor(must[[]byte](t)(one.Receipt(c.mac, nil, now))), now))
			ok(t, two.Take(c.NewsFor(must[[]byte](t)(two.Receipt(c.mac, nil, now))), now))
		}
		if a, b := len(one.receipt().Waiting), len(two.receipt().Waiting); a != all || b != all {
			t.Errorf("after 3 visits to each, the Macs have %d and %d of %d", a, b, all)
		}
	})
	t.Run("a program that starts anew each time", func(t *testing.T) {
		mac, dev := c.joins(t), c.Trust
		for range 3 {
			dev = restart(t, dev, path)
			ok(t, mac.Take(dev.NewsFor(must[[]byte](t)(mac.Receipt(c.mac, nil, now))), now))
		}
		if n := len(mac.receipt().Waiting); n != all {
			t.Errorf("after 3 visits, the Mac has %d of %d", n, all)
		}
	})
}

// As TestAClockThatJumpsAheadDoesNoLastingHarm, but someone asks to come in while the clock is wrong.
func TestReview3AClockThatJumpedAheadLocksPeopleOut(t *testing.T) {
	c := start(t)
	refused(t, c.ask(c.grantBy(t, c.ann, now, nil), now.Add(3650*day)), "has ended")
	shut := 0
	for d := 1; d <= 40; d++ { // the clock is right again, the owner renews every day, and so does Ann
		at := now.Add(time.Duration(d) * day)
		c.change(t, at, func(*Draft) error { return nil })
		if c.ask(c.grantBy(t, c.ann, at, nil), at) != nil {
			shut = d
		}
	}
	if shut > 0 {
		t.Fatalf("new one-day permissions were refused for %d days after the clock was put right", shut)
	}
}

// The newcomer remembers that an invitation ended. The admin's side doesn't.
func TestReview3AnEndedInvitationIsApprovedAfterAll(t *testing.T) {
	x := invited(t, JoinMac)
	must[*Newcomer](t)(x.inv.Receive(x.req, now))
	_, err := x.inv.Approve(x.j.Compare(), now.Add(inviteLife))
	refused(t, err, "has ended")
	if _, err := x.inv.Approve(x.j.Compare(), now.Add(inviteLife-time.Second)); err == nil {
		t.Fatal("approved after it was refused as ended")
	}
}

// Finding 8 of the review, when the old owner is heard of after Recover, as the app is opened again.
func TestReview3AnOldOwnerHeardOfLaterKeepsAJob(t *testing.T) {
	c, next, path, at := start(t), key(t), filepath.Join(t.TempDir(), "o"), now.Add(time.Hour)
	ok(t, must[*Owner](t)(Recover(c.paper, next, News{}, path, at)).Close())
	o := must[*Owner](t)(OpenOwner(path, next, c.News(), at))
	defer o.Close()
	raw := must[[]byte](t)(o.Reviewed(at, func(d *Draft) error { return d.AddAdmin(c.bob.PublicKey(), "Bob") }))
	ok(t, c.Take(News{List: raw}, at))
	p := c.grantBy(t, c.bob, at, func(p *ssh.Certificate) { p.Key = c.owner.PublicKey() })
	if c.ask(p, at) == nil {
		t.Fatal("the replaced owner's key opens a session as a device")
	}
}
