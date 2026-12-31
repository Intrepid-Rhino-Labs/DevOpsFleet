// The tests that Codex wrote when it checked the fixes. All but the last failed before.
package permit

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// A pass can observe expiry in the data path and then disappear before
// the periodic recheck. A clock correction must not restore its certificate.
func TestFollowupExpiryLostWhenPassCloses(t *testing.T) {
	c := start(t)
	path := filepath.Join(t.TempDir(), "trust")
	ok(t, c.KeepIn(path))
	defer c.Close()
	cert := c.grantBy(t, c.ann, now, nil)
	var clock atomic.Int64
	clock.Store(now.Unix())
	p := must[*Pass](t)(c.Admit(cert, c.mac.PublicKey(), func() time.Time {
		return time.Unix(clock.Load(), 0)
	}, time.Hour, func(error) {}))
	defer p.Close()
	clock.Store(now.Add(day).Unix())
	if p.Live() {
		t.Fatal("control: expired pass remained live")
	}
	p.Close()
	clock.Store(now.Add(day - time.Second).Unix())
	if err := c.ask(cert, time.Unix(clock.Load(), 0)); err == nil {
		t.Fatal("closing an expired pass discarded its observed expiry; the certificate works again")
	}
}

// The direct server's end callback can wait up to 100 ms for an input
// writer. Every affected pass should be invalidated before any such wait.
func TestFollowupAllRemovedPassesInvalidBeforeCallbacks(t *testing.T) {
	c := start(t)
	cert := c.grantBy(t, c.ann, now, nil)
	var passes []*Pass
	var first atomic.Bool
	seen := make(chan bool, 1)
	for range 2 {
		p := must[*Pass](t)(c.Admit(cert, c.mac.PublicKey(), func() time.Time { return now }, time.Hour, func(error) {
			if first.CompareAndSwap(false, true) {
				anyLive := false
				for _, other := range passes {
					anyLive = anyLive || other.Live()
				}
				seen <- anyLive
			}
		}))
		passes = append(passes, p)
		defer p.Close()
	}
	ok(t, c.Take(News{Removals: [][]byte{c.removalBy(t, c.bob, c.dev.PublicKey())}}, now))
	if <-seen {
		t.Fatal("another removed pass still authorized input when the first cutoff callback ran")
	}
}

// A failed save from the expiry-floor path should shut off existing input,
// just as a failed save of news does.
func TestFollowupExpirySaveFailureLeavesOtherPassLive(t *testing.T) {
	c := start(t)
	ok(t, c.KeepIn(filepath.Join(t.TempDir(), "trust")))
	defer c.Close()
	at := now.Add(time.Hour)
	long := c.grantBy(t, c.ann, at, nil)
	p := must[*Pass](t)(c.Admit(long, c.mac.PublicKey(), func() time.Time { return at }, time.Hour, func(error) {}))
	defer p.Close()
	short := must[*ssh.Certificate](t)(Grant(c.bob, c.Company(), c.dev.PublicKey(), c.mac.PublicKey(), "ada", []Use{Terminal}, now, at))
	old := flush
	flush = func(*os.File) error { return errors.New("injected disk failure") }
	defer func() { flush = old }()
	refused(t, c.ask(short, at), "permission has ended")
	if _, err := c.Receipt(c.mac, nil, at); err == nil {
		t.Fatal("control: receipt accepted despite failed persistence")
	}
	if p.Live() {
		t.Fatal("input remains authorized after an expiry-floor save failed")
	}
}

// An SSH Signature has a trailing Rest field ignored by verification for
// the two allowed signature types. A relay can enlarge a signed removal
// without changing its body or obtaining a signing key.
func paddedRemoval(t *testing.T, raw []byte) []byte {
	t.Helper()
	var s signed
	ok(t, exact(raw, &s))
	var sig ssh.Signature
	ok(t, ssh.Unmarshal(s.Sig, &sig))
	sig.Rest = make([]byte, 2400)
	s.Sig = ssh.Marshal(sig)
	out := marshal(s)
	if len(out) > removalKind.max {
		t.Fatalf("control: padded removal is %d bytes", len(out))
	}
	return out
}

func TestFollowupNewsPaginationMustRespectByteLimit(t *testing.T) {
	c := start(t)
	small := c.removalBy(t, c.ann, key(t).PublicKey())
	ok(t, c.joins(t).Take(News{List: must[[]byte](t)(c.app.Current()), Removals: [][]byte{small}}, now))
	refused(t, c.joins(t).Take(News{List: must[[]byte](t)(c.app.Current()), Removals: [][]byte{paddedRemoval(t, small)}}, now), "signature is too long")
	// The largest that is taken in still leaves room for all of them.
	if most := maxRemovals*(len(small)+2*maxSig) + listKind.max; most > MaxNews {
		t.Fatal("full news could be", most)
	}
}

// A full but damaged file can have an altered remembered time while its
// signed record and list authenticate correctly. The canonical check alone
// does not detect this local corruption.
func TestFollowupCanonicalTrustDamageRevivesExpiry(t *testing.T) {
	c := start(t)
	path := filepath.Join(t.TempDir(), "trust")
	ok(t, c.KeepIn(path))
	cert := must[*ssh.Certificate](t)(Grant(c.ann, c.Company(), c.dev.PublicKey(), c.mac.PublicKey(), "ada", []Use{Terminal}, now, now.Add(time.Second)))
	refused(t, c.ask(cert, now.Add(time.Second)), "permission has ended")
	ok(t, c.Close())
	var k kept
	ok(t, exact(must[[]byte](t)(read(path)), &k))
	if k.Floor != now.Unix()+1 {
		t.Fatal("control: expiry floor was not saved")
	}
	raw := string(must[[]byte](t)(os.ReadFile(path)))
	was := fmt.Sprintf(`"floor":%d`, k.Floor)
	k.Floor-- // still canonical JSON
	damaged := strings.Replace(raw, was, fmt.Sprintf(`"floor":%d`, k.Floor), 1)
	if damaged == raw {
		t.Fatal("control: nothing was damaged")
	}
	ok(t, os.WriteFile(path, []byte(damaged), 0600))
	again, err := Load(path)
	if err != nil {
		return
	}
	defer again.Close()
	if _, err := again.CheckPermission(cert, c.mac.PublicKey(), now); err == nil {
		t.Fatal("canonical damaged trust file loaded and revived an already observed expiry")
	}
}

// A newcomer affected by an expired invitation is not helped by a backwards
// correction after local confirmation already refused it.
func TestFollowupExpiredInvitationCanBeRevived(t *testing.T) {
	c := start(t)
	i := must[*Invite](t)(c.app.Invite(JoinMac, now))
	j := must[*Join](t)(Answer(i.Code(), c.mac, "Mini", now))
	_, err := j.Accept(j.Company(), now.Add(inviteLife))
	refused(t, err, "has ended")
	if _, err := j.Accept(j.Company(), now.Add(inviteLife-time.Second)); err == nil {
		t.Fatal("a previously refused expired invitation established trust after a one-second clock correction")
	}
}

// An ambiguous initial directory sync happens after the file name is visible.
// Try again by opening that file, but never let the failed object admit access.
func TestFollowupInitialSaveAfterRenameRemainsClosed(t *testing.T) {
	c := start(t)
	path := filepath.Join(t.TempDir(), "trust")
	original := flush
	flush = func(f *os.File) error {
		if f.Name() == filepath.Dir(path) {
			return errors.New("injected directory sync failure")
		}
		return original(f)
	}
	err := c.KeepIn(path)
	flush = original
	if err == nil || !strings.Contains(err.Error(), "directory sync") {
		t.Fatalf("control: expected failure after rename, got %v", err)
	}
	cert := c.grantBy(t, c.ann, now, nil)
	if c.ask(cert, now) == nil {
		t.Fatal("failed initial save allowed a permission")
	}
	if _, err := c.Receipt(c.mac, nil, now); err == nil {
		t.Fatal("failed initial save allowed a receipt")
	}
	again := must[*Trust](t)(Load(path))
	defer again.Close()
	_, err = again.CheckPermission(cert, c.mac.PublicKey(), now)
	ok(t, err)
}

func TestReviewF2ElapsedListExpiryRevivesOnRenewal(t *testing.T) {
	c := start(t)
	// The Mac's wall clock stays one second behind the list's end, as can
	// happen with a small clock correction. The certificate lasts a day.
	clock := now.Add(MaxLife - Backdate - time.Second)
	cert := c.grantBy(t, c.ann, clock, nil)
	p := must[*Pass](t)(c.Admit(cert, c.mac.PublicKey(), func() time.Time { return clock }, time.Hour, func(error) {}))
	defer p.Close()
	if !p.Live() {
		t.Fatal("control: initial connection refused")
	}
	time.Sleep(1100 * time.Millisecond)
	if p.Live() {
		t.Fatal("control: elapsed list expiry did not stop the connection")
	}
	c.change(t, clock, func(*Draft) error { return nil })
	if p.Live() {
		t.Fatal("renewing the list revived a connection that had already observed elapsed expiry")
	}
	// Nor is it left half open, with nothing passed on.
	refused(t, p.Start(func(*Permission) error { return nil }), "has ended")
}
