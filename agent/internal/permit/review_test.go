// The tests that Codex wrote for its reviews of this code. Each failed before the fault it shows was put right.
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

// A change has already been applied while write is flushing the new state.
// Live is the upstream input gate used by the server.
func TestReviewRemovalCutsInputBeforeSlowSave(t *testing.T) {
	c := start(t)
	ok(t, c.KeepIn(filepath.Join(t.TempDir(), "trust")))
	p := must[*Pass](t)(c.Admit(c.grantBy(t, c.ann, now, nil), c.mac.PublicKey(),
		func() time.Time { return now }, time.Hour, func(error) {}))
	defer p.Close()
	raw := c.removalBy(t, c.bob, c.dev.PublicKey())
	entered, release := make(chan struct{}), make(chan struct{})
	original := flush
	flush = func(f *os.File) error {
		if strings.HasPrefix(filepath.Base(f.Name()), ".saving.") {
			close(entered)
			<-release
		}
		return original(f)
	}
	done := make(chan error, 1)
	go func() { done <- c.Take(News{Removals: [][]byte{raw}}, now) }()
	<-entered
	live := p.Live()
	close(release)
	err := <-done
	flush = original
	ok(t, err)
	if p.Live() {
		t.Fatal("control: removal did not ultimately end the pass")
	}
	if live {
		t.Fatal("input still authorized after removal was applied, while disk flush was blocked")
	}
}

// Only one admin's bounded removal set is retained. The same removals
// and the same owner lists must converge even across owner compaction.
func TestReviewRemovalLimitAcrossOwnerApproval(t *testing.T) {
	c := start(t)
	keys := make([]ssh.Signer, MaxWaiting+1)
	for i := range keys {
		keys[i] = key(t)
	}
	slices.SortFunc(keys, func(a, b ssh.Signer) int {
		return strings.Compare(fingerprint(a.PublicKey()), fingerprint(b.PublicKey()))
	})
	raws := make([][]byte, len(keys))
	for i, k := range keys {
		raws[i] = c.removalBy(t, c.ann, k.PublicKey())
	}
	a, b := c.joins(t), c.joins(t)
	old := c.News()
	ok(t, a.Take(old, now))
	ok(t, b.Take(old, now))
	newList := must[[]byte](t)(c.app.Change(now, func(d *Draft) error {
		return d.ApproveRemoval(raws[0])
	}))
	// A overflows, then compacts. B compacts, then gets the same removals.
	// The final removal is deliberately the one discarded on A.
	if err := a.Take(News{Removals: raws}, now); err != nil &&
		!strings.Contains(err.Error(), "more removals than there is room for") {
		t.Fatal(err)
	}
	ok(t, a.Take(News{List: newList}, now))
	ok(t, b.Take(News{List: newList}, now))
	ok(t, b.Take(News{Removals: raws}, now))
	// The service compares A's receipt with what it holds, and sends what A left out again.
	receipt := must[[]byte](t)(a.Receipt(c.mac, nil, now))
	if b.UpToDate(must[*Receipt](t)(b.CheckReceipt(receipt, c.mac.PublicKey()))) {
		t.Fatal("A's receipt hides what it left out")
	}
	ok(t, a.Take(News{List: newList, Removals: raws}.Missing(receipt), now))
	if must[*Receipt](t)(b.CheckReceipt(receipt, c.mac.PublicKey())).More {
		t.Fatal("A still says it has no room")
	}
	target := keys[len(keys)-1].PublicKey()
	p := must[*ssh.Certificate](t)(Grant(c.bob, c.Company(), target, c.mac.PublicKey(),
		"target", []Use{Terminal}, now, now.Add(day)))
	_, ea := a.CheckPermission(p, c.mac.PublicKey(), now)
	_, eb := b.CheckPermission(p, c.mac.PublicKey(), now)
	if (ea == nil) != (eb == nil) {
		t.Fatalf("same messages, different answers: A=%v, B=%v", ea, eb)
	}
}

// A signed receipt must distinguish two independent removals of the
// same device, as those removals have different lifetimes.
func TestReviewReceiptDistinguishesRemovalSigners(t *testing.T) {
	c := start(t)
	a, b := c.joins(t), c.joins(t)
	ok(t, a.Take(c.News(), now))
	ok(t, b.Take(c.News(), now))
	ok(t, a.Take(News{Removals: [][]byte{c.removalBy(t, c.ann, c.dev.PublicKey())}}, now))
	ok(t, b.Take(News{Removals: [][]byte{c.removalBy(t, c.bob, c.dev.PublicKey())}}, now))
	r := must[*Receipt](t)(b.CheckReceipt(must[[]byte](t)(a.Receipt(c.mac, []byte("fresh"), now)), c.mac.PublicKey()))
	upToDate := b.UpToDate(r)
	list := must[[]byte](t)(c.app.Change(now, func(d *Draft) error { return d.Remove(c.ann.PublicKey()) }))
	ok(t, a.Take(News{List: list}, now))
	ok(t, b.Take(News{List: list}, now))
	p := c.grantBy(t, c.bob, now, nil)
	_, ea := a.CheckPermission(p, c.mac.PublicKey(), now)
	_, eb := b.CheckPermission(p, c.mac.PublicKey(), now)
	if upToDate {
		t.Fatalf("receipt falsely up to date: after Ann leaves, A=%v, B=%v", ea, eb)
	}
}

func TestReviewClosedOwnerCannotRenewStaleList(t *testing.T) {
	c := start(t)
	old := c.app
	ok(t, old.Close())
	c.app = must[*Owner](t)(OpenOwner(c.path, c.owner, c.News(), now))
	c.change(t, now.Add(time.Second), func(d *Draft) error { return d.Remove(c.ann.PublicKey()) })
	at := now.Add(31 * day)
	// Simulate a stray renewal job holding the closed Owner object.
	raw, err := old.Renew(at)
	if err != nil {
		return
	}
	ok(t, c.Take(News{List: raw}, at))
	if err := c.ask(c.grantBy(t, c.ann, at, nil), at); err == nil {
		t.Fatal("closed owner's stale renewal restored a removed admin more than 30 days after removal")
	}
	t.Fatal("closed owner was still able to sign a list")
}

// A failure of the directory sync after rename is an ambiguous commit.
// The new state is visible on disk, and signing from the stale memory is unsafe.
func TestReviewOwnerDirectorySyncFailureCannotForgetChange(t *testing.T) {
	c := start(t)
	original := flush
	flush = func(f *os.File) error {
		if f.Name() == filepath.Dir(c.path) {
			return errors.New("injected directory sync failure after rename")
		}
		return original(f)
	}
	_, err := c.app.Change(now.Add(time.Second), func(d *Draft) error {
		return d.Remove(c.ann.PublicKey())
	})
	flush = original
	if err == nil {
		t.Fatal("fault not observed")
	}
	var disk ownerState
	ok(t, exact(must[[]byte](t)(read(c.path)), &disk))
	var saved body
	ok(t, exact(disk.Body, &saved))
	if !slices.Contains(saved.Removed, fingerprint(c.ann.PublicKey())) {
		t.Fatal("control: rename did not happen")
	}
	raw, err := c.app.Renew(now.Add(time.Minute))
	if err != nil {
		return // fail closed pending recovery
	}
	list := must[*ownersList](t)(readList(raw, c.Company()))
	if !list.removed[fingerprint(c.ann.PublicKey())] {
		t.Fatal("renewal signed and overwrote a list that omitted the removal visible on disk")
	}
}

func TestReviewTwoTrustsCannotOverwriteNewerSavedState(t *testing.T) {
	c := start(t)
	path := filepath.Join(t.TempDir(), "trust")
	ok(t, c.KeepIn(path))
	old, err := Load(path)
	if err != nil {
		return // holding the same persistent Trust exclusively is safe
	}
	c.change(t, now, func(d *Draft) error { return d.Remove(c.ann.PublicKey()) })
	p := c.grantBy(t, c.ann, now, nil)
	refused(t, c.ask(p, now), "isn't signed by")
	must[[]byte](t)(c.Receipt(c.mac, nil, now))
	// An unrelated valid message arrives at the earlier instance.
	_ = old.Take(News{Removals: [][]byte{c.removalBy(t, c.bob, c.mine.PublicKey())}}, now)
	again := must[*Trust](t)(Load(path))
	if _, err := again.CheckPermission(p, c.mac.PublicKey(), now); err == nil {
		t.Fatal("a stale Trust overwrote a newer receipted removal on disk; restart accepts removed admin")
	}
}

func TestReviewFailedKeepInDoesNotBecomeMemoryOnly(t *testing.T) {
	c := start(t)
	err := c.KeepIn(filepath.Join(t.TempDir(), "missing", "trust"))
	if err == nil {
		t.Fatal("fault not observed")
	}
	_, admission := c.CheckPermission(c.grantBy(t, c.ann, now, nil), c.mac.PublicKey(), now)
	_, receipt := c.Receipt(c.mac, nil, now)
	if admission == nil || receipt == nil {
		t.Fatalf("after failed initial persistence: admission=%v receipt=%v", admission, receipt)
	}
}

func TestReviewGuardCannotDisappearFromDamagedFile(t *testing.T) {
	c := start(t)
	path := filepath.Join(t.TempDir(), "trust")
	ok(t, c.KeepIn(path))
	ok(t, c.Guard(nil))
	p := c.grantBy(t, c.ann, now, nil)
	refused(t, c.ask(p, now), "only the owner")
	saved := string(must[[]byte](t)(read(path)))
	damaged := strings.Replace(saved, `"guarded":true,`, "", 1)
	if saved == damaged {
		t.Fatal("fault not injected")
	}
	ok(t, write(path, []byte(damaged)))
	ok(t, c.Close())
	again, err := Load(path)
	if err != nil {
		refused(t, err, "can't be read")
		return
	}
	if _, err := again.CheckPermission(p, c.mac.PublicKey(), now); err == nil {
		t.Fatal("incomplete guarded Trust file accepted; an admin can enter the owner's signing computer")
	}
}

func TestReviewElapsedExpiryIsRememberedAfterClockSetBack(t *testing.T) {
	c := start(t)
	cert := must[*ssh.Certificate](t)(Grant(c.ann, c.Company(), c.dev.PublicKey(),
		c.mac.PublicKey(), "ada", []Use{Terminal}, now, now.Add(time.Second)))
	ended := make(chan error, 1)
	pass := must[*Pass](t)(c.Admit(cert, c.mac.PublicKey(), func() time.Time { return now },
		10*time.Millisecond, func(err error) { ended <- err }))
	defer pass.Close()
	select {
	case err := <-ended:
		refused(t, err, "has ended")
	case <-time.After(4 * time.Second):
		t.Fatal("control: elapsed expiry did not happen")
	}
	if err := c.ask(cert, now); err == nil {
		t.Fatal("a new connection can reuse the certificate after elapsed expiry despite the clock setback")
	}
}

func TestReviewRecoveryRetiresKnownPreviousOwnerWithoutOldList(t *testing.T) {
	c := start(t)
	next := key(t)
	o := must[*Owner](t)(Recover(c.paper, next, News{Record: c.app.Record()},
		filepath.Join(t.TempDir(), "owner"), now.Add(time.Hour)))
	defer o.Close()
	raw := must[[]byte](t)(o.Reviewed(now.Add(time.Hour), func(d *Draft) error {
		return d.AddAdmin(c.bob.PublicKey(), "Bob")
	}))
	ok(t, c.Take(News{List: raw}, now.Add(time.Hour)))
	p := must[*ssh.Certificate](t)(Grant(c.bob, c.Company(), c.owner.PublicKey(),
		c.mac.PublicKey(), "former owner", []Use{Terminal}, now.Add(time.Hour), now.Add(day)))
	if err := c.ask(p, now.Add(time.Hour)); err == nil {
		t.Fatal("recovery knew the former owner's signed record but its key now works as a device")
	}
}

func TestReviewInterruptedSetupCannotRenewWithoutOwnerDevice(t *testing.T) {
	s := must[*Setup](t)(NewCompany())
	owner := key(t)
	path := filepath.Join(t.TempDir(), "owner")
	saves := 0
	original := flush
	var stopped []byte
	flush = func(f *os.File) error {
		if strings.HasPrefix(filepath.Base(f.Name()), ".saving.") {
			if saves++; saves == 2 { // what a crash here would leave
				stopped, _ = os.ReadFile(path)
			}
		}
		return original(f)
	}
	o, _, err := s.Finish(s.Paper[strings.LastIndex(s.Paper, "-")+1:], owner, key(t).PublicKey(), path, now)
	flush = original
	ok(t, err)
	ok(t, o.Close())
	if stopped == nil {
		t.Fatal("control: there was no second save")
	}
	ok(t, os.WriteFile(path, stopped, 0o600))
	o = must[*Owner](t)(OpenOwner(path, owner, News{}, now))
	defer o.Close()
	raw, err := o.Renew(now)
	if err != nil {
		return // incomplete setup refused
	}
	list := must[*ownersList](t)(readList(raw, o.Company()))
	if len(list.Kept) == 0 {
		t.Fatal("interrupted setup resumed by signing a usable list with no kept owner device")
	}
}

func TestReviewDeviceNewsEventuallyCarriesEveryRemoval(t *testing.T) {
	c := start(t)
	admins := []ssh.Signer{c.ann, c.bob, key(t), key(t), key(t)}
	c.change(t, now, func(d *Draft) error {
		for _, k := range admins[2:] {
			if err := d.AddAdmin(k.PublicKey(), "additional admin"); err != nil {
				return err
			}
		}
		return nil
	})
	slices.SortFunc(admins, func(a, b ssh.Signer) int {
		return strings.Compare(keyText(a.PublicKey()), keyText(b.PublicKey()))
	})
	// Four admins each have a full, valid waiting set. A fifth has the
	// removal the device wants to bring inside its encrypted connection.
	for _, admin := range admins[:4] {
		raws := make([][]byte, MaxWaiting)
		for i := range raws {
			b := make([]byte, 32)
			b[0], b[1] = byte(i), byte(i>>8)
			raws[i] = must[[]byte](t)(removalKind.seal(removal{
				Company: c.Company(), Key: "SHA256:" + strings.TrimRight(b64std(b), "="),
			}, admin))
		}
		ok(t, c.Take(News{Removals: raws}, now))
	}
	ok(t, c.Take(News{Removals: [][]byte{c.removalBy(t, admins[4], c.dev.PublicKey())}}, now))
	mac := c.joins(t)
	for range 3 {
		n := must[News](t)(ReadNews(c.NewsFor(must[[]byte](t)(mac.Receipt(c.mac, nil, now))).Bytes()))
		ok(t, mac.Take(n, now))
	}
	p := c.grantBy(t, c.owner, now, nil)
	refused(t, c.ask(p, now), "an admin removed")
	if _, err := mac.CheckPermission(p, c.mac.PublicKey(), now); err == nil {
		t.Fatal("repeated device news never sent the fifth admin's removal")
	}
}

func TestReviewOverflowWarningSurvivesPlainRenewal(t *testing.T) {
	c := start(t)
	raws := make([][]byte, MaxWaiting+1)
	for i := range raws {
		b := make([]byte, 32)
		b[0], b[1] = byte(i), byte(i>>8)
		raws[i] = must[[]byte](t)(removalKind.seal(removal{
			Company: c.Company(), Key: "SHA256:" + strings.TrimRight(b64std(b), "="),
		}, c.ann))
	}
	_ = c.Take(News{Removals: raws}, now)
	if !c.receipt().More {
		t.Fatal("control: overflow was not recorded")
	}
	c.change(t, now, func(*Draft) error { return nil })
	r := must[*Receipt](t)(c.CheckReceipt(must[[]byte](t)(c.Receipt(c.mac, nil, now)), c.mac.PublicKey()))
	if !r.More {
		t.Fatal("plain renewal cleared the signed overflow warning without restoring the discarded removal")
	}
}

func TestReviewAnswerCannotBeAcceptedAfterInvitationExpiry(t *testing.T) {
	c := start(t)
	past := time.Now().Add(-2 * inviteLife)
	i := must[*Invite](t)(c.app.Invite(JoinMac, past))
	j := must[*Join](t)(Answer(i.Code(), key(t), "Mini", past))
	// The invitation was read on time, but the local confirmation was delayed
	// until after expiration. It must not establish company trust indefinitely.
	if _, err := j.Accept(CompanyCode(c.Company()), time.Now()); err == nil {
		t.Fatal("expired invitation established trust after delayed local confirmation")
	}
}

// Stop the first disk flush after the removal has been installed in memory.
// Existing input paths must already refuse I/O, even while persistence stalls.
func TestReviewE2RemovalStopsIOBeforeSaving(t *testing.T) {
	c := start(t)
	ok(t, c.KeepIn(filepath.Join(t.TempDir(), "trust")))
	cert := c.grantBy(t, c.ann, now, nil)
	p := must[*Pass](t)(c.Admit(cert, c.mac.PublicKey(), func() time.Time { return now }, time.Hour, func(error) {}))
	defer p.Close()
	if !p.Live() {
		t.Fatal("control: the connection did not start live")
	}
	raw := c.removalBy(t, c.bob, c.dev.PublicKey())
	entered, release := make(chan struct{}), make(chan struct{})
	oldFlush := flush
	var first atomic.Bool
	flush = func(f *os.File) error {
		if first.CompareAndSwap(false, true) {
			close(entered)
			<-release
		}
		return oldFlush(f)
	}
	done := make(chan error, 1)
	go func() { done <- c.Take(News{Removals: [][]byte{raw}}, now) }()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		close(release)
		<-done
		flush = oldFlush
		t.Fatal("did not reach the save")
	}
	answer := make(chan bool, 1)
	go func() { answer <- p.Live() }()
	live, answered := false, false
	select {
	case live = <-answer:
		answered = true
	case <-time.After(200 * time.Millisecond):
		// A gate that waits for the change to finish also prevents input.
	}
	close(release)
	err := <-done
	flush = oldFlush
	ok(t, err)
	if !answered {
		live = <-answer
	}
	if p.Live() {
		t.Fatal("control: removal did not end the connection after saving")
	}
	if live {
		t.Fatal("IO remains permitted after the removal was learned, while the disk save stalls")
	}
}

func TestReviewE2LiveCannotReviveAfterObservedExpiry(t *testing.T) {
	c := start(t)
	cert := c.grantBy(t, c.ann, now, nil)
	var clock atomic.Int64
	clock.Store(now.Unix())
	p := must[*Pass](t)(c.Admit(cert, c.mac.PublicKey(), func() time.Time { return time.Unix(clock.Load(), 0) }, time.Hour, func(error) {}))
	defer p.Close()
	if !p.Live() {
		t.Fatal("control: initial permission refused")
	}
	// A small backward clock correction after a piece of input saw expiry.
	clock.Store(now.Add(day).Unix())
	if p.Live() {
		t.Fatal("control: expired permission was live")
	}
	clock.Store(now.Add(day - time.Second).Unix())
	if p.Live() {
		t.Fatal("an already observed expiration was revived by setting the clock back one second")
	}
	refused(t, p.Start(func(*Permission) error { return nil }), "has ended")
	refused(t, c.ask(cert, now.Add(day-time.Second)), "has ended") // nor does it let a new connection in
}

func TestReviewE2ElapsedExpirationCannotBeReopened(t *testing.T) {
	c := start(t)
	cert := c.grantBy(t, c.ann, now, nil)
	// The wall clock is held one second short of the certificate end, as with
	// a small clock correction. The elapsed lifetime still expires.
	clock := now.Add(day - time.Second)
	ended := make(chan error, 1)
	p := must[*Pass](t)(c.Admit(cert, c.mac.PublicKey(), func() time.Time { return clock }, 20*time.Millisecond, func(err error) { ended <- err }))
	defer p.Close()
	select {
	case <-ended:
	case <-time.After(4 * time.Second):
		t.Fatal("control: connection did not end by elapsed time")
	}
	if _, err := c.CheckPermission(cert, c.mac.PublicKey(), clock); err == nil {
		t.Fatal("the elapsed expiration ended the connection but did not prevent a new one with the same certificate")
	}
}
