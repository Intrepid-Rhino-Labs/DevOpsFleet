// Tests from the third review, by two Claude sessions that had not seen how the code was made.
package permit

import (
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func review3Pass(t *testing.T, c *company) *Pass {
	t.Helper()
	cert := c.grantBy(t, c.ann, now, nil)
	return must[*Pass](t)(c.Admit(cert, c.mac.PublicKey(), func() time.Time { return now }, time.Hour, func(error) {}))
}

// The disk stalls while something harmless is saved (the daily list). A removal arrives meanwhile.
func TestReview3RemovalWaitsBehindAnEarlierSave(t *testing.T) {
	c := start(t)
	ok(t, c.KeepIn(filepath.Join(t.TempDir(), "trust")))
	p := review3Pass(t, c)
	list := must[[]byte](t)(c.app.Renew(now))
	raw := c.removalBy(t, c.bob, c.dev.PublicKey())
	entered, release := make(chan struct{}), make(chan struct{})
	old := flush
	var first atomic.Bool
	flush = func(f *os.File) error {
		if first.CompareAndSwap(false, true) {
			close(entered)
			<-release
		}
		return old(f)
	}
	one, two := make(chan error, 1), make(chan error, 1)
	go func() { one <- c.Take(News{List: list}, now) }()
	<-entered
	go func() { two <- c.Take(News{Removals: [][]byte{raw}}, now) }()
	time.Sleep(time.Second)
	live := p.Live()
	close(release)
	ok(t, <-one)
	ok(t, <-two)
	flush = old
	if p.Live() {
		t.Fatal("control: the removal doesn't end it at all")
	}
	if live {
		t.Fatal("1 s after the removal arrived input is still passed on, because an earlier save is stalled")
	}
}

// Saving fails, and each try takes a while. Every connection should end after the first try.
func TestReview3EachConnectionCostsAnotherFailedSave(t *testing.T) {
	c := start(t)
	ok(t, c.KeepIn(filepath.Join(t.TempDir(), "trust")))
	var ps []*Pass
	for range 8 {
		ps = append(ps, review3Pass(t, c))
	}
	list := must[[]byte](t)(c.app.Renew(now))
	const each = 250 * time.Millisecond
	old := flush
	var tries atomic.Int32
	flush = func(*os.File) error { tries.Add(1); time.Sleep(each); return errors.New("the disk fails") }
	from, done := time.Now(), make(chan error, 1)
	go func() { done <- c.Take(News{List: list}, now) }()
	for live := true; live; time.Sleep(5 * time.Millisecond) {
		live = false
		for _, p := range ps {
			live = live || p.Live()
		}
	}
	took := time.Since(from)
	<-done
	all := time.Since(from)
	flush = old
	if took > 3*each {
		t.Fatalf("the last of 8 connections went on for %v after the change, and the lock was held for %v: %d tries to save, %v each",
			took.Round(10*time.Millisecond), all.Round(10*time.Millisecond), tries.Load(), each)
	}
}
