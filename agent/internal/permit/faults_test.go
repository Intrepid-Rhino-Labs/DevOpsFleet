package permit

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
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
