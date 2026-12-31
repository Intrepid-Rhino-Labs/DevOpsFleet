//go:build darwin

// Tests from the third review, by two Claude sessions that had not seen how the code was made.
package direct

import (
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/permit"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/term"
)

type review3Slow struct {
	in   chan struct{}
	done *atomic.Bool
}

func (s review3Slow) Write(b []byte) (int, error) {
	close(s.in)
	time.Sleep(50 * time.Millisecond)
	s.done.Store(true)
	return len(b), nil
}

// This should pass: no other test fails if the gate around a piece of input is taken away.
func TestReview3ARemovalWaitsForThePieceBeingWritten(t *testing.T) {
	f := newFleet(t, permit.Terminal)
	g := &guest{s: f.srv}
	var err error
	if g.pass, err = f.srv.Trust.Admit(f.grant, f.srv.Key.PublicKey(), time.Now, time.Hour, func(error) { g.end() }); err != nil {
		t.Fatal(err)
	}
	w := review3Slow{make(chan struct{}), new(atomic.Bool)}
	go g.passIn(w, strings.NewReader("x"))
	<-w.in
	take(t, f.srv.Trust, f.removal(t))
	if !w.done.Load() {
		t.Fatal("the removal returned while a piece was still being written")
	}
}

// Real terminals: what one device can do to the time that a removal holds the lock.
func TestReview3HowLongRealStuckTerminalsHoldTheLock(t *testing.T) {
	was := term.Shell
	term.Shell = "/bin/sh"
	defer func() { term.Shell = was }()
	f := newFleet(t, permit.Terminal)
	for range perDevice[connections] {
		_, in, until := terminal(t, f.connect(t))
		io.WriteString(in, "stty raw -echo; echo rea''dy; exec sleep 100\n")
		until("ready")
		go in.Write(make([]byte, 256<<10))
	}
	time.Sleep(time.Second)
	n := f.removal(t)
	from := time.Now()
	take(t, f.srv.Trust, n)
	took := time.Since(from)
	t.Logf("a removal of one device with %d stuck terminals held the lock for %v", perDevice[connections], took.Round(time.Millisecond))
	if took > 300*time.Millisecond {
		t.Fatal("too long")
	}
}
