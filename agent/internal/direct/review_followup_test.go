//go:build darwin

// The tests that Codex wrote when it checked the fixes. Each failed before. One more is left out: it wanted the local
// connection to Screen Sharing not even to be opened after a removal, but nothing is sent to it or shown from it then.
package direct

import (
	"bytes"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/permit"
)

func TestReviewF2StalledReceiptsKeepOutRemoval(t *testing.T) {
	f := newFleet(t, permit.Terminal)
	h := f.srv.News()
	old := newsTime
	newsTime = 200 * time.Millisecond
	defer func() { newsTime = old }()
	entered := make(chan struct{}, maxPosts)
	release := make(chan struct{})
	done := make(chan struct{}, maxPosts)
	started := 0
	defer func() {
		close(release)
		for range started {
			<-done
		}
	}()
	for range maxPosts {
		started++
		go func() {
			defer func() { done <- struct{}{} }()
			w := &reviewE2BlockedResponse{httptest.NewRecorder(), entered, release}
			h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(string((permit.News{}).Bytes()))))
		}()
		select {
		case <-entered:
		case <-time.After(3 * time.Second):
			t.Fatal("control: receipt did not reach its response writer")
		}
	}
	// A complete, independently delivered removal must still be applied.
	r := httptest.NewRecorder()
	h.ServeHTTP(r, httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(f.removal(t).Bytes())))
	if _, err := f.srv.Trust.CheckPermission(f.grant, f.srv.Key.PublicKey(), time.Now()); err == nil {
		t.Fatalf("four stalled receipt writes kept out a complete removal (HTTP %d); the removed device can still sign in", r.Code)
	}
}

func TestReviewF2ObservedExpiryIsLostWhenTheConnectionCloses(t *testing.T) {
	f := newFleet(t, permit.Terminal)
	end := int64(f.grant.ValidBefore)
	var now atomic.Int64
	now.Store(end - 1)
	clock := func() time.Time { return time.Unix(now.Load(), 0) }
	p, err := f.srv.Trust.Admit(f.grant, f.srv.Key.PublicKey(), clock, time.Hour, func(error) {})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if !p.Live() {
		t.Fatal("control: permission was not live")
	}
	now.Store(end)
	if p.Live() {
		t.Fatal("control: expiry did not stop input")
	}
	now.Store(end - 1)
	if _, err := f.srv.Trust.CheckPermission(f.grant, f.srv.Key.PublicKey(), clock()); err == nil {
		t.Error("a new admission was allowed after the live connection observed expiry")
	}
	p.Close() // the remote device disconnects before the periodic recheck
	if _, err := f.srv.Trust.CheckPermission(f.grant, f.srv.Key.PublicKey(), clock()); err == nil {
		t.Error("closing the expired pass lost the observed expiry and allowed another connection")
	}
}

func TestReviewF2OneEndingGuestDelaysAnotherRemovedGuest(t *testing.T) {
	f := newFleet(t, permit.Terminal)
	ending := make(chan int, 2)
	var guests [2]*guest
	var writes [2]stuck
	var writersDone [2]chan struct{}
	for i := range guests {
		g := &guest{s: f.srv}
		guests[i] = g
		var err error
		g.pass, err = f.srv.Trust.Admit(f.grant, f.srv.Key.PublicKey(), time.Now, time.Hour, func(error) {
			ending <- i
			g.end()
		})
		if err != nil {
			t.Fatal(err)
		}
		defer g.pass.Close()
		w := stuck{make(chan struct{}), make(chan struct{})}
		writes[i] = w
		writersDone[i] = make(chan struct{})
		go func() {
			g.passIn(w, strings.NewReader("first piece"))
			close(writersDone[i])
		}()
		defer func() { close(w.out); <-writersDone[i] }()
		select {
		case <-w.in:
		case <-time.After(3 * time.Second):
			t.Fatal("control: input did not reach its destination")
		}
	}
	removed := make(chan error, 1)
	n := f.removal(t)
	go func() { _, err := f.srv.TakeNews(n); removed <- err }()
	select {
	case first := <-ending:
		// The first revoked connection is waiting in end() with Trust.mu held.
		// The same removal invalidates both, but the second has not been visited.
		var delivered bytes.Buffer
		guests[1-first].passIn(&delivered, strings.NewReader("after the removal was learned"))
		if delivered.Len() != 0 {
			t.Errorf("the second removed guest forwarded %q while the first guest was ending", delivered.String())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("control: removal did not start ending guests")
	}
	select {
	case err := <-removed:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("removal did not finish")
	}
}

// The channel's Close is a packet write and can wait for the relay to read.
// In contrast, the physical transport can be closed locally.
type reviewF2StalledClose struct {
	*reviewE2NewsChannel
	entered chan struct{}
	release chan struct{}
}

func (c *reviewF2StalledClose) Close() error {
	close(c.entered)
	<-c.release
	return nil
}

func TestReviewF2ChannelShutdownDeadlineIncludesClosePacket(t *testing.T) {
	f := newFleet(t, permit.Terminal)
	old := channelTime
	channelTime = 50 * time.Millisecond
	defer func() { channelTime = old }()
	transport, other := net.Pipe()
	defer transport.Close()
	defer other.Close()
	// Unlike the stalled SSH channel, this records the local transport cut.
	cut := &reviewE2CloseWithoutReply{Conn: transport, closed: make(chan struct{})}
	g := &guest{s: f.srv, nc: cut}
	ch := &reviewF2StalledClose{entered: make(chan struct{}), release: make(chan struct{})}
	gone := make(chan struct{})
	done := make(chan struct{})
	go func() { g.shut(ch, gone); close(done) }()
	defer func() { close(ch.release); close(gone); <-done }()
	select {
	case <-ch.entered:
	case <-time.After(time.Second):
		t.Fatal("control: channel close was never attempted")
	}
	select {
	case <-cut.closed:
	case <-time.After(200 * time.Millisecond):
		t.Fatal("a stalled channel-close packet prevented the shutdown deadline from closing the transport")
	}
}
