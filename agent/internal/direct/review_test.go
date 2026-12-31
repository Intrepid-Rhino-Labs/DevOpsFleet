//go:build darwin

// The tests that Codex wrote for its review of this package. Each failed before the fault it shows was put right.
package direct

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/permit"
	"golang.org/x/crypto/ssh"
)

// A scheduling pause after Live reads its first atomic value and before it
// reads the clock. A removal completes while that call is suspended.
func TestReviewE2InputCrossesCompletedRemoval(t *testing.T) {
	f := newFleet(t, permit.Terminal)
	g := &guest{s: f.srv}
	entered, release := make(chan struct{}), make(chan struct{})
	var pause atomic.Bool
	clock := func() time.Time {
		if pause.CompareAndSwap(true, false) {
			close(entered)
			<-release
		}
		return time.Now()
	}
	var err error
	g.pass, err = f.srv.Trust.Admit(f.grant, f.srv.Key.PublicKey(), clock, time.Hour, func(error) { g.end() })
	if err != nil {
		t.Fatal(err)
	}
	defer g.pass.Close()
	pause.Store(true)
	var delivered bytes.Buffer
	done := make(chan struct{})
	go func() {
		g.passIn(&delivered, strings.NewReader("queued input"))
		close(done)
	}()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		close(release)
		<-done
		t.Fatal("did not reach the input check")
	}
	news := f.removal(t)
	removed := make(chan error, 1)
	go func() { _, err := f.srv.TakeNews(news); removed <- err }()
	select {
	case err = <-removed:
	case <-time.After(200 * time.Millisecond):
		// A gate can serialize the input and the change. In that case
		// the change has not completed before the writer is released.
		close(release)
		<-done
		if err := <-removed; err != nil {
			t.Fatal(err)
		}
		return
	}
	close(release)
	<-done
	if err != nil {
		t.Fatal(err)
	}
	if g.pass.Live() {
		t.Fatal("control: removal did not invalidate the pass")
	}
	if delivered.Len() != 0 {
		t.Fatalf("passed %q to the writer after the removal completed", delivered.String())
	}
}

// SSH Channel.Close sends a close packet but does not wake a Read until the
// peer replies or the transport closes. Model a peer withholding that reply.
type reviewE2CloseWithoutReply struct {
	net.Conn
	closed chan struct{}
	first  atomic.Bool
}

func (c *reviewE2CloseWithoutReply) Close() error {
	if c.first.CompareAndSwap(false, true) {
		close(c.closed)
	}
	return nil
}

func (c *reviewE2CloseWithoutReply) SetDeadline(time.Time) error {
	return errors.New("deadline not supported")
}
func (c *reviewE2CloseWithoutReply) SetReadDeadline(time.Time) error {
	return errors.New("deadline not supported")
}
func (c *reviewE2CloseWithoutReply) SetWriteDeadline(time.Time) error {
	return errors.New("deadline not supported")
}

func TestReviewE2ClientHandshakeTimeoutDoesNotDependOnPeerClose(t *testing.T) {
	f := newFleet(t, permit.Terminal)
	old := handshakeTime
	handshakeTime = 50 * time.Millisecond
	defer func() { handshakeTime = old }()
	a, b := net.Pipe()
	defer b.Close()
	defer a.Close()
	wrapped := &reviewE2CloseWithoutReply{Conn: a, closed: make(chan struct{})}
	go io.Copy(io.Discard, b)
	done := make(chan error, 1)
	go func() {
		c, err := Connect(wrapped, f.onDevice, f.choice, f.device, f.grant)
		if c != nil {
			c.Close()
		}
		done <- err
	}()
	select {
	case <-wrapped.closed:
	case <-time.After(3 * time.Second):
		t.Fatal("handshake timer did not fire")
	}
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("connected to nothing")
		}
	case <-time.After(200 * time.Millisecond):
		a.Close()
		<-done
		t.Fatal("Connect is still blocked after its timeout when the relay withholds channel close")
	}
}

// A completed upload can be parked in the response phase indefinitely. Evicting
// its entry from the upload line does not release that handler or its buffers.
type reviewE2BlockedResponse struct {
	*httptest.ResponseRecorder
	entered chan<- struct{}
	release <-chan struct{}
}

func (w *reviewE2BlockedResponse) Write(p []byte) (int, error) {
	if w.Code == http.StatusOK {
		w.entered <- struct{}{}
		<-w.release
	}
	return w.ResponseRecorder.Write(p)
}

func TestReviewE2CompletedPostsEscapeLimit(t *testing.T) {
	f := newFleet(t, permit.Terminal)
	h := f.srv.News()
	entered, release := make(chan struct{}, maxPosts+1), make(chan struct{})
	done := make(chan struct{}, maxPosts+1)
	started := 0
	defer func() {
		close(release)
		for range started {
			<-done
		}
	}()
	for i := 0; i <= maxPosts; i++ {
		started++
		go func() {
			defer func() { done <- struct{}{} }()
			w := &reviewE2BlockedResponse{httptest.NewRecorder(), entered, release}
			h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(string((permit.News{}).Bytes()))))
		}()
		select {
		case <-entered:
		case <-time.After(300 * time.Millisecond):
			return // the number of stalled handlers is bounded
		}
	}
	t.Fatalf("%d completed uploads reached blocked response writes despite a limit of %d", started, maxPosts)
}

// The screen/news session uses ssh.Channel, whose Close is a protocol message.
// News must cancel the local read independently of whether the peer responds.
type reviewE2NewsChannel struct {
	*reviewE2CloseWithoutReply
}

func (c *reviewE2NewsChannel) CloseWrite() error { return nil }
func (c *reviewE2NewsChannel) SendRequest(string, bool, []byte) (bool, error) {
	return false, nil
}
func (c *reviewE2NewsChannel) Stderr() io.ReadWriter { return c }

type reviewE2NewChannel struct {
	ch *reviewE2NewsChannel
}

func (n reviewE2NewChannel) Accept() (ssh.Channel, <-chan *ssh.Request, error) {
	requests := make(chan *ssh.Request)
	close(requests)
	return n.ch, requests, nil
}
func (n reviewE2NewChannel) Reject(ssh.RejectionReason, string) error { return nil }
func (n reviewE2NewChannel) ChannelType() string                      { return newsChannel }
func (n reviewE2NewChannel) ExtraData() []byte                        { return nil }

func TestReviewE2NewsUploadTimeoutDoesNotDependOnPeerClose(t *testing.T) {
	f := newFleet(t, permit.Terminal)
	old := newsTime
	newsTime = 50 * time.Millisecond
	defer func() { newsTime = old }()
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	ch := &reviewE2NewsChannel{&reviewE2CloseWithoutReply{Conn: a, closed: make(chan struct{})}}
	// Send a prefix (without EOF), so the server also retains the upload buffer.
	done := make(chan struct{})
	g := &guest{s: f.srv, nc: a}
	oldChannel := channelTime
	channelTime = 50 * time.Millisecond
	defer func() { channelTime = oldChannel }()
	go func() { g.hear(reviewE2NewChannel{ch}); close(done) }()
	if _, err := b.Write([]byte("{\"list\":\"")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ch.closed:
	case <-time.After(3 * time.Second):
		t.Fatal("upload timer did not fire")
	}
	select {
	case <-done:
	case <-time.After(200 * time.Millisecond):
		a.Close()
		<-done
		t.Fatal("news upload still holds its read and buffer after its timeout")
	}
}

// The serving loop can reserve a screen, then lose its scheduling turn to
// a removal before the goroutine that opens the local service begins.
func TestReviewE2NoNewLocalScreenDialAfterRemoval(t *testing.T) {
	f := newFleet(t, permit.Screen)
	g := &guest{s: f.srv, device: ssh.FingerprintSHA256(f.device.PublicKey())}
	var err error
	g.pass, err = f.srv.Trust.Admit(f.grant, f.srv.Key.PublicKey(), time.Now, time.Hour, func(error) { g.end() })
	if err != nil {
		t.Fatal(err)
	}
	defer g.pass.Close()
	near, far := net.Pipe()
	defer near.Close()
	defer far.Close()
	called := false
	f.srv.Screen = func() (net.Conn, error) {
		called = true
		return near, nil
	}
	nc := reviewE2NewChannel{}
	leave := g.place(nc, permit.Screen, screens, "the screen")
	if leave == nil {
		t.Fatal("control: screen was refused before removal")
	}
	defer leave()
	if _, err := f.srv.TakeNews(f.removal(t)); err != nil {
		t.Fatal(err)
	}
	g.screen(nc)
	if called {
		t.Fatal("started a new local Screen Sharing connection after removal completed")
	}
}

// The terminal has already opened and the recheck ticker has not fired yet.
// Advancing the clock past its certificate must also gate window changes.
func TestReviewE2NoTerminalResizeAfterExpiry(t *testing.T) {
	f := newFleet(t, permit.Terminal)
	var ahead atomic.Int64
	f.srv.Now = func() time.Time { return time.Now().Add(time.Duration(ahead.Load())) }
	s, _, _ := terminal(t, f.connect(t))
	defer s.Close()
	resize := func() (bool, error) {
		return s.SendRequest("window-change", true, ssh.Marshal(size{Cols: 120, Rows: 40}))
	}
	if yes, err := resize(); err != nil || !yes {
		t.Fatalf("control: valid resize failed: %v, %v", yes, err)
	}
	ahead.Store(int64(2 * time.Hour))
	if yes, err := resize(); err == nil && yes {
		t.Fatal("terminal accepted a resize after its permission expired")
	}
}
