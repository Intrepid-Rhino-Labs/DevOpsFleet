//go:build darwin

// Tests from the third review, by two Claude sessions that had not seen how the code was made.
package direct

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/permit"
	"golang.org/x/crypto/ssh"
)

func review3Count(s *Server) limits { s.room.mu.Lock(); defer s.room.mu.Unlock(); return s.room.all }

// The Mac's end is a stream of the tunnel itself: no deadlines, and Close only asks the relay, which doesn't answer.
func TestReview3StrangersOnATunnelStreamAreNeverLetGo(t *testing.T) {
	was := handshakeTime
	handshakeTime = 100 * time.Millisecond
	f := newFleet(t, permit.Terminal)
	const n = 3 * maxStrangers
	var over atomic.Int32
	var all sync.WaitGroup
	var far []net.Conn
	for range n {
		a, b := net.Pipe()
		far = append(far, b)
		go io.Copy(io.Discard, b)
		all.Go(func() {
			f.srv.serve(&reviewE2CloseWithoutReply{Conn: a, closed: make(chan struct{})})
			over.Add(1)
		})
	}
	time.Sleep(2 * time.Second)
	left := n - over.Load()
	for _, b := range far {
		b.Close()
	}
	all.Wait()
	handshakeTime = was
	if left > maxStrangers {
		t.Fatalf("%d of %d connections that never signed in are still held 2 s later, with a limit of %d and a handshake time of 100 ms", left, n, maxStrangers)
	}
}

func TestReview3ARemovedDeviceKeepsItsPlaceOnATunnelStream(t *testing.T) {
	f := newFleet(t, permit.Terminal)
	var under net.Conn
	f.wrap = func(c net.Conn) net.Conn {
		under = c
		return &reviewE2CloseWithoutReply{Conn: c, closed: make(chan struct{})}
	}
	f.connect(t)
	for end := time.Now().Add(3 * time.Second); review3Count(f.srv)[connections] != 1; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("control: it has no place")
		}
	}
	take(t, f.srv.Trust, f.removal(t))
	time.Sleep(2 * time.Second)
	left := review3Count(f.srv)[connections]
	under.Close()
	if left != 0 {
		t.Fatalf("%d place is still taken 2 s after the device was removed, and stays so until the relay closes the stream", left)
	}
}

// deaf stops handing on what comes in once hold is set, so its SSH never sees or answers a close.
type deaf struct {
	net.Conn
	hold atomic.Bool
	gone chan struct{}
	once sync.Once
}

func (d *deaf) Read(b []byte) (int, error) {
	n, err := d.Conn.Read(b)
	if d.hold.Load() {
		<-d.gone
	}
	return n, err
}
func (d *deaf) Close() error { d.once.Do(func() { close(d.gone) }); return d.Conn.Close() }

// Real SSH on both ends. This should pass: it checks the fix for finding 4, which the changed test no longer does.
func TestReview3ADeviceThatIgnoresACloseLosesItsConnection(t *testing.T) {
	wasC, wasN := channelTime, newsTime
	channelTime, newsTime = 300*time.Millisecond, 300*time.Millisecond
	defer func() { channelTime, newsTime = wasC, wasN }()
	for _, whole := range []bool{true, false} {
		f := newFleet(t, permit.Terminal)
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		a, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		b, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		ln.Close()
		served := make(chan struct{})
		go func() { f.srv.serve(b); close(served) }()
		d := &deaf{Conn: a, gone: make(chan struct{})}
		c, err := Connect(d, f.onDevice, f.choice, f.device, f.grant)
		if err != nil {
			t.Fatal(err)
		}
		ch, reqs, err := c.OpenChannel(newsChannel, nil)
		if err != nil {
			t.Fatal(err)
		}
		go ssh.DiscardRequests(reqs)
		d.hold.Store(true)
		if whole {
			ch.Write(permit.News{}.Bytes())
			ch.CloseWrite()
		} else {
			ch.Write([]byte("{"))
		}
		select {
		case <-served:
		case <-time.After(3 * time.Second):
			t.Errorf("whole %v: the Mac still holds the connection", whole)
		}
		if n := review3Count(f.srv); n != (limits{}) {
			t.Errorf("whole %v: places still taken: %v", whole, n)
		}
		d.Close()
	}
}

// One device has stuck input on each of its connections and is removed. Another device's removal comes right after.
func TestReview3StuckInputHoldsUpAnotherDevicesRemoval(t *testing.T) {
	f := newFleet(t, permit.Terminal)
	other := testKey(t)
	cert := f.permit(t, other, permit.Terminal)
	raw, err := f.onDevice.SignRemoval(other.PublicKey(), f.admin, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	first := make(chan struct{}, 100)
	for range perDevice[connections] {
		g := &guest{s: f.srv}
		if g.pass, err = f.srv.Trust.Admit(f.grant, f.srv.Key.PublicKey(), time.Now, time.Hour, func(error) { first <- struct{}{}; g.end() }); err != nil {
			t.Fatal(err)
		}
		w := stuck{make(chan struct{}), make(chan struct{})}
		defer close(w.out)
		r, rw := io.Pipe()
		go g.passIn(w, r)
		go rw.Write([]byte("x"))
		<-w.in
	}
	p, err := f.srv.Trust.Admit(cert, f.srv.Key.PublicKey(), time.Now, time.Hour, func(error) {})
	if err != nil {
		t.Fatal(err)
	}
	n := f.removal(t)
	go f.srv.TakeNews(n)
	<-first
	from := time.Now()
	go f.srv.TakeNews(permit.News{Removals: [][]byte{raw}})
	for p.Live() {
		time.Sleep(time.Millisecond)
	}
	if took := time.Since(from); took > 300*time.Millisecond {
		t.Fatalf("another device's input went on for %v after its removal arrived", took.Round(time.Millisecond))
	}
}

// The clock was an hour ahead when a device connected, and was then put right. That connection's early end is stated in
// the design. Here it takes away someone else's permission as well.
func TestReview3AClockPutRightStillEndsOthersPermissions(t *testing.T) {
	f := newFleet(t, permit.Terminal)
	other := testKey(t)
	cert, err := permit.Grant(f.admin, f.app.Company(), other.PublicKey(), f.srv.Key.PublicKey(), "x", []permit.Use{permit.Terminal}, time.Now(), time.Now().Add(30*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	var ahead atomic.Int64
	ahead.Store(int64(time.Hour - 3*time.Second))
	p, err := f.srv.Trust.Admit(f.grant, f.srv.Key.PublicKey(), func() time.Time { return time.Now().Add(time.Duration(ahead.Load())) }, 100*time.Millisecond, func(error) {})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	ahead.Store(0)
	if _, err := f.srv.Trust.CheckPermission(cert, f.srv.Key.PublicKey(), time.Now()); err != nil {
		t.Fatal("control:", err)
	}
	time.Sleep(4 * time.Second)
	if _, err := f.srv.Trust.CheckPermission(cert, f.srv.Key.PublicKey(), time.Now()); err != nil {
		t.Fatalf("with a right clock, a permission with 30 minutes left: %v", err)
	}
}
