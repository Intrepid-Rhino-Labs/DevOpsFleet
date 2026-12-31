package tunnel

import (
	"context"
	"io"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// deaf stops reading when hold is set, so it never answers a close.
type deaf struct {
	net.Conn
	hold *atomic.Bool
	gone chan struct{}
}

func (d deaf) Read(b []byte) (int, error) {
	n, err := d.Conn.Read(b)
	if d.hold.Load() {
		<-d.gone
	}
	return n, err
}

func heap() int64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return int64(m.HeapAlloc)
}

// The relay fills each stream and never answers when this Mac hangs up. What it sent isn't kept.
func TestWhatComesAfterHangingUpIsntKept(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	was := LocalSSH
	LocalSSH = ln.Addr().String()
	defer func() { LocalSSH = was }()
	for name, c := range map[string]struct {
		port   uint32
		stderr bool
	}{"ssh": {2223, false}, "web": {7682, false}, "ssh, extended data": {2223, true}, "web, extended data": {7682, true}} {
		t.Run(name, func(t *testing.T) {
			relay, cfg, signer := setup(t, 2223, 7682, 5902)
			hold, gone := new(atomic.Bool), make(chan struct{})
			relay.mu.Lock()
			relay.wrap = func(nc net.Conn) net.Conn { return deaf{nc, hold, gone} }
			relay.mu.Unlock()
			ctx, cancel := context.WithCancel(context.Background())
			over := make(chan struct{})
			go func() { defer close(over); Run(ctx, cfg, signer, http.NotFoundHandler(), func(State) {}) }()
			defer func() { cancel(); close(gone); <-over }()
			<-relay.ready
			const n, window = 40, 2 << 20
			before := heap()
			var chs []ssh.Channel
			for range n {
				ch, err := relay.open(c.port)
				if err != nil {
					t.Fatal(err)
				}
				chs = append(chs, ch)
			}
			hold.Store(true)
			junk := []byte(strings.Repeat("x", 32<<10)) // not HTTP, so the web handler hangs up too
			var sent atomic.Int64
			for _, ch := range chs {
				w := io.Writer(ch)
				if c.stderr {
					ch.Write([]byte("x\r\n\r\n"))
					w = ch.Stderr()
				}
				go func() {
					for {
						k, err := w.Write(junk)
						sent.Add(int64(k))
						if err != nil {
							return
						}
					}
				}()
			}
			for end := time.Now().Add(20 * time.Second); ; time.Sleep(100 * time.Millisecond) {
				grew := (heap() - before) / n
				all := sent.Load() >= n*(window-32<<10) // the most that it can send unanswered
				if all && grew < 256<<10 {
					t.Logf("%d KB for each stream", grew>>10)
					return
				}
				if time.Now().After(end) {
					t.Fatalf("%d KB for each stream, after %d KB were sent on each", grew>>10, sent.Load()/n>>10)
				}
			}
		})
	}
}

// Beyond maxStreams a stream is turned away, until another is closed.
func TestOnlySoManyStreamsAtOnce(t *testing.T) {
	was, wasSSH := maxStreams, LocalSSH
	defer func() { maxStreams, LocalSSH = was, wasSSH }()
	maxStreams = 3
	ln, err := net.Listen("tcp", "127.0.0.1:0") // takes connections and says nothing
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(io.Discard, c); c.Close() }()
		}
	}()
	LocalSSH = ln.Addr().String()
	relay, cfg, signer := setup(t, 2223, 7682, 5902)
	ctx, cancel := context.WithCancel(context.Background())
	over := make(chan struct{})
	go func() { defer close(over); Run(ctx, cfg, signer, http.NotFoundHandler(), func(State) {}) }()
	defer func() { cancel(); <-over }()
	<-relay.ready
	for _, port := range []uint32{2223, 7682} {
		var chs []ssh.Channel
		for _, p := range []uint32{2223, 7682, 2223} {
			ch, err := relay.open(p)
			for end := time.Now().Add(5 * time.Second); err != nil && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
				ch, err = relay.open(p) // those of the round before may still be closing
			}
			if err != nil {
				t.Fatal(err)
			}
			chs = append(chs, ch)
		}
		if _, err := relay.open(port); err == nil || !strings.Contains(err.Error(), "too many streams") {
			t.Fatalf("port %d: %v", port, err)
		}
		for _, ch := range chs {
			ch.Close()
		}
	}
}

// more has something to read again after it said that it had no more.
type more struct {
	mu   sync.Mutex
	left []string
	read chan string
}

func (m *more) Read(b []byte) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.left) == 0 {
		return 0, io.EOF
	}
	s := m.left[0]
	m.left = m.left[1:]
	if s == "" {
		return 0, io.EOF
	}
	m.read <- s
	return copy(b, s), nil
}

func TestDiscardGoesOnAfterAnEOF(t *testing.T) {
	m, gone, over := &more{left: []string{"a", "", "b"}, read: make(chan string, 2)}, make(chan struct{}), make(chan struct{})
	go func() { discard(m, gone); close(over) }()
	for _, want := range []string{"a", "b"} {
		select {
		case got := <-m.read:
			if got != want {
				t.Fatal(got)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("it stopped reading before " + want)
		}
	}
	close(gone)
	select {
	case <-over:
	case <-time.After(5 * time.Second):
		t.Fatal("it goes on after the stream is gone")
	}
}
