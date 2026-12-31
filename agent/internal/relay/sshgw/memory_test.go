package sshgw

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

const webPort = 7682

// deaf stops reading when hold is set, so it never answers a close.
type deaf struct {
	net.Conn
	hold atomic.Bool
	gone chan struct{}
}

func (d *deaf) Read(b []byte) (int, error) {
	n, err := d.Conn.Read(b)
	if d.hold.Load() {
		<-d.gone
	}
	return n, err
}

type client struct {
	*ssh.Client
	deaf  *deaf
	chans <-chan ssh.NewChannel // what the relay opens
}

// gateway serves a Mac ("mac") that holds webPort and a login ("person") that may open it and run commands.
func gateway(t *testing.T, most int) (g *Gateway, join func(user string) *client) {
	t.Helper()
	key := func() ssh.Signer {
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		s, err := ssh.NewSignerFromKey(k)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	host := key()
	g = &Gateway{HostKey: host, Logf: t.Logf, most: most, Authorize: func(user string, _ ssh.PublicKey) (*Grant, error) {
		switch user {
		case "mac":
			return &Grant{Who: "machine:mac", Listen: PortSet(webPort)}, nil
		case "person":
			return &Grant{Who: "person", Open: PortSet(webPort), Exec: func(context.Context, string) ([]byte, int) { return []byte("ok"), 0 }}, nil
		}
		return nil, errors.New("no")
	}}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go g.Serve(ln)
	t.Cleanup(g.Close)
	return g, func(user string) *client {
		t.Helper()
		nc, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		d := &deaf{Conn: nc, gone: make(chan struct{})}
		sc, chans, reqs, err := ssh.NewClientConn(d, "relay", &ssh.ClientConfig{User: user, Auth: []ssh.AuthMethod{ssh.PublicKeys(key())},
			HostKeyCallback: ssh.FixedHostKey(host.PublicKey())})
		if err != nil {
			t.Fatal(err)
		}
		c := &client{ssh.NewClient(sc, nil, reqs), d, chans}
		t.Cleanup(func() { close(d.gone); c.Close() })
		if user == "mac" {
			if ok, _, err := c.SendRequest("tcpip-forward", true, ssh.Marshal(&forwardRequest{"localhost", webPort})); err != nil || !ok {
				t.Fatal(ok, err)
			}
		}
		return c
	}
}

func heap() int64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return int64(m.HeapAlloc)
}

func direct(c *client) (ssh.Channel, error) {
	ch, reqs, err := c.OpenChannel("direct-tcpip", ssh.Marshal(&directPayload{"localhost", webPort, "127.0.0.1", 1}))
	if err == nil {
		go ssh.DiscardRequests(reqs)
	}
	return ch, err
}

// A Mac, or a person's login, fills each stream and never answers when the relay closes it. What it sent isn't kept.
func TestWhatComesAfterTheRelayClosedIsntKept(t *testing.T) {
	const n, window = 40, 2 << 20
	for name, open := range map[string]func(t *testing.T) (who *client, chs []ssh.Channel, hangUp func()){
		"a Mac's stream": func(t *testing.T) (*client, []ssh.Channel, func()) {
			g, join := gateway(t, 0)
			mac := join("mac")
			var chs []ssh.Channel
			var ours []net.Conn
			for range n {
				got := make(chan ssh.Channel, 1)
				go func() {
					ch, reqs, _ := (<-mac.chans).Accept()
					go ssh.DiscardRequests(reqs)
					got <- ch
				}()
				c, err := g.Dial(webPort, Meta{})
				if err != nil {
					t.Fatal(err)
				}
				ours, chs = append(ours, c), append(chs, <-got)
			}
			return mac, chs, func() {
				for _, c := range ours {
					c.Close()
				}
			}
		},
		"a login's forward": func(t *testing.T) (*client, []ssh.Channel, func()) {
			_, join := gateway(t, 0)
			mac, person := join("mac"), join("person")
			hang := make(chan struct{})
			go func() {
				for nc := range mac.chans {
					ch, reqs, _ := nc.Accept()
					go ssh.DiscardRequests(reqs)
					go func() { <-hang; ch.Close() }()
				}
			}()
			var chs []ssh.Channel
			for range n {
				ch, err := direct(person)
				if err != nil {
					t.Fatal(err)
				}
				chs = append(chs, ch)
			}
			return person, chs, func() { close(hang) }
		},
		"a login's command": func(t *testing.T) (*client, []ssh.Channel, func()) {
			_, join := gateway(t, 0)
			person := join("person")
			var chs []ssh.Channel
			for range n {
				ch, reqs, err := person.OpenChannel("session", nil)
				if err != nil {
					t.Fatal(err)
				}
				go ssh.DiscardRequests(reqs)
				chs = append(chs, ch)
			}
			return person, chs, func() {
				for _, ch := range chs {
					ch.SendRequest("exec", false, ssh.Marshal(struct{ Command string }{"x"}))
				}
			}
		},
	} {
		for _, extended := range []bool{false, true} {
			t.Run(name+map[bool]string{true: ", extended data"}[extended], func(t *testing.T) {
				before := heap()
				who, chs, hangUp := open(t)
				who.deaf.hold.Store(true)
				hangUp()
				junk := make([]byte, 32<<10)
				var sent atomic.Int64
				for _, ch := range chs {
					w := io.Writer(ch)
					if extended {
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
					if sent.Load() >= n*(window-32<<10) && grew < 256<<10 { // the most that it can send unanswered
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
}

// soon tries f until it works.
func soon(t *testing.T, f func() error) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		err := f()
		if err == nil {
			return
		}
		if time.Now().After(end) {
			t.Fatal(err)
		}
	}
}

func TestOneConnectionHasOnlySoManyStreams(t *testing.T) {
	t.Parallel()
	g, join := gateway(t, 3)
	mac, person := join("mac"), join("person")
	go func() {
		for nc := range mac.chans {
			ch, reqs, _ := nc.Accept()
			go ssh.DiscardRequests(reqs)
			go func() { io.Copy(io.Discard, ch); ch.Close() }()
		}
	}()
	var ours []net.Conn
	for range 3 {
		c, err := g.Dial(webPort, Meta{})
		if err != nil {
			t.Fatal(err)
		}
		ours = append(ours, c)
	}
	if _, err := g.Dial(webPort, Meta{}); !errors.Is(err, ErrFull) {
		t.Fatal(err)
	}
	for _, c := range ours {
		c.Close()
	}
	// A login has its own limit, for forwards and commands together.
	var chs []ssh.Channel
	for range 2 {
		soon(t, func() error {
			ch, err := direct(person)
			if err == nil {
				chs = append(chs, ch)
			}
			return err
		})
	}
	s, reqs, err := person.OpenChannel("session", nil)
	if err != nil {
		t.Fatal(err)
	}
	go ssh.DiscardRequests(reqs)
	if _, err := direct(person); err == nil || !strings.Contains(err.Error(), "too many streams") {
		t.Fatal(err)
	}
	if _, _, err := person.OpenChannel("session", nil); err == nil || !strings.Contains(err.Error(), "too many streams") {
		t.Fatal(err)
	}
	for _, ch := range append(chs, s) {
		ch.Close()
	}
	for range 3 { // every place was given back
		soon(t, func() error { _, err := direct(person); return err })
	}
}

// A Mac that doesn't answer can't gather streams either, and one that it answers late is closed.
func TestAStreamThatIsntAnsweredCounts(t *testing.T) {
	t.Parallel()
	g, join := gateway(t, 1)
	mac := join("mac")
	if _, err := g.Dial(webPort, Meta{}); err == nil || !strings.Contains(err.Error(), "no answer") {
		t.Fatal(err)
	}
	if _, err := g.Dial(webPort, Meta{}); !errors.Is(err, ErrFull) {
		t.Fatal(err)
	}
	_, reqs, err := (<-mac.chans).Accept()
	if err != nil {
		t.Fatal(err)
	}
	ssh.DiscardRequests(reqs) // ends when the relay closes it
	go func() {
		for nc := range mac.chans {
			nc.Reject(ssh.ConnectionFailed, "refused by the Mac")
		}
	}()
	for range 3 { // and one that is refused gives its place back
		soon(t, func() error {
			if _, err := g.Dial(webPort, Meta{}); !strings.Contains(err.Error(), "refused by the Mac") {
				return err
			}
			return nil
		})
	}
}

// The Mac doesn't read, so the relay's write to it is stuck. Closing the stream still reaches the Mac.
func TestAStuckStreamIsClosedAllTheSame(t *testing.T) {
	t.Parallel()
	g, join := gateway(t, 1)
	mac, closed := join("mac"), make(chan struct{})
	go func() {
		_, reqs, _ := (<-mac.chans).Accept()
		ssh.DiscardRequests(reqs)
		close(closed)
	}()
	c, err := g.Dial(webPort, Meta{})
	if err != nil {
		t.Fatal(err)
	}
	var sent atomic.Int64
	go func() {
		for {
			n, err := c.Write(make([]byte, 32<<10))
			sent.Add(int64(n))
			if err != nil {
				return
			}
		}
	}()
	for was := int64(-1); was != sent.Load(); time.Sleep(200 * time.Millisecond) { // until it's stuck
		was = sent.Load()
	}
	c.Close()
	select {
	case <-closed:
	case <-time.After(closeGrace + 5*time.Second):
		t.Fatal("the Mac wasn't told")
	}
}

// A command that has finished counts until its login has closed it too.
func TestAFinishedCommandCountsUntilItsClosed(t *testing.T) {
	t.Parallel()
	g, join := gateway(t, 1)
	person := join("person")
	ch, reqs, err := person.OpenChannel("session", nil)
	if err != nil {
		t.Fatal(err)
	}
	go ssh.DiscardRequests(reqs)
	var r room
	g.mu.Lock()
	for c := range g.conns {
		r = c.room
	}
	g.mu.Unlock()
	person.deaf.hold.Store(true)
	if _, err := ch.SendRequest("exec", false, ssh.Marshal(struct{ Command string }{"x"})); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond) // the command takes no time at all
	if len(r) != 1 {
		t.Fatal("it doesn't count any more, and its login hasn't closed it")
	}
	person.Close()
	soon(t, func() error {
		if len(r) != 0 {
			return errors.New("it still counts after its connection ended")
		}
		return nil
	})
}
