//go:build darwin

package direct

import (
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/permit"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/term"
	"github.com/creack/pty"
	"golang.org/x/crypto/ssh"
)

const (
	maxStrangers = 32 // connections that haven't signed in yet, so that a relay can't fill the Mac's memory with them
	maxPosts     = 4  // of news at once
	pieceIn      = 1 << 10
	pieceOut     = 32 << 10
)

// Server is the Mac's end. The relay's stream leads to it in place of the Mac's own SSH server.
type Server struct {
	Key   ssh.Signer // the Mac's
	Trust *permit.Trust
	Logf  func(format string, args ...any)

	// Screen opens this Mac's own Screen Sharing, which then asks for a sign-in of its own. Without it no screen is offered.
	Screen func() (net.Conn, error)

	Now     func() time.Time // time.Now, unless a test says otherwise
	Recheck time.Duration    // how often an open connection's permission is checked again; 5 s if 0

	room          room
	posts         line
	work, answers chan struct{} // news being taken in, and being answered
	once          sync.Once

	mu        sync.Mutex
	strangers []net.Conn // not signed in yet, oldest first
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Server) logf(format string, args ...any) {
	if s.Logf != nil {
		s.Logf(format, args...)
	}
}

// Serve answers connections on ln until it closes.
func (s *Server) Serve(ln net.Listener) error {
	for {
		nc, err := ln.Accept()
		if err != nil {
			return err
		}
		go s.serve(nc)
	}
}

// guest is one device's connection.
type guest struct {
	s      *Server
	nc     net.Conn
	pass   *permit.Pass
	device string

	mu   sync.Mutex
	over bool
	ends map[int]func() // cuts off each terminal and screen, without waiting
	n    int

	in map[*sync.Mutex]bool // one for each terminal and screen, held while a piece of input is checked and written
}

// handOver is how long the end of a connection waits for a piece of input that is just being written.
const handOver = 100 * time.Millisecond

// during has cut called when the connection ends, or at once if it has. Forget is for one that is over by itself.
func (g *guest) during(cut func()) (forget func()) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.over {
		cut()
		return func() {}
	}
	if g.ends == nil {
		g.ends = map[int]func(){}
	}
	g.n++
	n := g.n
	g.ends[n] = cut
	return func() { g.mu.Lock(); delete(g.ends, n); g.mu.Unlock() }
}

func (g *guest) end() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.over = true
	for _, cut := range g.ends {
		cut()
	}
	g.ends = nil
	// A piece that was checked just before this may not be written yet. One that takes longer is stuck in a write that
	// began before, and what it was written to is cut off now.
	until := time.Now().Add(handOver)
	for gate := range g.in {
		for !gate.TryLock() {
			if time.Now().After(until) {
				return
			}
			time.Sleep(50 * time.Microsecond)
		}
		gate.Unlock()
	}
}

var channelTime = 5 * time.Second

// shut closes c and waits until the device has closed it too, which is when its memory is freed: gone is closed then. A
// device that doesn't answer loses its connection.
func (g *guest) shut(c ssh.Channel, gone <-chan struct{}) {
	go c.Close() // a stalled relay can hold this up too
	select {
	case <-gone:
	case <-time.After(channelTime):
		g.s.logf("direct: ended a connection: the device doesn't close what is over")
		go g.nc.Close()
		<-gone
	}
}

// discard answers no requests, and says when the channel is gone.
func discard(reqs <-chan *ssh.Request) (gone chan struct{}) {
	gone = make(chan struct{})
	go func() { ssh.DiscardRequests(reqs); close(gone) }()
	return gone
}

// passIn passes on what goes in to a terminal or a screen, a piece at a time, and only while the connection is
// permitted. What is still waiting when it ends is thrown away.
func (g *guest) passIn(to io.Writer, from io.Reader) {
	gate := new(sync.Mutex)
	g.mu.Lock()
	if g.in == nil {
		g.in = map[*sync.Mutex]bool{}
	}
	g.in[gate] = true
	g.mu.Unlock()
	defer func() { g.mu.Lock(); delete(g.in, gate); g.mu.Unlock() }()
	g.pieces(from, pieceIn, func(b []byte) error {
		gate.Lock()
		defer gate.Unlock()
		if !g.pass.Live() {
			return errOver
		}
		_, err := to.Write(b)
		return err
	})
}

// passOut is the same for what comes out.
func (g *guest) passOut(to io.Writer, from io.Reader) {
	g.pieces(from, pieceOut, func(b []byte) error {
		if !g.pass.Live() {
			return errOver
		}
		_, err := to.Write(b)
		return err
	})
}

var errOver = errors.New("the permission has ended")

func (g *guest) pieces(from io.Reader, size int, pass func([]byte) error) {
	b := make([]byte, size)
	for {
		n, err := from.Read(b)
		if pass(b[:n]) != nil || err != nil {
			return
		}
	}
}

func (s *Server) serve(nc net.Conn) {
	defer nc.Close()
	mac := s.Key.PublicKey()
	type shown struct{}
	cfg := &ssh.ServerConfig{MaxAuthTries: 3, ServerVersion: "SSH-2.0-fleet",
		PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if _, err := s.Trust.CheckPermission(k, mac, s.now()); err != nil {
				s.logf("direct: refused a device: %v", err)
				return nil, err
			}
			return &ssh.Permissions{ExtraData: map[any]any{shown{}: k}}, nil
		}}
	cfg.AddHostKey(s.Key)
	s.greet(nc)
	nc.SetDeadline(time.Now().Add(handshakeTime))
	sc, chans, reqs, err := ssh.NewServerConn(nc, cfg)
	s.known(nc)
	if err != nil {
		return
	}
	defer sc.Close()
	nc.SetDeadline(time.Time{})
	key := sc.Permissions.ExtraData[shown{}].(ssh.PublicKey)
	g := &guest{s: s, nc: nc, device: ssh.FingerprintSHA256(key.(*ssh.Certificate).Key)}
	defer g.end()
	every := s.Recheck
	if every == 0 {
		every = 5 * time.Second
	}
	// Whatever ends the permission also cuts off what runs under it, before anything else can happen.
	g.pass, err = s.Trust.Admit(key, mac, s.now, every, func(why error) {
		s.logf("direct: ended a connection: %v", why)
		g.end()
		go nc.Close() // it may wait for a relay that has stopped reading, and nothing else may wait for that
	})
	if err != nil { // backstop: it was good a moment ago, when the device signed in
		s.logf("direct: refused a device: %v", err)
		return
	}
	defer g.pass.Close()
	var leave func()
	err = g.pass.Start(func(p *permit.Permission) error {
		leave, err = s.room.take(connections, g.device, p.Kept)
		return err
	})
	if err != nil {
		s.logf("direct: refused a device: %v", err)
		return
	}
	defer leave()
	go ssh.DiscardRequests(reqs)

	var reading atomic.Bool
	for c := range chans {
		switch c.ChannelType() {
		case newsChannel: // whatever the device may use: what it brings is signed
			if !g.pass.Live() {
				c.Reject(ssh.Prohibited, "the permission has ended")
				continue
			}
			if !reading.CompareAndSwap(false, true) {
				c.Reject(ssh.ResourceShortage, "one at a time")
				continue
			}
			go func() {
				defer reading.Store(false)
				g.hear(c)
			}()
		case screenChannel:
			if leave := g.place(c, permit.Screen, screens, "the screen"); leave != nil {
				go func() { defer leave(); g.screen(c) }()
			}
		case "session":
			if leave := g.place(c, permit.Terminal, terminals, "a terminal"); leave != nil {
				go func() { defer leave(); g.terminal(c) }()
			}
		default:
			c.Reject(ssh.Prohibited, "this Mac opens only terminals and its screen")
		}
	}
}

// place finds room for one terminal or screen, or says why not and gives back nil.
func (g *guest) place(c ssh.NewChannel, use permit.Use, what int, name string) (leave func()) {
	err := g.pass.Start(func(p *permit.Permission) (err error) {
		if !p.May(use) {
			return errors.New("this permission doesn't include " + name)
		}
		leave, err = g.s.room.take(what, g.device, p.Kept)
		return err
	})
	if err != nil {
		c.Reject(ssh.Prohibited, err.Error())
		return nil
	}
	return leave
}

// greet counts a connection that hasn't signed in. When there are too many the oldest goes, not the new one: a flood
// then can't keep out someone who signs in without delay.
func (s *Server) greet(nc net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.strangers = append(s.strangers, nc); len(s.strangers) > maxStrangers {
		go s.strangers[0].Close()
		s.strangers = slices.Delete(s.strangers, 0, 1)
	}
}

func (s *Server) known(nc net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.strangers = slices.DeleteFunc(s.strangers, func(c net.Conn) bool { return c == nc })
}

type size struct{ Cols, Rows, Width, Height uint32 }

func (z size) win() *pty.Winsize {
	return &pty.Winsize{Cols: uint16(max(2, min(z.Cols, 1000))), Rows: uint16(max(2, min(z.Rows, 1000)))}
}

// terminal runs one login shell on c. It takes the requests a terminal needs and no others: no commands, no
// environment, no subsystems and no forwarding.
func (g *guest) terminal(nc ssh.NewChannel) {
	c, reqs, err := nc.Accept()
	if err != nil { // backstop: the connection is gone
		return
	}
	defer c.Close()
	var z *size
	var tty *os.File
	var ended chan struct{}
	var cmd *exec.Cmd
	forget := func() {}
	for r := range reqs {
		ok := false
		switch r.Type {
		case "pty-req":
			if got, err := ptySize(r.Payload); err == nil && z == nil {
				z, ok = &got, true
			}
		case "window-change":
			var got size
			if ssh.Unmarshal(r.Payload, &got) == nil && tty != nil && g.pass.Live() {
				ok = pty.Setsize(tty, got.win()) == nil
			}
		case "shell":
			if z == nil || tty != nil {
				break
			}
			sh := term.LoginShell("direct")
			// Checked and started in one go: the permission may have ended since the terminal was opened.
			err := g.pass.Start(func(*permit.Permission) (err error) {
				if tty, err = pty.StartWithSize(sh, z.win()); err != nil {
					return err
				}
				cmd, ended = sh, make(chan struct{})
				// When the permission ends the shell gets no time of its own, or it could still read what was typed before.
				// With its shell gone macOS takes the terminal away from everything in it, and hangs up on what runs there.
				forget = g.during(func() {
					hangUp(sh.Process.Pid, ended, syscall.SIGHUP)
					hangUp(sh.Process.Pid, ended, syscall.SIGKILL)
				})
				return nil
			})
			if err != nil {
				g.s.logf("direct: no shell: %v", err)
				r.Reply(false, nil)
				c.Close() // and it goes on counting until the device closes it too
				continue
			}
			ok = true
			go g.run(c, cmd, tty, ended)
		}
		if r.WantReply {
			r.Reply(ok, nil)
		}
	}
	// The other side is gone, or the shell ended and run closed c.
	if cmd != nil {
		endShell(cmd.Process.Pid, ended)
		forget()
		tty.Close() // only here, after the last resize: a resize must never reach a file number used again
	}
}

func ptySize(payload []byte) (size, error) {
	var p struct {
		Term                      string
		Cols, Rows, Width, Height uint32
		Modes                     string
	}
	if err := ssh.Unmarshal(payload, &p); err != nil {
		return size{}, errors.New("bad pty-req")
	}
	return size{p.Cols, p.Rows, p.Width, p.Height}, nil
}

// run carries the shell's input and output until it ends, then says how it ended. A slow reader slows the shell down.
func (g *guest) run(c ssh.Channel, cmd *exec.Cmd, tty *os.File, ended chan struct{}) {
	go g.passIn(tty, c)
	g.passOut(c, tty)
	cmd.Wait()
	close(ended)
	code := cmd.ProcessState.ExitCode()
	if code < 0 {
		code = 255 // ended by a signal
	}
	c.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{uint32(code)}))
	c.Close()
}

// hangUp signals the shell and what it runs, unless it has ended.
func hangUp(pid int, ended <-chan struct{}, sig syscall.Signal) {
	select {
	case <-ended:
	default:
		syscall.Kill(-pid, sig)
	}
}

// endShell ends the shell and what it runs, as closing a terminal window does.
func endShell(pid int, ended <-chan struct{}) {
	for _, sig := range []syscall.Signal{syscall.SIGHUP, syscall.SIGKILL} {
		hangUp(pid, ended, sig)
		select {
		case <-ended:
			return
		case <-time.After(3 * time.Second):
		}
	}
}
