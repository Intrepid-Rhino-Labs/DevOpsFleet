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
	maxTerminals = 16 // on one connection
	maxStrangers = 32 // connections that haven't signed in yet, so that a relay can't fill the Mac's memory with them
	maxPosts     = 4  // of news at once
	maxScreens   = 4  // on one connection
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

	posts atomic.Int32

	mu        sync.Mutex
	strangers []net.Conn // not signed in yet, oldest first

	host atomic.Pointer[ssh.Signer] // Key, showing the certificate an admin signed for it
}

// UseCertificate takes the certificate the Mac shows from now on: its first, or a new one after the admin who signed the
// last left. The Mac takes only one that the people it lets in would accept.
func (s *Server) UseCertificate(c *ssh.Certificate) error {
	if err := s.Trust.CheckMac(c, permit.MacName(s.Key.PublicKey()), s.now()); err != nil {
		return err
	}
	h, err := ssh.NewCertSigner(c, s.Key)
	if err != nil { // backstop: CheckMac has compared the key
		return err
	}
	s.host.Store(&h)
	return nil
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

func (s *Server) serve(nc net.Conn) {
	defer nc.Close()
	host := s.host.Load()
	if host == nil {
		s.logf("direct: this Mac has no certificate yet")
		return
	}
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
	cfg.AddHostKey(*host)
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
	// Asked again each time, so that an end date, a removal or a new admin list counts from then on.
	check := func() (*permit.Permission, error) { return s.Trust.CheckPermission(key, mac, s.now()) }

	done := make(chan struct{})
	defer close(done)
	go s.watch(sc, check, done)
	go ssh.DiscardRequests(reqs)

	var open, screens atomic.Int32
	var reading atomic.Bool
	for c := range chans {
		if t := c.ChannelType(); t != "session" && t != newsChannel && t != screenChannel {
			c.Reject(ssh.Prohibited, "this Mac opens only terminals and its screen")
			continue
		}
		p, err := check()
		if err != nil {
			c.Reject(ssh.Prohibited, err.Error())
			continue
		}
		if c.ChannelType() == newsChannel { // whatever the device may use: what it brings is signed
			if !reading.CompareAndSwap(false, true) {
				c.Reject(ssh.ResourceShortage, "one at a time")
				continue
			}
			go func() {
				defer reading.Store(false)
				s.hear(c)
			}()
			continue
		}
		if c.ChannelType() == screenChannel {
			if !p.May(permit.Screen) {
				c.Reject(ssh.Prohibited, "this permission doesn't include the screen")
				continue
			}
			if screens.Load() >= maxScreens {
				c.Reject(ssh.ResourceShortage, "too many screens")
				continue
			}
			screens.Add(1)
			go func() {
				defer screens.Add(-1)
				s.screen(c)
			}()
			continue
		}
		if !p.May(permit.Terminal) {
			c.Reject(ssh.Prohibited, "this permission doesn't include a terminal")
			continue
		}
		if open.Load() >= maxTerminals {
			c.Reject(ssh.ResourceShortage, "too many terminals")
			continue
		}
		open.Add(1)
		go func() {
			defer open.Add(-1)
			s.terminal(c)
		}()
	}
}

// watch ends a connection whose permission stops being good: at once when the Mac learns something new, and otherwise
// at the next look at the clock. That is looked at each time instead of setting one timer, because timers stand still
// while a Mac sleeps.
func (s *Server) watch(sc *ssh.ServerConn, check func() (*permit.Permission, error), done <-chan struct{}) {
	every := s.Recheck
	if every == 0 {
		every = 5 * time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		changed := s.Trust.Changed() // before the check, so that a change during it isn't missed
		if _, err := check(); err != nil {
			s.logf("direct: ended a connection: %v", err)
			sc.Close()
			return
		}
		select {
		case <-done:
			return
		case <-t.C:
		case <-changed:
		}
	}
}

// greet counts a connection that hasn't signed in. When there are too many the oldest goes, not the new one: a flood
// then can't keep out someone who signs in without delay.
func (s *Server) greet(nc net.Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.strangers = append(s.strangers, nc); len(s.strangers) > maxStrangers {
		s.strangers[0].Close()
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
func (s *Server) terminal(nc ssh.NewChannel) {
	c, reqs, err := nc.Accept()
	if err != nil {
		return
	}
	defer c.Close()
	var z *size
	var tty *os.File
	var ended chan struct{}
	var cmd *exec.Cmd
	for r := range reqs {
		ok := false
		switch r.Type {
		case "pty-req":
			if got, err := ptySize(r.Payload); err == nil && z == nil {
				z, ok = &got, true
			}
		case "window-change":
			var got size
			if ssh.Unmarshal(r.Payload, &got) == nil && tty != nil {
				ok = pty.Setsize(tty, got.win()) == nil
			}
		case "shell":
			if z == nil || tty != nil {
				break
			}
			cmd = term.LoginShell("direct")
			if tty, err = pty.StartWithSize(cmd, z.win()); err != nil {
				s.logf("direct: no shell: %v", err)
				r.Reply(false, nil)
				return
			}
			ok, ended = true, make(chan struct{})
			go run(c, cmd, tty, ended)
		}
		if r.WantReply {
			r.Reply(ok, nil)
		}
	}
	// The other side is gone, or the shell ended and run closed c.
	if cmd != nil {
		hangUp(cmd.Process.Pid, ended)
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
func run(c ssh.Channel, cmd *exec.Cmd, tty *os.File, ended chan struct{}) {
	go io.Copy(tty, c)
	io.Copy(c, tty)
	cmd.Wait()
	close(ended)
	code := cmd.ProcessState.ExitCode()
	if code < 0 {
		code = 255 // ended by a signal
	}
	c.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{uint32(code)}))
	c.Close()
}

// hangUp ends the shell and what it runs, as closing a terminal window does.
func hangUp(pid int, ended <-chan struct{}) {
	for _, sig := range []syscall.Signal{syscall.SIGHUP, syscall.SIGKILL} {
		select {
		case <-ended:
			return
		default:
			syscall.Kill(-pid, sig)
		}
		select {
		case <-ended:
			return
		case <-time.After(3 * time.Second):
		}
	}
}
