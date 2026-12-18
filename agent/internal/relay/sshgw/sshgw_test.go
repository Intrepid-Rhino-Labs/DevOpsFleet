//go:build darwin

// These tests run the agent's own enrollment and tunnel code against the relay, and that code builds
// only for macOS.

package sshgw

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/config"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/tunnel"
	"golang.org/x/crypto/ssh"
)

func signer(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func keyLine(s ssh.Signer) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey())))
}

// echo serves a TCP echo that first says hello, as a stand-in for the Mac's sshd or Screen Sharing.
func echo(t *testing.T, hello string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.WriteString(c, hello+"\n")
				io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().String()
}

// world is a gateway with one Mac's agent tunnelled into it, through the agent's real tunnel code.
type world struct {
	t      *testing.T
	g      *Gateway
	addr   string
	host   ssh.Signer
	mu     sync.Mutex
	keys   map[string]*Grant // authorized key line + user -> grant
	cancel []context.CancelFunc
}

func newWorld(t *testing.T) *world {
	w := &world{t: t, host: signer(t), keys: map[string]*Grant{}}
	w.g = &Gateway{HostKey: w.host, Logf: t.Logf, Authorize: func(user string, key ssh.PublicKey) (*Grant, error) {
		w.mu.Lock()
		defer w.mu.Unlock()
		if g := w.keys[user+" "+strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))]; g != nil {
			return g, nil
		}
		return nil, errors.New("no")
	}}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	w.addr = ln.Addr().String()
	go w.g.Serve(ln)
	t.Cleanup(func() {
		for _, c := range w.cancel {
			c()
		}
		w.g.Close()
	})
	tunnel.LocalSSH = echo(t, "SSH-2.0-mac")
	tunnel.LocalVNC = echo(t, "RFB 003.008")
	return w
}

func (w *world) allow(user string, s ssh.Signer, g *Grant) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if g == nil {
		delete(w.keys, user+" "+keyLine(s))
	} else {
		w.keys[user+" "+keyLine(s)] = g
	}
}

var studio = config.Ports{SSH: 2223, Web: 7682, VNC: 5902}

// mac starts the agent's tunnel for a Mac with key s, and returns a func that stops it.
func (w *world) mac(s ssh.Signer) func() {
	host, port, _ := net.SplitHostPort(w.addr)
	p, _ := strconv.Atoi(port)
	cfg := &config.Config{ID: "studio", Mode: config.ModeNative, Ports: studio, AgentKey: "k",
		Relay: config.Relay{Host: host, Port: p, User: "tunnel", HostKey: keyLine(w.host)}}
	web := http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(rw, "agent saw %s %s", r.URL.Path, r.Header.Get("X-Fleet-Agent-Key"))
	})
	ctx, cancel := context.WithCancel(context.Background())
	w.cancel = append(w.cancel, cancel)
	go tunnel.Run(ctx, cfg, s, web, func(tunnel.State) {})
	return cancel
}

func (w *world) waitOnline(port int, want bool) {
	w.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for w.g.Online(port) != want {
		if time.Now().After(deadline) {
			w.t.Fatalf("port %d online = %v, want %v", port, !want, want)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func macGrant() *Grant {
	return &Grant{Who: "machine:studio", Listen: PortSet(studio.SSH, studio.Web, studio.VNC)}
}

func readLine(t *testing.T, c net.Conn) string {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	l, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return strings.TrimSpace(l)
}

func TestAMacsTunnelServesItsPortsThroughTheGateway(t *testing.T) {
	w := newWorld(t)
	k := signer(t)
	w.allow("tunnel", k, macGrant())
	w.mac(k)
	w.waitOnline(studio.Web, true)

	// The web port: an HTTP request reaches the agent's handler.
	c, err := w.g.Dial(studio.Web, Meta{Kind: "web"})
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest("GET", "http://relay/studio/status", nil)
	req.Header.Set("X-Fleet-Agent-Key", "k")
	req.Write(c)
	res, err := http.ReadResponse(bufio.NewReader(c), req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	c.Close()
	if string(body) != "agent saw /studio/status k" {
		t.Fatalf("web body = %q", body)
	}

	// The VNC port reaches Screen Sharing, and the open stream is listed until it ends.
	v, err := w.g.Dial(studio.VNC, Meta{Kind: "web", From: "198.51.100.7"})
	if err != nil {
		t.Fatal(err)
	}
	if l := readLine(t, v); l != "RFB 003.008" {
		t.Fatalf("vnc said %q", l)
	}
	ss := w.g.Streams(studio.VNC)
	if len(ss) != 1 || ss[0].Kind != "web" || ss[0].From != "198.51.100.7" {
		t.Fatalf("streams = %+v", ss)
	}
	if ended, _ := w.g.EndStream(studio.VNC, ss[0].ID); !ended {
		t.Fatal("not ended")
	}
	v.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := v.Read(make([]byte, 1)); err == nil {
		t.Fatal("an ended stream still reads")
	}
	if len(w.g.Streams(studio.VNC)) != 0 {
		t.Fatal("ended stream still listed")
	}
	if _, err := w.g.Dial(5999, Meta{}); !errors.Is(err, ErrOffline) {
		t.Fatalf("a port nobody holds: %v", err)
	}
}

func TestAMacMayHoldOnlyItsOwnPorts(t *testing.T) {
	w := newWorld(t)
	k := signer(t)
	g := macGrant()
	delete(g.Listen, studio.VNC) // say the Mac may not offer its screen
	w.allow("tunnel", k, g)
	w.mac(k)
	time.Sleep(500 * time.Millisecond)
	if w.g.Online(studio.Web) || w.g.Online(studio.SSH) {
		t.Fatal("a refused forward must fail the whole session, as the agent expects")
	}
	other := signer(t)
	w.mac(other) // a key nobody allowed
	time.Sleep(300 * time.Millisecond)
	if len(w.g.Connected()) != 0 {
		t.Fatalf("connected: %v", w.g.Connected())
	}
}

// adminDial opens a direct-tcpip forward through the gateway as an SSH client would with -L or -J.
func adminDial(t *testing.T, w *world, user string, k ssh.Signer, port int) (net.Conn, *ssh.Client, error) {
	t.Helper()
	client, err := ssh.Dial("tcp", w.addr, &ssh.ClientConfig{User: user, Auth: []ssh.AuthMethod{ssh.PublicKeys(k)},
		HostKeyCallback: ssh.FixedHostKey(w.host.PublicKey()), Timeout: 5 * time.Second})
	if err != nil {
		return nil, nil, err
	}
	c, err := client.Dial("tcp", "localhost:"+strconv.Itoa(port))
	return c, client, err
}

func TestLoginsOpenOnlyTheirPortsAndGetNoShell(t *testing.T) {
	w := newWorld(t)
	mk := signer(t)
	w.allow("tunnel", mk, macGrant())
	w.mac(mk)
	w.waitOnline(studio.SSH, true)

	ak := signer(t)
	w.allow("admin", ak, &Grant{Who: "person:owner", Open: PortSet(studio.SSH, studio.VNC)})
	c, client, err := adminDial(t, w, "admin", ak, studio.SSH)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if l := readLine(t, c); l != "SSH-2.0-mac" {
		t.Fatalf("ssh port said %q", l)
	}
	if _, err := client.Dial("tcp", "localhost:"+strconv.Itoa(studio.Web)); err == nil {
		t.Fatal("the web port isn't open to this key")
	}
	if _, err := client.Dial("tcp", "example.com:22"); err == nil {
		t.Fatal("only localhost ports")
	}
	if s, err := client.NewSession(); err == nil {
		s.Close()
		t.Fatal("a session (shell) must be refused")
	}
	if _, _, err := adminDial(t, w, "tunnel", ak, studio.SSH); err == nil {
		t.Fatal("the admin key under another login")
	}
}

func TestANativeShareEndsWithItsLogin(t *testing.T) {
	w := newWorld(t)
	mk := signer(t)
	w.allow("tunnel", mk, macGrant())
	w.mac(mk)
	w.waitOnline(studio.VNC, true)
	ak := signer(t)
	w.allow("admin", ak, &Grant{Who: "person:owner", Open: PortSet(studio.VNC)})
	c, client, err := adminDial(t, w, "admin", ak, studio.VNC)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	readLine(t, c)
	ss := w.g.Streams(studio.VNC)
	if len(ss) != 1 || ss[0].Kind != "native" {
		t.Fatalf("streams = %+v", ss)
	}
	if ended, closed := w.g.EndStream(studio.VNC, ss[0].ID); !ended || !closed {
		t.Fatalf("ended %v closed %v", ended, closed)
	}
	if err := client.Wait(); err == nil {
		t.Log("closed")
	}
	if _, err := client.Dial("tcp", "localhost:"+strconv.Itoa(studio.VNC)); err == nil {
		t.Fatal("the login that carried the share must be closed")
	}
	if !w.g.Online(studio.VNC) {
		t.Fatal("the Mac's own tunnel stays up")
	}
}

func TestDropAndRecheckCloseAccessAtOnce(t *testing.T) {
	w := newWorld(t)
	mk := signer(t)
	w.allow("tunnel", mk, macGrant())
	w.mac(mk)
	w.waitOnline(studio.Web, true)

	// A lease holder's port is taken away while its stream is open: the stream ends, the login stays.
	hk := signer(t)
	w.allow("slots", hk, &Grant{Who: "consumer:ci", Open: PortSet(studio.SSH)})
	c, client, err := adminDial(t, w, "slots", hk, studio.SSH)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	readLine(t, c)
	w.allow("slots", hk, &Grant{Who: "consumer:ci", Open: PortSet()})
	w.g.Recheck()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("a stream to a port taken away still reads")
	}

	// The Mac is revoked: its key is refused now, so Recheck closes its tunnel, and it can't come back.
	w.allow("tunnel", mk, nil)
	w.g.Recheck()
	w.waitOnline(studio.Web, false)
	time.Sleep(1500 * time.Millisecond) // the agent retries after a second
	if w.g.Online(studio.Web) {
		t.Fatal("a revoked Mac reconnected")
	}

	// Drop closes by holder.
	w.allow("tunnel", mk, macGrant())
	w.waitOnline(studio.Web, true)
	if n := w.g.Drop("machine:studio"); n != 1 {
		t.Fatalf("dropped %d", n)
	}
}

func TestAReconnectingMacTakesOverItsRoutes(t *testing.T) {
	w := newWorld(t)
	k := signer(t)
	w.allow("tunnel", k, macGrant())
	w.mac(k)
	w.waitOnline(studio.Web, true)
	w.g.mu.Lock()
	first := w.g.routes[studio.Web]
	w.g.mu.Unlock()
	// A second tunnel for the same Mac, as after a network change while the old one looks alive.
	w.mac(k)
	deadline := time.Now().Add(10 * time.Second)
	for {
		w.g.mu.Lock()
		moved, n := true, len(w.g.conns)
		for _, p := range []int{studio.SSH, studio.Web, studio.VNC} {
			if c := w.g.routes[p]; c == nil || c == first {
				moved = false
			}
		}
		w.g.mu.Unlock()
		if moved && n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("routes didn't move to the new tunnel: %v", w.g.Connected())
		}
		time.Sleep(20 * time.Millisecond)
	}
	// Another holder can't take the ports.
	other := signer(t)
	w.allow("tunnel", other, &Grant{Who: "machine:thief", Listen: PortSet(studio.Web)})
	client, err := ssh.Dial("tcp", w.addr, &ssh.ClientConfig{User: "tunnel", Auth: []ssh.AuthMethod{ssh.PublicKeys(other)},
		HostKeyCallback: ssh.FixedHostKey(w.host.PublicKey())})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ok, _, err := client.SendRequest("tcpip-forward", true, ssh.Marshal(&forwardRequest{"localhost", uint32(studio.Web)}))
	if err != nil || ok {
		t.Fatalf("another holder took a port: %v %v", ok, err)
	}
}

// A slot port handed to another lease: the route the Mac took for the old lease, and the holder's stream to
// it, end at the next Recheck, though the same Mac and the same holder key may still use the port.
func TestAPortsRoutesAndStreamsEndWhenItsTagChanges(t *testing.T) {
	w := newWorld(t)
	k, holder := signer(t), signer(t)
	const slot = 4400
	tagged := func(tag string) {
		g := macGrant()
		g.Listen[slot], g.Tags = true, map[int]string{slot: tag}
		w.allow("tunnel", k, g)
		w.allow("slots", holder, &Grant{Who: "slots:checks", Open: PortSet(slot), Tags: map[int]string{slot: tag}})
	}
	tagged("lease-a")
	w.mac(k)
	w.waitOnline(studio.Web, true)

	host, port, _ := net.SplitHostPort(w.addr)
	p, _ := strconv.Atoi(port)
	cfg := &config.Config{ID: "studio", Relay: config.Relay{Host: host, Port: p, User: "tunnel", HostKey: keyLine(w.host)}}
	vm := echo(t, "SSH-2.0-slot-a")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go tunnel.RunSlots(ctx, cfg, k, func() []tunnel.SlotPort {
		return []tunnel.SlotPort{{Lease: "lease-a", Port: slot, Dial: func() (net.Conn, error) { return net.Dial("tcp", vm) }}}
	})
	w.waitOnline(slot, true)

	c, client, err := adminDial(t, w, "slots", holder, slot)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if l := readLine(t, c); l != "SSH-2.0-slot-a" {
		t.Fatalf("slot said %q", l)
	}

	// Same tag: nothing changes.
	w.g.Recheck()
	if !w.g.Online(slot) {
		t.Fatal("a recheck with the same tag dropped the route")
	}
	c.Write([]byte("still\n"))
	if l := readLine(t, c); l != "still" {
		t.Fatalf("stream after an unchanged recheck: %q", l)
	}

	tagged("lease-b")
	w.g.Recheck()
	// An SSH channel has no read deadline, so the read waits in its own goroutine.
	ended := make(chan error, 1)
	go func() { _, err := c.Read(make([]byte, 1)); ended <- err }()
	select {
	case err := <-ended:
		if err == nil {
			t.Fatal("the holder's stream to the old lease still reads")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the holder's stream to the old lease outlived the change")
	}
	w.waitOnline(slot, false)
	if !w.g.Online(studio.Web) {
		t.Fatal("the Mac's own tunnel was dropped with its slot route")
	}
}

// A grant with Exec answers one exec per session, and still nothing else: no shell, no PTY, no second
// command. A grant without it gets no session at all.
func TestAGrantsExecAnswersCommandsAndNothingElse(t *testing.T) {
	w := newWorld(t)
	ak := signer(t)
	ended := make(chan struct{}, 1)
	w.allow("admin", ak, &Grant{Who: "person:owner", Exec: func(ctx context.Context, cmd string) ([]byte, int) {
		switch cmd {
		case "hello":
			return []byte("hi\n"), 0
		case "hold":
			<-ctx.Done()
			ended <- struct{}{}
			return nil, 0
		}
		return []byte("no\n"), 3
	}})
	client, err := ssh.Dial("tcp", w.addr, &ssh.ClientConfig{User: "admin", Auth: []ssh.AuthMethod{ssh.PublicKeys(ak)},
		HostKeyCallback: ssh.FixedHostKey(w.host.PublicKey()), Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	run := func(cmd string) (string, error) {
		s, err := client.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		out, err := s.Output(cmd)
		return string(out), err
	}
	if out, err := run("hello"); out != "hi\n" || err != nil {
		t.Fatalf("%q %v", out, err)
	}
	if _, err := run("other"); err == nil || err.(*ssh.ExitError).ExitStatus() != 3 {
		t.Fatalf("exit status: %v", err)
	}
	s, _ := client.NewSession()
	if err := s.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err == nil {
		t.Fatal("a PTY was granted")
	}
	if err := s.Shell(); err == nil {
		t.Fatal("a shell was granted")
	}
	s.Close()
	// A held command ends when the client goes away.
	s, _ = client.NewSession()
	if err := s.Start("hold"); err != nil {
		t.Fatal(err)
	}
	s.Close()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("a command outlived its channel")
	}

	bk := signer(t)
	w.allow("admin", bk, &Grant{Who: "person:other"})
	other, err := ssh.Dial("tcp", w.addr, &ssh.ClientConfig{User: "admin", Auth: []ssh.AuthMethod{ssh.PublicKeys(bk)},
		HostKeyCallback: ssh.FixedHostKey(w.host.PublicKey()), Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if s, err := other.NewSession(); err == nil {
		s.Close()
		t.Fatal("a session without Exec")
	}
}
