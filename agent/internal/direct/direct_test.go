//go:build darwin

package direct_test

import (
	"bytes"
	"io"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/direct"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/direct/proving"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/permit"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/term"
	"golang.org/x/crypto/ssh"
)

func init() { term.Shell = "/bin/sh" }

func world(t testing.TB, change func(*proving.World)) *proving.World {
	t.Helper()
	w, err := proving.Start(proving.Options{Change: change})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(w.Close)
	return w
}

func connect(t testing.TB, w *proving.World, uses ...permit.Use) *ssh.Client {
	t.Helper()
	p, err := w.Grant(uses...)
	if err != nil {
		t.Fatal(err)
	}
	c, err := w.Connect(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

type shell struct {
	*ssh.Session
	in  io.Writer
	out chan string
	got string
}

func open(t testing.TB, c *ssh.Client) *shell {
	t.Helper()
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	in, _ := s.StdinPipe()
	out, _ := s.StdoutPipe()
	if err := s.RequestPty("xterm", 30, 100, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.Shell(); err != nil {
		t.Fatal(err)
	}
	x := &shell{Session: s, in: in, out: make(chan string, 1024)}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := out.Read(buf)
			x.out <- string(buf[:n])
			if err != nil {
				close(x.out)
				return
			}
		}
	}()
	return x
}

// until reads the terminal until it shows want, and gives back what came before it.
func (x *shell) until(t testing.TB, want string) string {
	t.Helper()
	late := time.After(10 * time.Second)
	for {
		if i := strings.Index(x.got, want); i >= 0 {
			before := x.got[:i]
			x.got = x.got[i+len(want):]
			return before
		}
		select {
		case s, ok := <-x.out:
			if !ok {
				t.Fatalf("the terminal ended before %q: %q", want, x.got)
			}
			x.got += s
		case <-late:
			t.Fatalf("no %q in %q", want, x.got)
		}
	}
}

func (x *shell) pid(t testing.TB) int {
	t.Helper()
	io.WriteString(x.in, "echo pid=$$=\n")
	x.until(t, "pid=")
	for {
		s := x.until(t, "=")
		if n, err := strconv.Atoi(s); err == nil {
			return n
		}
	}
}

func gone(t testing.TB, pid int) {
	t.Helper()
	for end := time.Now().Add(8 * time.Second); syscall.Kill(pid, 0) == nil; time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("shell %d is still running", pid)
		}
	}
}

func TestAPermittedDeviceGetsATerminalTheRelayCantRead(t *testing.T) {
	w := world(t, nil)
	x := open(t, connect(t, w, permit.Terminal))
	io.WriteString(x.in, "echo sec''ret-$((40+2))\n")
	x.until(t, "secret-42")
	io.WriteString(x.in, "stty size\n")
	x.until(t, "30 100")
	// With an answer, which WindowChange doesn't ask for: what is typed goes another way and could get there first.
	if ok, err := x.SendRequest("window-change", true, ssh.Marshal(struct{ Cols, Rows, Width, Height uint32 }{132, 41, 0, 0})); err != nil || !ok {
		t.Fatal(ok, err)
	}
	io.WriteString(x.in, "stty size\n")
	x.until(t, "41 132")
	io.WriteString(x.in, "exit 7\n")
	if e, ok := x.Wait().(*ssh.ExitError); !ok || e.ExitStatus() != 7 {
		t.Fatalf("how the shell ended: %v", e)
	}
	seen := w.Carried()
	if !bytes.Contains(seen, []byte("SSH-2.0-fleet")) {
		t.Fatal("this test isn't looking at what the relay carries")
	}
	for _, secret := range [][]byte{[]byte("secret-42"), []byte("sec''ret"), []byte("stty size"), []byte("41 132"), []byte("ada"), w.Device.PublicKey().Marshal()} {
		if bytes.Contains(seen, secret) {
			t.Errorf("the relay could read %q", secret)
		}
	}
	// A known limit: SSH sends the server's key in the clear, so the relay learns the Mac's key. Not who permits what.
	if !bytes.Contains(seen, w.Mac.PublicKey().Marshal()) {
		t.Error("the relay no longer sees the Mac's key: update the design, which says that it does")
	}
	for _, k := range []ssh.Signer{w.Owner, w.Admins[0]} {
		if bytes.Contains(seen, k.PublicKey().Marshal()) {
			t.Error("the relay sees who signs for the company")
		}
	}
}

// showing is a signer that shows a key or certificate of the test's choosing.
type showing struct {
	ssh.Signer
	as ssh.PublicKey
}

func (s showing) PublicKey() ssh.PublicKey { return s.as }

func signIn(w *proving.World, s ssh.Signer) error {
	nc, err := direct.Through(w.Relay, proving.Ports.SSH)
	if err != nil {
		return err
	}
	defer nc.Close()
	c, _, _, err := ssh.NewClientConn(nc, "", &ssh.ClientConfig{User: "fleet", Auth: []ssh.AuthMethod{ssh.PublicKeys(s)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	if err == nil {
		c.Close()
	}
	return err
}

func TestTheMacRefusesDevicesWithoutAGoodPermission(t *testing.T) {
	w := world(t, nil)
	good, err := w.Grant(permit.Terminal)
	if err != nil {
		t.Fatal(err)
	}
	if err := signIn(w, showing{w.Device, good}); err != nil {
		t.Fatal("the good one, tried the same way:", err)
	}
	stranger, now := proving.NewKey(), time.Now()
	forged, _ := permit.Grant(stranger, w.OnMac.Company(), w.Device.PublicKey(), w.Mac.PublicKey(), "ada", []permit.Use{permit.Terminal}, now, now.Add(time.Hour))
	elsewhere, _ := permit.Grant(w.Admins[0], w.OnMac.Company(), w.Device.PublicKey(), stranger.PublicKey(), "ada", []permit.Use{permit.Terminal}, now, now.Add(time.Hour))
	// The Mac hangs up on a signature that is wrong, and says no to a key or certificate it doesn't take.
	if err := signIn(w, showing{stranger, good}); err == nil || !strings.Contains(err.Error(), "EOF") {
		t.Errorf("someone else's permission, own key: %v", err)
	}
	for name, s := range map[string]ssh.Signer{
		"no permission":        w.Device,
		"an admin's bare key":  w.Admins[0],
		"signed by a stranger": showing{w.Device, forged},
		"for another Mac":      showing{w.Device, elsewhere},
	} {
		if err := signIn(w, s); err == nil || !strings.Contains(err.Error(), "unable to authenticate") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// falseMac answers as a hostile relay would in the Mac's place: it lets anyone in. saw is called when it's shown a key.
func falseMac(t *testing.T, host ssh.Signer, saw func()) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) { saw(); return nil, nil }}
	cfg.AddHostKey(host)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go ssh.NewServerConn(c, cfg)
		}
	}()
	return ln.Addr().String()
}

func TestADeviceRefusesAnythingButTheMacItMeant(t *testing.T) {
	w := world(t, nil)
	p, err := w.Grant(permit.Terminal)
	if err != nil {
		t.Fatal(err)
	}
	mac, err := w.OnDevice.Choose("Studio")
	if err != nil {
		t.Fatal(err)
	}
	var shown atomic.Int32
	try := func(host ssh.Signer, p *ssh.Certificate) error {
		nc, err := net.Dial("tcp", falseMac(t, host, func() { shown.Add(1) }))
		if err != nil {
			t.Fatal(err)
		}
		c, err := direct.Connect(nc, w.OnDevice, mac, w.Device, p)
		if err == nil {
			c.Close()
		}
		return err
	}
	if err := try(w.Mac, p); err != nil || shown.Swap(0) == 0 {
		t.Fatal("the real one, tried the same way:", err)
	}
	stranger := proving.NewKey()
	if err := try(stranger, p); err == nil || !strings.Contains(err.Error(), "host key mismatch") {
		t.Error("another key:", err)
	}
	// A false Mac would take any permission, so the device checks its own.
	bad, err := w.GrantBy(stranger, w.Device.PublicKey(), permit.Terminal)
	if err != nil {
		t.Fatal(err)
	}
	if err := try(w.Mac, bad); err == nil || !strings.Contains(err.Error(), "isn't signed by the owner or an admin") {
		t.Error("a permission from a stranger:", err)
	}
	if shown.Load() != 0 {
		t.Error("it learned who the device is")
	}
}

// Codex, third design, 3: through the whole of it, another admin can't open a terminal where an admin's key is.
func TestAComputerWithAnAdminsKeyTakesOnlyTheirPermissions(t *testing.T) {
	w := world(t, nil)
	c := connect(t, w, permit.Terminal) // from the first admin
	if err := w.OnMac.Guard(w.Admins[1].PublicKey()); err != nil {
		t.Fatal(err)
	}
	ends(t, c)
	for by, in := range map[ssh.Signer]bool{w.Admins[0]: false, w.Admins[1]: true, w.Owner: true} {
		p, err := w.GrantBy(by, w.Device.PublicKey(), permit.Terminal)
		if err != nil {
			t.Fatal(err)
		}
		c, err := w.Connect(p)
		if in != (err == nil) {
			t.Fatal(in, err)
		}
		if err == nil {
			c.Close()
		}
	}
}

// Ann, who added the Mac, leaves. What she permitted ends, and the Mac goes on without a restart.
func TestAMacGoesOnAfterTheAdminWhoAddedItLeaves(t *testing.T) {
	w := world(t, never)
	c := connect(t, w, permit.Terminal)
	if err := w.Change(func(d *permit.Draft) error { return d.Remove(w.Admins[0].PublicKey()) }); err != nil {
		t.Fatal(err)
	}
	ends(t, c)
	if err := w.OnDevice.Take(w.Service.News(), time.Now()); err != nil {
		t.Fatal(err)
	}
	p, err := w.GrantBy(w.Admins[1], w.Device.PublicKey(), permit.Terminal)
	if err != nil {
		t.Fatal(err)
	}
	if c, err = w.Connect(p); err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	x := open(t, c)
	io.WriteString(x.in, "echo sti''ll-here\n")
	x.until(t, "still-here")
}

func TestAPermissionOpensOnlyWhatItNames(t *testing.T) {
	w := world(t, nil)
	if _, err := connect(t, w, permit.Screen, permit.Offload, permit.Slots).NewSession(); err == nil || !strings.Contains(err.Error(), "doesn't include a terminal") {
		t.Fatal(err)
	}
	c := connect(t, w, permit.Terminal)
	for _, to := range []string{"localhost:22", "localhost:5900"} {
		if _, err := c.Dial("tcp", to); err == nil || !strings.Contains(err.Error(), "only terminals") {
			t.Fatalf("%s: %v", to, err)
		}
	}
	if _, err := c.Listen("tcp", "localhost:0"); err == nil {
		t.Fatal("the Mac listened for a device")
	}
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if s.Shell() == nil {
		t.Fatal("a shell without a terminal")
	}
	s, _ = c.NewSession()
	if s.Setenv("A", "b") == nil || s.RequestSubsystem("sftp") == nil || s.Run("true") == nil {
		t.Fatal("took a request that isn't a terminal's")
	}
	x := open(t, c)
	if ok, _ := x.SendRequest("shell", true, nil); ok {
		t.Fatal("a second shell in one terminal")
	}
	if ok, _ := x.SendRequest("pty-req", true, []byte("x")); ok {
		t.Fatal("took a pty-req it can't read")
	}
}

func TestAConnectionEndsWhenItsPermissionDoes(t *testing.T) {
	for name, end := range map[string]func(*testing.T, *proving.World, *atomic.Int64){
		"its end date passes": func(_ *testing.T, _ *proving.World, ahead *atomic.Int64) { ahead.Store(int64(25 * time.Hour)) },
		"an admin removes it": func(t *testing.T, w *proving.World, _ *atomic.Int64) {
			r, err := w.OnMac.SignRemoval(w.Device.PublicKey(), w.Admins[1], time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if err := w.OnMac.Take(permit.News{Removals: [][]byte{r}}, time.Now()); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			var ahead atomic.Int64
			w := world(t, func(w *proving.World) {
				w.Server.Recheck = 20 * time.Millisecond
				w.Server.Now = func() time.Time { return time.Now().Add(time.Duration(ahead.Load())) }
			})
			c := connect(t, w, permit.Terminal)
			x := open(t, c)
			pid := x.pid(t)
			time.Sleep(100 * time.Millisecond) // several checks
			if _, _, err := c.SendRequest("still there?", true, nil); err != nil {
				t.Fatal("ended while its permission was good:", err)
			}
			end(t, w, &ahead)
			ended := make(chan struct{})
			go func() { c.Wait(); close(ended) }()
			select {
			case <-ended:
			case <-time.After(5 * time.Second):
				t.Fatal("still connected")
			}
			gone(t, pid)
		})
	}
}

// Between two checks of an open connection, a new terminal is still refused.
func TestANewTerminalIsCheckedToo(t *testing.T) {
	var ahead atomic.Int64
	w := world(t, func(w *proving.World) {
		w.Server.Recheck = time.Hour
		w.Server.Now = func() time.Time { return time.Now().Add(time.Duration(ahead.Load())) }
	})
	c := connect(t, w, permit.Terminal)
	ahead.Store(int64(25 * time.Hour))
	if _, err := c.NewSession(); err == nil {
		t.Fatal("it was opened")
	}
	ends(t, c) // and what was open goes with it
}

func TestClosingATerminalEndsItsShell(t *testing.T) {
	w := world(t, nil)
	c := connect(t, w, permit.Terminal)
	x := open(t, c)
	pid := x.pid(t)
	io.WriteString(x.in, "trap '' HUP; echo dea''f\n") // it won't go when asked
	x.until(t, "deaf")
	x.Close()
	gone(t, pid)
	y := open(t, c)
	pid = y.pid(t)
	w.Relay.Close() // the relay drops the stream
	gone(t, pid)
}

func TestAShellThatCantStartIsAnError(t *testing.T) {
	c := connect(t, world(t, nil), permit.Terminal)
	was := term.Shell
	term.Shell = "/nonexistent/shell"
	defer func() { term.Shell = was }()
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RequestPty("xterm", 24, 80, nil); err != nil {
		t.Fatal(err)
	}
	if s.Shell() == nil {
		t.Fatal("said a shell started")
	}
	if _, err := c.NewSession(); err != nil {
		t.Fatal("the connection didn't survive it:", err)
	}
}

// Codex, first review, 14: connecting again doesn't give a device more.
func TestOneDeviceHasALimitOnTerminals(t *testing.T) {
	w := world(t, nil)
	c, again := connect(t, w, permit.Terminal), connect(t, w, permit.Terminal)
	var last *ssh.Session
	for i := range 16 {
		s, err := []*ssh.Client{c, again}[i%2].NewSession()
		if err != nil {
			t.Fatal(err)
		}
		last = s
	}
	for _, c := range []*ssh.Client{c, again} {
		if _, err := c.NewSession(); err == nil || !strings.Contains(err.Error(), "too many") {
			t.Fatal(err)
		}
	}
	last.Close()
	eventually(t, "there's room again", func() bool { _, err := c.NewSession(); return err == nil })
}

// How long a key press takes to show, through the relay with and without this connection inside it.
func BenchmarkKeyPress(b *testing.B) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()
	w, err := proving.Start(proving.Options{Raw: ln.Addr().String()})
	if err != nil {
		b.Fatal(err)
	}
	defer w.Close()
	b.Run("inside the relay's stream", func(b *testing.B) {
		x := open(b, connect(b, w, permit.Terminal))
		io.WriteString(x.in, "stty raw -echo; ec''ho rea''dy; cat\n")
		x.until(b, "ready")
		x.until(b, "\n")
		b.ResetTimer()
		for b.Loop() {
			io.WriteString(x.in, "k")
			if x.until(b, "k"); x.got != "" {
				b.Fatalf("more than one key came back: %q", x.got)
			}
		}
	})
	b.Run("only the relay's stream", func(b *testing.B) {
		go func() {
			c, _ := ln.Accept()
			io.Copy(c, c)
		}()
		c, err := direct.Through(w.Relay, proving.RawPort)
		if err != nil {
			b.Fatal(err)
		}
		defer c.Close()
		one := make([]byte, 1)
		for b.Loop() {
			c.Write([]byte("k"))
			io.ReadFull(c, one)
		}
	})
}
