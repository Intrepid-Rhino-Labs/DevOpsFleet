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
	if err := x.WindowChange(41, 132); err != nil {
		t.Fatal(err)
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
	// A known limit: SSH sends the server's key in the clear, so the relay learns the Mac's key and who signed it.
	for _, public := range [][]byte{[]byte(permit.MacName(w.Mac.PublicKey())), w.Admins[0].PublicKey().Marshal()} {
		if !bytes.Contains(seen, public) {
			t.Error("the relay no longer sees the Mac's certificate: update the design, which says that it does")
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
	forged, _ := permit.Grant(stranger, w.Device.PublicKey(), w.Mac.PublicKey(), "ada", []permit.Use{permit.Terminal}, now, now.Add(time.Hour))
	elsewhere, _ := permit.Grant(w.Admins[0], w.Device.PublicKey(), stranger.PublicKey(), "ada", []permit.Use{permit.Terminal}, now, now.Add(time.Hour))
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

// falseMac answers as a hostile relay would in the Mac's place: it lets anyone in.
func falseMac(t *testing.T, host ssh.Signer) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) { return nil, nil }}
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
	stranger := proving.NewKey()
	shows := func(by, mac ssh.Signer) ssh.Signer {
		c, err := permit.SignMac(by, mac.PublicKey(), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		s, err := ssh.NewCertSigner(c, mac)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	p, err := w.Grant(permit.Terminal)
	if err != nil {
		t.Fatal(err)
	}
	try := func(host ssh.Signer) error {
		nc, err := net.Dial("tcp", falseMac(t, host))
		if err != nil {
			t.Fatal(err)
		}
		c, err := direct.Connect(nc, w.OnDevice, permit.MacName(w.Mac.PublicKey()), w.Device, p)
		if err == nil {
			c.Close()
		}
		return err
	}
	if err := try(shows(w.Admins[1], w.Mac)); err != nil {
		t.Fatal("the real one, tried the same way:", err)
	}
	for name, c := range map[string]struct {
		host ssh.Signer
		why  string
	}{
		"a bare key":                    {stranger, "no common algorithm"},
		"a stranger's certificate":      {shows(stranger, stranger), "one of the company's admins"},
		"another of the company's Macs": {shows(w.Admins[0], stranger), "not in the set of valid principals"},
	} {
		if err := try(c.host); err == nil || !strings.Contains(err.Error(), c.why) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAMacWithoutACertificateAnswersNobody(t *testing.T) {
	w := world(t, func(w *proving.World) { w.Server = &direct.Server{Key: w.Mac, Trust: w.OnMac} })
	p, _ := w.Grant(permit.Terminal)
	if c, err := w.Connect(p); err == nil {
		c.Close()
		t.Fatal("connected")
	}
}

// Ann, who signed the Mac, leaves. The others sign it again, and it goes on without a restart.
func TestAMacGoesOnAfterTheAdminWhoSignedItLeaves(t *testing.T) {
	w := world(t, func(w *proving.World) { w.Server.Recheck = 20 * time.Millisecond })
	ann, bob, cat := w.Admins[0], w.Admins[1], proving.NewKey()
	if _, _, err := w.Join(permit.JoinDevice, cat, "Cat's laptop"); err != nil {
		t.Fatal(err)
	}
	fromAnn, err := w.Grant(permit.Terminal)
	if err != nil {
		t.Fatal(err)
	}
	c, err := w.Connect(fromAnn)
	if err != nil {
		t.Fatal(err)
	}
	next, err := w.OnAdmin.Propose([]ssh.PublicKey{bob.PublicKey(), cat.PublicKey()}, []ssh.Signer{ann})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.OnMac.Advance(next); err == nil {
		t.Fatal("one admin changed the admins")
	}
	if next, err = w.OnAdmin.CoSign(next, bob); err != nil {
		t.Fatal(err)
	}
	for _, each := range []*permit.Trust{w.OnAdmin, w.OnMac, w.OnDevice} {
		if err := each.Advance(next); err != nil {
			t.Fatal(err)
		}
	}
	ended := make(chan struct{})
	go func() { c.Wait(); close(ended) }()
	select {
	case <-ended: // Ann's permission ended with her place on the list
	case <-time.After(5 * time.Second):
		t.Fatal("a permission from an admin who left still works")
	}
	fromCat, err := permit.Grant(cat, w.Device.PublicKey(), w.Mac.PublicKey(), "ada", []permit.Use{permit.Terminal}, time.Now(), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Connect(fromCat); err == nil || !strings.Contains(err.Error(), "one of the company's admins") {
		t.Fatal("the device still takes the certificate Ann signed:", err)
	}
	old, _ := permit.SignMac(ann, w.Mac.PublicKey(), time.Now())
	if err := w.Server.UseCertificate(old); err == nil {
		t.Fatal("the Mac took a certificate from an admin who left")
	}
	fresh, err := permit.SignMac(bob, w.Mac.PublicKey(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Server.UseCertificate(fresh); err != nil {
		t.Fatal(err)
	}
	if c, err = w.Connect(fromCat); err != nil {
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

func TestTheRelaysOtherRoutesLeadNowhere(t *testing.T) {
	w := world(t, nil)
	if c, err := direct.Through(w.Relay, proving.Ports.VNC); err == nil {
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		if n, _ := io.ReadFull(c, make([]byte, 1)); n > 0 {
			t.Fatal("something answered for screen sharing")
		}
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
			if err := w.OnMac.Remove(r); err != nil {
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
	if _, err := c.NewSession(); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatal(err)
	}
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

func TestOneConnectionHasALimitOnTerminals(t *testing.T) {
	w := world(t, nil)
	c := connect(t, w, permit.Terminal)
	for range 16 {
		if _, err := c.NewSession(); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := c.NewSession(); err == nil || !strings.Contains(err.Error(), "too many") {
		t.Fatal(err)
	}
}

// How long a key press takes to show, through the relay with and without this connection inside it.
func BenchmarkKeyPress(b *testing.B) {
	w := world(b, nil)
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
		ln, _ := net.Listen("tcp", "127.0.0.1:0")
		defer ln.Close()
		go func() {
			c, _ := ln.Accept()
			io.Copy(c, c)
		}()
		pointAt(b, ln.Addr().String())
		c, err := direct.Through(w.Relay, proving.Ports.VNC)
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
