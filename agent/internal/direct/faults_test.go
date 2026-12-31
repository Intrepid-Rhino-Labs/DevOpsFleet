//go:build darwin

package direct

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/iotest"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/permit"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/term"
	"golang.org/x/crypto/ssh"
)

// Faults that the reviews of this code and of its design found, each shown not to be there.

// fleet is one company, Mac and device with nothing between them, for what a test through a relay can't time.
type fleet struct {
	srv                       *Server
	app                       *permit.Owner
	owner, admin, device, own ssh.Signer // own is the owner's device
	onDevice                  *permit.Trust
	choice                    permit.Choice
	grant                     *ssh.Certificate
	wrap                      func(net.Conn) net.Conn // the Mac's end of the connection
}

func (f *fleet) change(t *testing.T, change func(*permit.Draft) error) permit.News {
	t.Helper()
	raw, err := f.app.Change(time.Now(), change)
	if err != nil {
		t.Fatal(err)
	}
	return permit.News{List: raw}
}

func take(t *testing.T, tr *permit.Trust, n permit.News) {
	t.Helper()
	if err := tr.Take(n, time.Now()); err != nil {
		t.Fatal(err)
	}
}

func newFleet(t *testing.T, uses ...permit.Use) *fleet {
	t.Helper()
	f := &fleet{owner: testKey(t), admin: testKey(t), device: testKey(t), own: testKey(t)}
	mac := testKey(t)
	s, err := permit.NewCompany()
	if err != nil {
		t.Fatal(err)
	}
	f.app, _, err = s.Finish(s.Paper[strings.LastIndex(s.Paper, "-")+1:], f.owner, f.own.PublicKey(), filepath.Join(t.TempDir(), "owner"), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.app.Close() })
	n := f.change(t, func(d *permit.Draft) error {
		if err := d.AddAdmin(f.admin.PublicKey(), "Ann"); err != nil {
			return err
		}
		return d.AddMac(mac.PublicKey(), "Studio")
	})
	join := func(k ssh.Signer) *permit.Trust {
		inv, err := f.app.Invite(permit.JoinDevice, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		j, err := permit.Answer(inv.Code(), k, "x", time.Now())
		if err != nil {
			t.Fatal(err)
		}
		tr, err := j.Accept(permit.CompanyCode(f.app.Company()), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		take(t, tr, n)
		return tr
	}
	f.onDevice = join(f.device)
	f.srv = &Server{Key: mac, Trust: join(mac), Recheck: time.Hour}
	if f.choice, err = f.onDevice.Choose("Studio"); err != nil {
		t.Fatal(err)
	}
	f.grant = f.permit(t, f.device, uses...)
	return f
}

func (f *fleet) permit(t *testing.T, device ssh.Signer, uses ...permit.Use) *ssh.Certificate {
	t.Helper()
	p, err := permit.Grant(f.admin, f.app.Company(), device.PublicKey(), f.srv.Key.PublicKey(), "x", uses, time.Now(), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func (f *fleet) removal(t *testing.T) permit.News {
	t.Helper()
	r, err := f.onDevice.SignRemoval(f.device.PublicKey(), f.admin, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return permit.News{Removals: [][]byte{r}}
}

func (f *fleet) connectAs(t *testing.T, device ssh.Signer, p *ssh.Certificate) (*ssh.Client, error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	a, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	b, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	if f.wrap != nil {
		b = f.wrap(b)
	}
	go f.srv.serve(b)
	c, err := Connect(a, f.onDevice, f.choice, device, p)
	if err == nil {
		t.Cleanup(func() { c.Close() })
	}
	return c, err
}

func (f *fleet) connect(t *testing.T) *ssh.Client {
	t.Helper()
	c, err := f.connectAs(t, f.device, f.grant)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func over(t *testing.T, c *ssh.Client) {
	t.Helper()
	ended := make(chan struct{})
	go func() { c.Wait(); close(ended) }()
	select {
	case <-ended:
	case <-time.After(3 * time.Second):
		t.Fatal("still connected")
	}
}

func terminal(t *testing.T, c *ssh.Client) (*ssh.Session, io.Writer, func(want string)) {
	t.Helper()
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	in, _ := s.StdinPipe()
	out, _ := s.StdoutPipe()
	if err := s.RequestPty("xterm", 24, 80, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.Shell(); err != nil {
		t.Fatal(err)
	}
	return s, in, func(want string) {
		t.Helper()
		var got string
		for b := make([]byte, 4096); !strings.Contains(got, want); {
			n, err := out.Read(b)
			if got += string(b[:n]); err != nil {
				t.Fatalf("%v before %q in %q", err, want, got)
			}
		}
	}
}

func TestNoShellStartsAfterThePermissionEnded(t *testing.T) {
	f := newFleet(t, permit.Terminal)
	var ahead atomic.Int64
	f.srv.Now = func() time.Time { return time.Now().Add(time.Duration(ahead.Load())) }
	c := f.connect(t)
	terminal(t, c) // it works before
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RequestPty("xterm", 24, 80, nil); err != nil {
		t.Fatal(err)
	}
	ahead.Store(int64(2 * time.Hour))
	if s.Shell() == nil {
		t.Fatal("a terminal that was opened before got its shell after")
	}
	over(t, c)
}

func TestARemovedMacEndsWhatIsOpen(t *testing.T) {
	f := newFleet(t, permit.Terminal)
	c := f.connect(t)
	take(t, f.srv.Trust, f.change(t, func(d *permit.Draft) error { return d.Remove(f.srv.Key.PublicKey()) }))
	over(t, c)
	if _, err := f.connectAs(t, f.device, f.grant); err == nil {
		t.Fatal("it lets people in")
	}
}

func TestADeviceLeavesWhenItHearsThatTheMacWasRemoved(t *testing.T) {
	f := newFleet(t, permit.Terminal)
	c := f.connect(t)
	take(t, f.onDevice, f.change(t, func(d *permit.Draft) error { return d.Remove(f.srv.Key.PublicKey()) }))
	over(t, c)
}

// What was typed before a removal and not read yet is thrown away, even if the shell and what it runs won't hang up.
func TestWhatIsWaitingIsThrownAwayWhenATerminalEnds(t *testing.T) {
	was := term.Shell
	term.Shell = "/bin/sh"
	defer func() { term.Shell = was }()
	for name, x := range map[string]struct{ first, then string }{
		"for the shell":      {"trap '' HUP; echo rea''dy; sleep 1\n", "touch %\n"},
		"for what it runs":   {"trap '' HUP; (echo rea''dy; sleep 1; read x && touch %)\n", "typed\n"},
		"more than it takes": {"trap '' HUP; echo rea''dy; sleep 1\n", strings.Repeat("touch %\n", 400)},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFleet(t, permit.Terminal)
			for _, removed := range []bool{false, true} {
				ran := filepath.Join(t.TempDir(), "ran")
				c := f.connect(t)
				_, in, until := terminal(t, c)
				io.WriteString(in, strings.ReplaceAll(x.first, "%", ran))
				until("ready")
				go io.WriteString(in, strings.ReplaceAll(x.then, "%", ran))
				time.Sleep(200 * time.Millisecond)
				if removed {
					take(t, f.srv.Trust, f.removal(t))
				}
				time.Sleep(1800 * time.Millisecond)
				if _, err := os.Stat(ran); removed == (err == nil) {
					t.Fatalf("removed %v, and it ran: %v", removed, err == nil)
				}
			}
		})
	}
}

type stalled struct {
	net.Conn
	writing, closed chan struct{}
	one, two        sync.Once
}

func (s *stalled) Write(p []byte) (int, error) {
	s.one.Do(func() { close(s.writing) })
	return s.Conn.Write(p)
}

func (s *stalled) Close() error {
	s.two.Do(func() { close(s.closed) })
	return s.Conn.Close()
}

func TestAStalledScreenIsLetGo(t *testing.T) {
	f := newFleet(t, permit.Screen)
	near, far := net.Pipe() // nothing reads what comes in
	defer far.Close()
	x := &stalled{Conn: near, writing: make(chan struct{}), closed: make(chan struct{})}
	f.srv.Screen = func() (net.Conn, error) { return x, nil }
	c := f.connect(t)
	s, err := Screen(c)
	if err != nil {
		t.Fatal(err)
	}
	go s.Write(make([]byte, 100<<10))
	<-x.writing
	take(t, f.srv.Trust, f.removal(t))
	select {
	case <-x.closed: // already, when the removal was taken
	default:
		t.Fatal("the screen is still open")
	}
	far.SetReadDeadline(time.Now().Add(time.Second))
	if n, _ := io.Copy(io.Discard, far); n > 0 {
		t.Fatal(n, "bytes went in after the removal")
	}
}

// The screen took so long to open that the permission ended meanwhile.
func TestAScreenThatOpensTooLate(t *testing.T) {
	f := newFleet(t, permit.Screen)
	near, far := net.Pipe()
	defer far.Close()
	f.srv.Screen = func() (net.Conn, error) { take(t, f.srv.Trust, f.removal(t)); return near, nil }
	if _, err := Screen(f.connect(t)); err == nil {
		t.Fatal("it was opened")
	}
	far.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := far.Read(make([]byte, 1)); err != io.EOF {
		t.Fatal("the screen is still open:", err)
	}
}

type slowToClose struct {
	net.Conn
	free chan struct{}
}

func (s slowToClose) Close() error { <-s.free; return s.Conn.Close() }

// A relay that stops reading can make closing a stream wait. That mustn't hold up a removal, or keep a shell alive.
func TestARelayCantHoldUpARemovalByStalling(t *testing.T) {
	was := term.Shell
	term.Shell = "/bin/sh"
	defer func() { term.Shell = was }()
	f := newFleet(t, permit.Terminal)
	free := make(chan struct{})
	defer close(free)
	f.wrap = func(c net.Conn) net.Conn { return slowToClose{c, free} }
	var pids []int
	for range 2 {
		_, in, until := terminal(t, f.connect(t))
		at := filepath.Join(t.TempDir(), "pid")
		io.WriteString(in, "trap '' HUP; echo $$ >"+at+"; echo rea''dy\n")
		until("ready")
		b, _ := os.ReadFile(at)
		var pid int
		for _, d := range strings.TrimSpace(string(b)) {
			pid = pid*10 + int(d-'0')
		}
		if pid < 2 || syscall.Kill(pid, 0) != nil {
			t.Fatalf("%q", b)
		}
		pids = append(pids, pid)
	}
	done := make(chan struct{})
	go func() { take(t, f.srv.Trust, f.removal(t)); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the removal waits for the relay")
	}
	for _, pid := range pids {
		for end := time.Now().Add(2 * time.Second); syscall.Kill(pid, 0) == nil; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal("a shell is still running")
			}
		}
	}
}

type endless struct {
	started chan struct{}
	release chan struct{}
}

func (b *endless) Read([]byte) (int, error) { close(b.started); <-b.release; return 0, io.EOF }
func (b *endless) Close() error             { return nil }

func TestUploadsThatNeverEndDontKeepOutARemoval(t *testing.T) {
	defer func(was time.Duration) { newsTime = was }(newsTime)
	newsTime = 3 * time.Second
	f := newFleet(t, permit.Terminal)
	h, release := f.srv.News(), make(chan struct{})
	defer close(release)
	var answered atomic.Int32
	var all sync.WaitGroup
	for range 3 * maxPosts {
		b := &endless{make(chan struct{}), release}
		all.Go(func() {
			r := httptest.NewRecorder()
			h.ServeHTTP(r, httptest.NewRequest(http.MethodPost, "/", b))
			if r.Code == http.StatusBadRequest {
				answered.Add(1)
			}
		})
		<-b.started
	}
	r := httptest.NewRecorder()
	h.ServeHTTP(r, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(string(f.removal(t).Bytes()))))
	if _, err := f.srv.Trust.CheckPermission(f.grant, f.srv.Key.PublicKey(), time.Now()); err == nil || r.Code != http.StatusOK {
		t.Fatal("the removal wasn't heard:", r.Code)
	}
	time.Sleep(500 * time.Millisecond)
	if n := answered.Load(); n < 2*maxPosts || n == 3*maxPosts { // the newest may take their time
		t.Fatal(n, "were given up at once")
	}
	all.Wait() // each is given up in the end, too
	if len(f.srv.posts.in) != 0 {
		t.Fatal("they still count")
	}
	if answered.Load() != 3*maxPosts {
		t.Fatal(answered.Load())
	}
	var u upload
	u.add([]byte("x"))
	u.drop()
	if u.add([]byte("x")) == nil || u.b != nil {
		t.Fatal("an upload that was given up still takes up memory")
	}
	for name, from := range map[string]io.Reader{"given up": zeros{}, "broken off": iotest.ErrReader(io.ErrUnexpectedEOF)} {
		over := make(chan error, 1)
		u := &u
		if name == "broken off" {
			u = new(upload)
		}
		go func() { _, err := u.read(from); over <- err }()
		select {
		case err := <-over:
			if err == nil {
				t.Fatal(name, "and yet it was read")
			}
		case <-time.After(time.Second):
			t.Fatal(name, "and it's still being read")
		}
	}
}

type zeros struct{}

func (zeros) Read(b []byte) (int, error) { return len(b), nil }

// Codex, third design, 13: each piece is checked by itself. Here nothing else notices that the permission's end has passed.
func TestInputStopsAtThePermissionsEnd(t *testing.T) {
	was := term.Shell
	term.Shell = "/bin/sh"
	defer func() { term.Shell = was }()
	f := newFleet(t, permit.Terminal, permit.Screen)
	var ahead atomic.Int64
	f.srv.Now = func() time.Time { return time.Now().Add(time.Duration(ahead.Load())) }
	near, far := net.Pipe()
	defer far.Close()
	f.srv.Screen = func() (net.Conn, error) { return near, nil }
	c := f.connect(t)
	screen, err := Screen(c)
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan byte, 10)
	go func() {
		for b := make([]byte, 1); ; {
			if _, err := far.Read(b); err != nil {
				return
			}
			got <- b[0]
		}
	}()
	screen.Write([]byte("a"))
	if <-got != 'a' {
		t.Fatal("it doesn't work before either")
	}
	_, in, until := terminal(t, c)
	ran := filepath.Join(t.TempDir(), "ran")
	io.WriteString(in, "echo rea''dy\n")
	until("ready")
	ahead.Store(int64(2 * time.Hour))
	io.WriteString(in, "touch "+ran+"\n")
	screen.Write([]byte("b"))
	time.Sleep(500 * time.Millisecond)
	if _, err := os.Stat(ran); err == nil || len(got) > 0 {
		t.Fatal("input went in after the end")
	}
	if _, err := Bring(c, permit.News{}); err == nil {
		t.Fatal("and so did news")
	}
}

func TestSmallThingsThatGoWrong(t *testing.T) {
	was := term.Shell
	term.Shell = "/bin/sh"
	defer func() { term.Shell = was }()
	f := newFleet(t, permit.Terminal)
	c := f.connect(t)
	s, in, _ := terminal(t, c)
	io.WriteString(in, "kill -9 $$\n")
	if e, ok := s.Wait().(*ssh.ExitError); !ok || e.ExitStatus() != 255 {
		t.Fatal("a shell that was killed:", e)
	}
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := s.SendRequest("pty-req", true, []byte("x")); ok {
		t.Fatal("took a pty-req it can't read")
	}
	if _, err := Bring(c, permit.News{Ask: make([]byte, 1000)}); err == nil {
		t.Fatal("news that wasn't read has a receipt")
	}
	// The connection went while a screen was opening.
	var g guest
	g.end()
	cut := false
	g.during(func() { cut = true })
	if !cut {
		t.Fatal("what started after the end goes on")
	}
	// A Mac that can't save says so, and gives no receipt.
	dir := t.TempDir()
	if err := f.srv.Trust.KeepIn(filepath.Join(dir, "trust")); err != nil {
		t.Fatal(err)
	}
	os.Chmod(dir, 0o500)
	defer os.Chmod(dir, 0o700)
	r := httptest.NewRecorder()
	f.srv.News().ServeHTTP(r, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(string(f.removal(t).Bytes()))))
	if r.Code != http.StatusInternalServerError {
		t.Fatal(r.Code, r.Body)
	}
	over(t, c)
}

// Codex, third design, 18.
func TestOthersCantUseUpTheRoomForTheOwnersDevice(t *testing.T) {
	var r room
	var leave []func()
	for i := 0; ; i++ {
		l, err := r.take(connections, string(rune('a'+i/perDevice[connections])), false)
		if err != nil {
			break
		}
		leave = append(leave, l)
	}
	if len(leave) != inAll[connections]-setAside[connections] {
		t.Fatal(len(leave))
	}
	for range setAside[connections] {
		if _, err := r.take(connections, "owner", true); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := r.take(connections, "owner", true); err == nil {
		t.Fatal("there's no limit at all")
	}
	for _, l := range leave {
		l()
		l() // twice is once
	}
	if len(r.of) != 1 || r.all[connections] != setAside[connections] {
		t.Fatal(r.of, r.all)
	}

	// And on a real server: every place that isn't set aside is taken, and only the owner's device gets in.
	f := newFleet(t, permit.Terminal)
	f.srv.room.all[connections] = inAll[connections] - setAside[connections]
	c, err := f.connectAs(t, f.device, f.grant)
	if err == nil {
		over(t, c)
	}
	mine, err := f.connectAs(t, f.own, f.permit(t, f.own, permit.Terminal))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mine.NewSession(); err != nil {
		t.Fatal(err)
	}
}

type stuck struct{ in, out chan struct{} }

func (s stuck) Write(b []byte) (int, error) { close(s.in); <-s.out; return len(b), nil }

// The end of a permission waits for a piece that is just being written, but not for one that is stuck.
func TestAStuckPieceDoesntHoldUpTheEnd(t *testing.T) {
	f := newFleet(t, permit.Terminal)
	g := &guest{s: f.srv}
	var err error
	g.pass, err = f.srv.Trust.Admit(f.grant, f.srv.Key.PublicKey(), time.Now, time.Hour, func(error) { g.end() })
	if err != nil {
		t.Fatal(err)
	}
	defer g.pass.Close()
	w := stuck{make(chan struct{}), make(chan struct{})}
	defer close(w.out)
	go g.passIn(w, strings.NewReader("x"))
	<-w.in
	done := make(chan error, 1)
	go func() { _, err := f.srv.TakeNews(f.removal(t)); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a removal waits for a stuck write")
	}
	var out strings.Builder
	g.passOut(&out, strings.NewReader("what was on the screen"))
	if out.Len() > 0 {
		t.Fatal("it still shows what comes out after the end")
	}
}

// More removals than one message holds all reach the Mac in one visit.
func TestADeviceTellsTheMacEverything(t *testing.T) {
	f := newFleet(t, permit.Terminal)
	admins := []ssh.Signer{f.admin}
	list, err := f.app.Change(time.Now(), func(d *permit.Draft) error {
		for i := range 4 {
			k := testKey(t)
			admins = append(admins, k)
			if err := d.AddAdmin(k.PublicKey(), fmt.Sprint("admin ", i)); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	take(t, f.srv.Trust, permit.News{List: list})
	take(t, f.onDevice, permit.News{List: list})
	var last ssh.PublicKey
	for _, a := range admins {
		var n permit.News
		for range 810 {
			last = testKey(t).PublicKey()
			raw, err := f.onDevice.SignRemoval(last, a, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			n.Removals = append(n.Removals, raw)
		}
		take(t, f.onDevice, n)
	}
	conn := f.connect(t)
	raw, err := Tell(conn, f.onDevice)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if _, err := Tell(conn, f.onDevice); err == nil {
		t.Fatal("it says that it told a Mac it couldn't reach")
	}
	r, err := f.onDevice.CheckReceipt(raw, f.srv.Key.PublicKey())
	if err != nil || !f.onDevice.UpToDate(r) || !r.Waiting(last) {
		t.Fatal("the Mac doesn't have it all:", err)
	}
}
