//go:build darwin

package direct_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/direct"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/direct/proving"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/permit"
	"golang.org/x/crypto/ssh"
)

// standIn takes the place of a Mac's Screen Sharing. It greets as that does and then answers each 8-byte request with as
// many bytes as it asks for. No test opens a real screen.
type standIn struct {
	at      string
	open    atomic.Int32
	picture []byte
}

func newStandIn(t testing.TB) *standIn {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	s := &standIn{at: ln.Addr().String(), picture: make([]byte, 1<<20)}
	rand.Read(s.picture)
	copy(s.picture, "what is on the screen")
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.open.Add(1)
			go func() {
				defer s.open.Add(-1)
				defer c.Close()
				io.WriteString(c, "RFB 003.889\n")
				for ask := make([]byte, 8); ; {
					if _, err := io.ReadFull(c, ask); err != nil {
						return
					}
					n := int(ask[0])<<24 | int(ask[1])<<16 | int(ask[2])<<8 | int(ask[3])
					for n > 0 {
						k := min(n, len(s.picture))
						if _, err := c.Write(s.picture[:k]); err != nil {
							return
						}
						n -= k
					}
				}
			}()
		}
	}()
	return s
}

func (s *standIn) dial() (net.Conn, error) { return net.Dial("tcp", s.at) }

func ask(n int) []byte {
	return []byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n), 'k', 'e', 'y', '!'}
}

func greeting(t testing.TB, r io.Reader) {
	t.Helper()
	b := make([]byte, 12)
	if _, err := io.ReadFull(r, b); err != nil || string(b) != "RFB 003.889\n" {
		t.Fatalf("%q, %v", b, err)
	}
}

func TestAPermittedDeviceGetsAScreenTheRelayCantRead(t *testing.T) {
	mac := newStandIn(t)
	w := world(t, func(w *proving.World) { never(w); w.Server.Screen = mac.dial })
	c := connect(t, w, permit.Screen)
	s, err := direct.Screen(c)
	if err != nil {
		t.Fatal(err)
	}
	greeting(t, s)
	got := make([]byte, 3<<20)
	s.Write(ask(len(got)))
	if _, err := io.ReadFull(s, got); err != nil || !bytes.Equal(got[:1<<20], mac.picture) || !bytes.Equal(got[2<<20:], mac.picture) {
		t.Fatal("the picture came out different", err)
	}
	seen := w.Carried()
	if len(seen) < len(got) {
		t.Fatal("this test isn't looking at what the relay carries")
	}
	for _, secret := range []string{"what is on the screen", "RFB 003", "key!"} {
		if bytes.Contains(seen, []byte(secret)) {
			t.Errorf("the relay could read %q", secret)
		}
	}
	s.Close()
	eventually(t, "the Mac lets go of its screen", func() bool { return mac.open.Load() == 0 })
}

func TestAScreenThatIsntOpened(t *testing.T) {
	mac := newStandIn(t)
	w := world(t, func(w *proving.World) { never(w); w.Server.Screen = mac.dial })
	no := func(uses permit.Use, why string) {
		t.Helper()
		if s, err := direct.Screen(connect(t, w, uses)); err == nil || !strings.Contains(err.Error(), why) {
			if err == nil {
				s.Close()
			}
			t.Errorf("want %q: %v", why, err)
		}
	}
	no(permit.Terminal, "doesn't include the screen")
	if mac.open.Load() != 0 {
		t.Fatal("the Mac opened its screen all the same")
	}
	c := connect(t, w, permit.Screen)
	for range 4 {
		s, err := direct.Screen(c)
		if err != nil {
			t.Fatal(err)
		}
		greeting(t, s)
	}
	again := connect(t, w, permit.Screen) // connecting again doesn't give a device more
	for _, c := range []*ssh.Client{c, again} {
		if _, err := direct.Screen(c); err == nil || !strings.Contains(err.Error(), "too many") {
			t.Error(err)
		}
	}
	c.Close()
	eventually(t, "the Mac lets go of all of them", func() bool { return mac.open.Load() == 0 })
	w.Server.Screen = func() (net.Conn, error) { return nil, errors.New("connection refused") }
	no(permit.Screen, "Screen Sharing is off")
	w.Server.Screen = nil
	no(permit.Screen, "doesn't offer its screen")
}

// A removal ends a screen in the middle of a picture, also if whoever looks has stopped reading.
func TestARemovalEndsAScreen(t *testing.T) {
	mac := newStandIn(t)
	w := world(t, func(w *proving.World) { never(w); w.Server.Screen = mac.dial })
	c := connect(t, w, permit.Screen)
	busy, err := direct.Screen(c)
	if err != nil {
		t.Fatal(err)
	}
	stuck, err := direct.Screen(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []io.ReadWriter{busy, stuck} {
		greeting(t, s)
		s.Write(ask(1 << 30))
	}
	go io.Copy(io.Discard, busy)
	time.Sleep(50 * time.Millisecond)
	from := time.Now()
	w.Service.Publish(remove(t, w, w.Device.PublicKey()))
	ends(t, c)
	eventually(t, "the Mac lets go of its screen", func() bool { return mac.open.Load() == 0 })
	t.Logf("ended %v after the admin published the removal", time.Since(from).Round(time.Millisecond))
}

// What a screen sharing app on the device connects to.
func TestAnAppOnTheDeviceUsesTheScreen(t *testing.T) {
	mac := newStandIn(t)
	w := world(t, func(w *proving.World) { never(w); w.Server.Screen = mac.dial })
	c := connect(t, w, permit.Screen)
	open, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer open.Close()
	if err := direct.ServeScreen(c, open); err == nil || !strings.Contains(err.Error(), "only for this device") {
		t.Fatal("the whole network could use it:", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go direct.ServeScreen(c, ln)
	app, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	greeting(t, app)
	app.Write(ask(100))
	b := make([]byte, 100)
	if _, err := io.ReadFull(app, b); err != nil || !bytes.Equal(b, mac.picture[:100]) {
		t.Fatal(err)
	}
	app.Close()
	eventually(t, "the Mac lets go of its screen", func() bool { return mac.open.Load() == 0 })
	c.Close()
	if app, err = net.Dial("tcp", ln.Addr().String()); err != nil {
		t.Fatal(err)
	}
	defer app.Close()
	app.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := app.Read(b); n != 0 || err != io.EOF {
		t.Fatal("an app is left waiting after the session ended", n, err)
	}
}

// The same work both ways: as screens go today, and inside the session.
func BenchmarkScreen(b *testing.B) {
	mac := newStandIn(b)
	w, err := proving.Start(proving.Options{Raw: mac.at, Change: func(w *proving.World) { w.Server.Screen = mac.dial }})
	if err != nil {
		b.Fatal(err)
	}
	defer w.Close()
	c := connect(b, w, permit.Screen)
	for name, open := range map[string]func() (io.ReadWriteCloser, error){
		"today":  func() (io.ReadWriteCloser, error) { return direct.Through(w.Relay, proving.RawPort) },
		"inside": func() (io.ReadWriteCloser, error) { return direct.Screen(c) },
	} {
		for size, n := range map[string]int{"small change, 1 KB": 1 << 10, "whole screen, 4 MB": 4 << 20} {
			b.Run(name+"/"+size, func(b *testing.B) {
				s, err := open()
				if err != nil {
					b.Fatal(err)
				}
				defer s.Close()
				greeting(b, s)
				b.SetBytes(int64(n))
				buf := make([]byte, n)
				for b.Loop() {
					s.Write(ask(n))
					if _, err := io.ReadFull(s, buf); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}
