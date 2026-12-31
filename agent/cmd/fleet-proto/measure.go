//go:build darwin

package main

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"os/exec"
	"slices"
	"sync"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/direct/proving"
)

// host is the Mac whose screen is looked at, and a throwaway relay, which listens on address while this runs. what is
// "stand-in", or "screen" for its own Screen Sharing, which then asks for a sign-in of its own. It ends when the viewer goes.
func host(address string, slow time.Duration, what string) error {
	screen := "127.0.0.1:5900"
	if what != "screen" {
		ln, err := proving.StandIn()
		if err != nil {
			return err
		}
		defer ln.Close()
		screen = ln.Addr().String()
	}
	w, err := proving.Start(proving.Options{Listen: address, Raw: screen, Change: func(w *proving.World) {
		w.Server.Screen = func() (net.Conn, error) { return net.DialTimeout("tcp", screen, 5*time.Second) }
	}})
	if err != nil {
		return err
	}
	defer w.Close()
	at, code, left, err := w.Expect(slow)
	if err != nil {
		return err
	}
	fmt.Printf("JOIN %s %s\n", at, code)
	select {
	case <-left:
		return nil
	case <-time.After(15 * time.Minute):
		return errors.New("the time is up")
	}
}

type way struct {
	name string
	open func() (io.ReadWriteCloser, error)
}

// view compares a screen as it goes today with one inside the session. what is "stand-in"; "greeting", which stops where a
// real screen asks for a sign-in; or "screen", where a person signs in and looks.
func view(at, code, what string) error {
	v, err := proving.ViewFrom(at, code)
	if err != nil {
		return err
	}
	defer v.Close()
	ways := []way{{"today", v.Today}, {"inside", v.Inside}}
	if what == "screen" {
		return look(ways)
	}
	return measure(ways, what == "greeting")
}

func measure(ways []way, greetingOnly bool) error {
	took := map[string][]time.Duration{}
	time1 := func(what, way string, f func() error) error {
		from := time.Now()
		err := f()
		took[what+"\t"+way] = append(took[what+"\t"+way], time.Since(from))
		return err
	}
	b := make([]byte, 4<<20)
	greet := func(s io.Reader) error {
		if _, err := io.ReadFull(s, b[:12]); err != nil || string(b[:4]) != "RFB " {
			return fmt.Errorf("no greeting: %q, %v", b[:12], err)
		}
		return nil
	}
	asks := map[string]string{}
	for range 10 {
		for _, way := range ways { // in turn, so that a busy moment on the network falls on both
			var s io.ReadWriteCloser
			err := time1("open and greet", way.name, func() (err error) {
				if s, err = way.open(); err == nil {
					err = greet(s)
				}
				return
			})
			if err != nil {
				return fmt.Errorf("%s: %w", way.name, err)
			}
			if greetingOnly {
				err = time1("until it asks for a sign-in", way.name, func() error {
					if _, err := s.Write([]byte("RFB 003.889\n")); err != nil {
						return err
					}
					if _, err := io.ReadFull(s, b[:1]); err != nil {
						return err
					}
					n := int(b[0])
					_, err := io.ReadFull(s, b[:n])
					asks[way.name] = fmt.Sprint(b[:n])
					return err
				})
			}
			s.Close()
			if err != nil {
				return fmt.Errorf("%s: %w", way.name, err)
			}
		}
	}
	if greetingOnly {
		fmt.Println("kinds of sign-in offered:", asks)
	} else {
		open := map[string]io.ReadWriteCloser{}
		for _, way := range ways {
			s, err := way.open()
			if err != nil {
				return err
			}
			defer s.Close()
			if err := greet(s); err != nil {
				return err
			}
			open[way.name] = s
		}
		get := func(what, way string, n int) error {
			return time1(what, way, func() error {
				if _, err := open[way].Write(binary.BigEndian.AppendUint64(nil, uint64(n)<<32)); err != nil {
					return err
				}
				_, err := io.ReadFull(open[way], b[:n])
				return err
			})
		}
		for i := range 200 {
			for _, way := range ways {
				if err := get("small change, 1 KB", way.name, 1<<10); err != nil {
					return err
				}
				if i%20 == 0 {
					if err := get("whole screen, 4 MB", way.name, 4<<20); err != nil {
						return err
					}
				}
			}
		}
	}
	keys := make([]string, 0, len(took))
	for k := range took {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		d := took[k]
		slices.Sort(d)
		fmt.Printf("%s\tmiddle %.2f ms\tslowest tenth %.2f ms\t(%d)\n", k, ms(d[len(d)/2]), ms(d[len(d)*9/10]), len(d))
	}
	return nil
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

// look opens Screen Sharing for each way in turn, without saying which is which until the end. It keeps only times and
// amounts, never what is on the screen.
func look(ways []way) error {
	rand.Shuffle(len(ways), func(i, j int) { ways[i], ways[j] = ways[j], ways[i] })
	enter := bufio.NewReader(os.Stdin)
	results := []string{}
	for i, w := range ways {
		fmt.Printf("\nScreen %d of %d. Press Return to open Screen Sharing. Sign in, use it for about a minute, then close its window.\n", i+1, len(ways))
		if _, err := enter.ReadString('\n'); err != nil {
			return err
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			return err
		}
		m := &meter{}
		err = func() error {
			defer ln.Close()
			if err := exec.Command("open", "vnc://"+ln.Addr().String()).Run(); err != nil {
				return err
			}
			return m.serve(ln, w, 3*time.Second, 2*time.Minute)
		}()
		if err != nil {
			return err
		}
		results = append(results, fmt.Sprintf("Screen %d was %q: %s", i+1, w.name, m))
	}
	fmt.Println()
	for _, r := range results {
		fmt.Println(r)
	}
	return nil
}

// meter times what passes. An answer is timed from something the viewer sends after a quiet moment to the next thing that
// comes back, and only once pictures have started.
type meter struct {
	mu       sync.Mutex
	got      int
	last     time.Time // anything came back
	asked    time.Time // zero if nothing is waited for
	answers  []time.Duration
	second   time.Time
	inSecond int
	most     int
}

const (
	quiet    = 100 * time.Millisecond
	pictures = 200 << 10 // more than signing in takes
)

func (m *meter) sent(now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.asked.IsZero() && m.got > pictures && now.Sub(m.last) > quiet {
		m.asked = now
	}
}

func (m *meter) came(now time.Time, n int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.asked.IsZero() {
		m.answers = append(m.answers, now.Sub(m.asked))
		m.asked = time.Time{}
	}
	if now.Sub(m.second) > time.Second {
		m.second, m.inSecond = now, 0
	}
	m.got += n
	m.inSecond += n
	m.last, m.most = now, max(m.most, m.inSecond)
}

func (m *meter) String() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.answers) == 0 {
		return fmt.Sprintf("%.1f MB, too little to time", float64(m.got)/1e6)
	}
	slices.Sort(m.answers)
	return fmt.Sprintf("answers after %.1f ms (middle), %.1f ms (slowest tenth), %d timed; %.1f MB in all, at most %.1f MB in a second",
		ms(m.answers[len(m.answers)/2]), ms(m.answers[len(m.answers)*9/10]), len(m.answers), float64(m.got)/1e6, float64(m.most)/1e6)
}

// looked says whether pictures have started.
func (m *meter) looked() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.got > pictures
}

// serve carries what Screen Sharing opens until all of it has been closed for gone, once there have been pictures. It may
// connect more than once, also while the person is still signing in, so before that it gets signIn.
func (m *meter) serve(ln net.Listener, w way, gone, signIn time.Duration) error {
	change := make(chan int)
	ended := make(chan struct{})
	defer close(ended)
	tell := func(n int) {
		select {
		case change <- n:
		case <-ended:
		}
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				tell(1)
				defer tell(-1)
				defer c.Close()
				s, err := w.open()
				if err != nil {
					fmt.Fprintln(os.Stderr, "the screen didn't open:", err)
					return
				}
				defer s.Close()
				done := make(chan struct{}, 2)
				go func() {
					io.Copy(s, noting{c, func(int) { m.sent(time.Now()) }})
					done <- struct{}{}
				}()
				go func() {
					io.Copy(c, noting{s, func(n int) { m.came(time.Now(), n) }})
					done <- struct{}{}
				}()
				<-done
			}()
		}
	}()
	open, wait := 0, time.After(signIn)
	for {
		select {
		case n := <-change:
			if open += n; open > 0 {
				wait = nil
			} else if m.looked() {
				wait = time.After(gone)
			} else {
				wait = time.After(signIn)
			}
		case <-wait:
			return nil
		}
	}
}

type noting struct {
	io.Reader
	note func(int)
}

func (r noting) Read(b []byte) (int, error) {
	n, err := r.Reader.Read(b)
	if n > 0 {
		r.note(n)
	}
	return n, err
}
