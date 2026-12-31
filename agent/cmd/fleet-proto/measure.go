//go:build darwin

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/direct"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/direct/proving"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/permit"
)

// measure compares a screen as it goes today with one inside the session, to a Mac that runs "fleet-proto far". The relay,
// which is a throwaway one, listens on host while this runs. With greetingOnly it stops at the sign-in that the screen asks
// for, so no picture is ever sent; otherwise the other end is a stand-in.
func measure(host string, slow time.Duration, greetingOnly bool) error {
	w, err := proving.Start(proving.Options{Listen: host})
	if err != nil {
		return err
	}
	defer w.Close()
	at, code, joined, err := w.Expect("far", slow)
	if err != nil {
		return err
	}
	fmt.Printf("JOIN %s %s\n", at, code)
	var m *proving.Mac
	select {
	case m = <-joined:
	case <-time.After(100 * time.Second):
		return errors.New("nobody joined")
	}
	c, err := w.ConnectTo(m, permit.Screen)
	if err != nil {
		return err
	}
	defer c.Close()
	ways := []struct {
		name string
		open func() (io.ReadWriteCloser, error)
	}{
		{"today", func() (io.ReadWriteCloser, error) { return w.RawScreen(m) }},
		{"inside", func() (io.ReadWriteCloser, error) { return direct.Screen(c) }},
	}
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

// far is the other Mac's part of measure. what is "stand-in", or "screen" for its own Screen Sharing.
func far(at, code, what string) error {
	screen := "127.0.0.1:5900"
	if what != "screen" {
		ln, err := proving.StandIn()
		if err != nil {
			return err
		}
		defer ln.Close()
		screen = ln.Addr().String()
	}
	return proving.JoinFrom(at, code, screen, 100*time.Second)
}
