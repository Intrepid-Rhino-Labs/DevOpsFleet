//go:build darwin

// Command fleet-proto shows the owner-permissions prototype: a terminal on this Mac, reached through a relay that
// can't read it or open one itself. Everything runs in this one process, with keys that are gone when it ends. It
// isn't part of a Fleet release and never contacts your fleet.
package main

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/direct/proving"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/permit"
	"github.com/creack/pty"
	"golang.org/x/crypto/ssh"
)

func main() {
	log.SetOutput(os.Stderr)
	var err error
	switch a := os.Args[1:]; {
	case len(a) == 1 && a[0] == "try":
		err = try()
	case len(a) == 4 && a[0] == "measure": // measure ADDRESS DELAY stand-in|screen
		var slow time.Duration
		if slow, err = time.ParseDuration(a[2]); err == nil {
			err = measure(a[1], slow, a[3] == "screen")
		}
	case len(a) == 4 && a[0] == "far": // far RELAY CODE stand-in|screen, on the other Mac
		err = far(a[1], a[2], a[3])
	default:
		fmt.Fprintln(os.Stderr, "usage: fleet-proto try    (opens a terminal; type exit to end it)")
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "fleet-proto:", err)
		os.Exit(1)
	}
}

func try() error {
	w, err := proving.Start(proving.Options{})
	if err != nil {
		return err
	}
	defer w.Close()
	p, err := w.Grant(permit.Terminal)
	if err != nil {
		return err
	}
	c, err := w.Connect(p)
	if err != nil {
		return err
	}
	defer c.Close()
	fmt.Printf("Connected through a relay on this Mac to %s\nThe permission is for a terminal, for one day, signed by one of two admins. Type exit to end.\n\n",
		permit.MacName(w.Mac.PublicKey()))
	if err := terminal(c); err != nil {
		return err
	}
	fmt.Printf("\nThe relay carried %d bytes. It could read the start of the SSH handshake,\nwhich includes the Mac's public key and who signed it, and could see how much was sent and when. Not what was typed or shown.\n", len(w.Carried()))
	return nil
}

func terminal(c *ssh.Client) error {
	s, err := c.NewSession()
	if err != nil {
		return err
	}
	defer s.Close()
	rows, cols := 24, 80
	if r, c, err := pty.Getsize(os.Stdin); err == nil {
		rows, cols = r, c
		was, err := stty("-g")
		if err != nil {
			return err
		}
		if _, err := stty("raw", "-echo"); err != nil {
			return err
		}
		defer stty(strings.TrimSpace(was))
	}
	s.Stdin, s.Stdout, s.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := s.RequestPty("xterm-256color", rows, cols, nil); err != nil {
		return err
	}
	if err := s.Shell(); err != nil {
		return err
	}
	resized := make(chan os.Signal, 1)
	signal.Notify(resized, syscall.SIGWINCH)
	go func() {
		for range resized {
			if r, c, err := pty.Getsize(os.Stdin); err == nil {
				s.WindowChange(r, c)
			}
		}
	}()
	if err := s.Wait(); err != nil {
		if _, ended := err.(*ssh.ExitError); !ended {
			return err
		}
	}
	return nil
}

func stty(args ...string) (string, error) {
	cmd := exec.Command("stty", args...)
	cmd.Stdin = os.Stdin
	out, err := cmd.Output()
	return string(out), err
}
