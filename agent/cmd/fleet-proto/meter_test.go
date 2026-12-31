//go:build darwin

package main

import (
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestTheMeterTimesOnlyAnswersToSomethingNew(t *testing.T) {
	m, now := &meter{}, time.Now()
	at := func(ms int) time.Time { return now.Add(time.Duration(ms) * time.Millisecond) }
	m.sent(at(0)) // while signing in
	m.came(at(50), 1000)
	if len(m.answers) != 0 {
		t.Fatal("signing in was timed")
	}
	m.came(at(60), pictures)
	m.sent(at(70)) // pictures are still coming, so the next one may not be the answer
	m.came(at(80), 10)
	if len(m.answers) != 0 {
		t.Fatal("a picture that was on its way was taken for the answer")
	}
	m.sent(at(500))
	m.sent(at(505))
	m.came(at(520), 10)
	m.came(at(521), 10)
	if len(m.answers) != 1 || m.answers[0] != 20*time.Millisecond {
		t.Fatal(m.answers)
	}
	m.came(at(3000), 5)
	if m.most != 1000+pictures+30 || !strings.Contains(m.String(), "20.0 ms (middle)") {
		t.Fatal(m.most, m)
	}
}

// Screen Sharing may hang up while the person types a password, and come back.
func TestSigningInMayTakeMoreThanOneConnection(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	size := make(chan int, 2)
	size <- 12
	size <- pictures + 1
	w := way{"test", func() (io.ReadWriteCloser, error) {
		mine, far := net.Pipe()
		go func() { far.Write(make([]byte, <-size)); far.Close() }()
		return mine, nil
	}}
	m, ended := &meter{}, make(chan error, 1)
	go func() { ended <- m.serve(ln, w, 50*time.Millisecond, 20*time.Second) }()
	look := func() {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		io.Copy(io.Discard, c)
	}
	look()
	select {
	case <-ended:
		t.Fatal("it ended while the person was signing in")
	case <-time.After(300 * time.Millisecond):
	}
	look()
	select {
	case err := <-ended:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("it didn't end after the screen was closed")
	}
}
