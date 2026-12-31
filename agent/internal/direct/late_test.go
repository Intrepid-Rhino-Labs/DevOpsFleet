//go:build darwin

package direct

import (
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net"
	"testing"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/permit"
	"golang.org/x/crypto/ssh"
)

// A relay that takes a stream and never answers can't leave either end waiting for good.
func TestNeitherEndWaitsForeverForTheOther(t *testing.T) {
	was := handshakeTime
	handshakeTime = 100 * time.Millisecond
	defer func() { handshakeTime = was }()
	f := newFleet(t, permit.Terminal)
	done := make(chan string, 2)
	a, b := net.Pipe()
	go io.Copy(io.Discard, b)
	go func() {
		if _, err := Connect(a, f.onDevice, f.choice, f.device, f.grant); err == nil {
			t.Error("connected to nothing")
		}
		done <- "device"
	}()
	c, d := net.Pipe()
	go io.Copy(io.Discard, d)
	go func() { f.srv.serve(c); done <- "Mac" }()
	for range 2 {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("still waiting")
		}
	}
}

func testKey(t *testing.T) ssh.Signer {
	t.Helper()
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	s, err := ssh.NewSignerFromSigner(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
