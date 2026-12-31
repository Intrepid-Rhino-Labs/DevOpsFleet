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
	k, mac := testKey(t), testKey(t)
	raw, id, err := permit.NewCompany([]ssh.Signer{k, testKey(t)})
	if err != nil {
		t.Fatal(err)
	}
	trust, err := permit.Found(raw, id)
	if err != nil {
		t.Fatal(err)
	}
	p, err := permit.Grant(k, k.PublicKey(), mac.PublicKey(), "ada", []permit.Use{permit.Terminal}, time.Now(), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan string, 2)
	a, b := net.Pipe()
	go io.Copy(io.Discard, b)
	go func() {
		if _, err := Connect(a, trust, permit.MacName(mac.PublicKey()), k, p); err == nil {
			t.Error("connected to nothing")
		}
		done <- "device"
	}()
	c, d := net.Pipe()
	go io.Copy(io.Discard, d)
	go func() { (&Server{Host: mac, Mac: mac.PublicKey(), Trust: trust}).serve(c); done <- "Mac" }()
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
