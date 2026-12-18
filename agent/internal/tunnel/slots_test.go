package tunnel

import (
	"bufio"
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSlotPortsAreCarriedWhileListedAndOnceTheRelayAllowsThem(t *testing.T) {
	slotsEvery, slotRetry = 50*time.Millisecond, 100*time.Millisecond
	sshd := func(banner string) func() (net.Conn, error) {
		return func() (net.Conn, error) {
			a, b := net.Pipe()
			go func() { b.Write([]byte(banner + "\r\n")); b.Close() }()
			return a, nil
		}
	}
	relay, cfg, signer := setup(t) // nothing allowed yet: the leases aren't ready on the relay
	var mu sync.Mutex
	carried := []SlotPort{{Lease: "aaaaaaaaaaaaaaaa", Port: 4401, Dial: sshd("SSH-2.0-slot-a")}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		RunSlots(ctx, cfg, signer, func() []SlotPort {
			mu.Lock()
			defer mu.Unlock()
			return append([]SlotPort(nil), carried...)
		})
		close(done)
	}()

	held := func(port uint32) bool {
		relay.mu.Lock()
		defer relay.mu.Unlock()
		return relay.byPort[port] != nil
	}
	waitFor := func(what string, cond func() bool) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); !cond(); {
			if time.Now().After(end) {
				t.Fatal(what)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	waitFor("the port was never asked for", func() bool {
		relay.mu.Lock()
		defer relay.mu.Unlock()
		return len(relay.forwards) > 0
	})
	relay.mu.Lock()
	relay.allowed[4401] = true // the relay applied the lease's keys
	relay.mu.Unlock()
	waitFor("a refused port wasn't asked for again on a new connection", func() bool { return held(4401) })

	ch, err := relay.open(4401)
	if err != nil {
		t.Fatal(err)
	}
	line, _ := bufio.NewReader(ch).ReadString('\n')
	if !strings.HasPrefix(line, "SSH-2.0-slot-a") {
		t.Fatalf("port 4401 led to %q", line)
	}
	relay.mu.Lock()
	conn := relay.byPort[4401]
	relay.mu.Unlock()
	if _, err := relay.openOn(conn, 4402); err == nil {
		t.Fatal("a slot connection took a channel for another port")
	}

	// The lease leaves: its connection closes, and the relay's listener with it.
	gone := make(chan struct{})
	go func() { conn.Wait(); close(gone) }()
	mu.Lock()
	carried = nil
	mu.Unlock()
	select {
	case <-gone:
	case <-time.After(5 * time.Second):
		t.Fatal("the connection of a port no longer carried stayed open")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("RunSlots didn't end with its context")
	}
}
