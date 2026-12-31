package machines

import (
	"fmt"
	"strings"
	"testing"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/store"
)

// Strangers can make a public relay's Macs wait. They must not take all the room from one place.
func TestManyMacsWaitOnARelayForTerminals(t *testing.T) {
	r := &Registry{Dir: store.Dir(t.TempDir()), OnlyTerminals: true}
	n := 0
	join := func(ip string) error {
		n++
		_, err := r.Join(JoinRequest{Hostname: "Mac", Model: "Mac16,9", Arch: "arm64", OS: "macOS 26", MacUser: "pat", Mode: ModeTerminals,
			Pubkey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + fmt.Sprintf("%043d", n)}, ip)
		return err
	}
	in := 0
	for i := range 40 { // one customer with a /48, each time from another /64
		if join(fmt.Sprintf("2001:db8:1:%x::1", i)) == nil {
			in++
		}
	}
	if in != MaxPendingPerSite {
		t.Errorf("one site has %d waiting", in)
	}
	for i := range MaxPendingTerminals - MaxPendingPerSite {
		if err := join(fmt.Sprintf("203.0.113.%d", i)); err != nil {
			t.Fatalf("Mac %d: %v", i, err)
		}
	}
	if err := join("198.51.100.1"); err == nil || !strings.Contains(err.Error(), "too many") {
		t.Errorf("one more: %v", err)
	}
	seen := map[string]bool{}
	items, _ := r.loadEnrollments(r.now())
	for _, e := range items {
		if seen[e.PairingCode] {
			t.Error("two have the same code")
		}
		seen[e.PairingCode] = true
	}
}
