//go:build darwin

package server

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/machines"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/slots"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/tunnel"
	"golang.org/x/crypto/ssh"
)

// fakeStatus stands in for Macs' /status answers, which the slots read.
type fakeStatus struct {
	mu   sync.Mutex
	st   map[string]map[string]any
	hook func(m *machines.Machine) // runs before a status is read
}

func (f *fakeStatus) set(id, js string) {
	var v map[string]any
	if js != "" {
		json.Unmarshal([]byte(js), &v)
	}
	f.mu.Lock()
	f.st[id] = v
	f.mu.Unlock()
}

func (f *fakeStatus) of(_ context.Context, m *machines.Machine) map[string]any {
	f.mu.Lock()
	hook := f.hook
	f.mu.Unlock()
	if hook != nil {
		hook(m)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.st[m.ID]
}

const offerBig = `{"available": true, "kinds": {"linux": {"max_cpus": 16, "max_memory_gib": 32, "max_disk_gib": 400, "max_count": 4}}}`

func bigStatus(leases string) string { return `{"offer": ` + offerBig + `, "leases": ` + leases + `}` }

func (rl *relay) consumerCall(key, method, path string, body any) (int, map[string]any) {
	rl.t.Helper()
	var r *strings.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = strings.NewReader(string(b))
	} else {
		r = strings.NewReader("")
	}
	req, _ := http.NewRequest(method, rl.http.URL+path, r)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		rl.t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]any
	json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

func (rl *relay) addConsumer(owner *browser, name string, kinds ...string) string {
	rl.t.Helper()
	res, body := owner.do("POST", "/api/slot-consumers", map[string]any{"name": name, "kinds": kinds, "own_team": false})
	var out struct {
		APIKey string `json:"api_key"`
	}
	json.Unmarshal(body, &out)
	if res.StatusCode != 201 || out.APIKey == "" {
		rl.t.Fatalf("add consumer: %d %s", res.StatusCode, body)
	}
	return out.APIKey
}

// A consumer leases a Linux slot on a Mac, the Mac takes it up with the agent's own code, and the holder
// reaches the slot's SSH through the relay's slots login, until it releases the lease.
func TestASlotIsLeasedReachedAndReleased(t *testing.T) {
	rl := newRelay(t)
	fake := &fakeStatus{st: map[string]map[string]any{}}
	rl.s.StatusOf = fake.of
	owner := rl.owner()
	member := rl.member(owner)
	m := rl.join(owner, "big")
	fake.set("big", bigStatus("[]"))

	if res, _ := member.do("POST", "/api/slot-consumers", map[string]any{"name": "checks", "kinds": []string{"linux"}}); res.StatusCode != 403 {
		t.Fatalf("a member adds a consumer: %d", res.StatusCode)
	}
	key := rl.addConsumer(owner, "checks", "linux")
	other := rl.addConsumer(owner, "other", "linux")
	for _, bad := range []map[string]any{{"name": "Bad Name", "kinds": []string{"linux"}}, {"name": "x", "kinds": []string{}},
		{"name": "x", "kinds": []string{"windows"}}, {"name": "x", "kinds": []string{"macos"}}, {"name": "x", "kinds": []string{"linux"}, "own_team": "yes"}} {
		if res, _ := owner.do("POST", "/api/slot-consumers", bad); res.StatusCode != 400 {
			t.Fatalf("%v: %d", bad, res.StatusCode)
		}
	}
	if res, _ := owner.do("POST", "/api/slot-consumers", map[string]any{"name": "checks", "kinds": []string{"linux"}}); res.StatusCode != 409 {
		t.Fatal("a second consumer of the same name")
	}
	if _, body := member.do("GET", "/api/slot-consumers", nil); !strings.Contains(string(body), `"name":"checks"`) {
		t.Fatalf("consumers = %s", body)
	}
	raw, _ := os.ReadFile(rl.s.Dir.Path("slots.json"))
	if strings.Contains(string(raw), key) {
		t.Fatal("the consumer's key is kept, not only its hash")
	}
	if info, _ := os.Stat(rl.s.Dir.Path("slots.json")); info.Mode().Perm() != 0o600 {
		t.Fatalf("slots.json mode %v", info.Mode())
	}

	for _, k := range []string{"", strings.Repeat("x", 43), "nope"} {
		if code, _ := rl.consumerCall(k, "GET", "/api/slots", nil); code != 401 {
			t.Fatalf("key %q: %d", k, code)
		}
	}
	code, list := rl.consumerCall(key, "GET", "/api/slots", nil)
	relayInfo, _ := list["relay"].(map[string]any)
	if code != 200 || len(list["offers"].([]any)) != 1 || relayInfo["user"] != "slots" || relayInfo["port"] != float64(rl.s.SSHPort) ||
		relayInfo["host_key"] != rl.s.HostKey {
		t.Fatalf("slots = %d %v", code, list)
	}

	holder := newSigner(t)
	size := map[string]int{"cpus": 4, "memory_gib": 8, "disk_gib": 60}
	if code, _ := rl.consumerCall(key, "POST", "/api/slots/leases", map[string]any{"kind": "macos", "label": "x", "pubkey": bare(holder.PublicKey())}); code != 403 {
		t.Fatalf("a kind it may not lease: %d", code)
	}
	if code, _ := rl.consumerCall(key, "POST", "/api/slots/leases", map[string]any{"kind": "linux", "size": size, "label": "a\u202eb", "pubkey": bare(holder.PublicKey())}); code != 400 {
		t.Fatalf("a lookalike label: %d", code)
	}
	code, lease := rl.consumerCall(key, "POST", "/api/slots/leases", map[string]any{"kind": "linux", "size": size, "label": "check host", "pubkey": bare(holder.PublicKey())})
	if code != 201 || lease["machine_id"] != "big" || lease["ssh_port"] != float64(4400) || lease["state"] != "requested" {
		t.Fatalf("lease = %d %v", code, lease)
	}
	id := lease["id"].(string)
	if code, _ := rl.consumerCall(other, "POST", "/api/slots/leases/"+id+"/renew", nil); code != 404 {
		t.Fatalf("another consumer renews it: %d", code)
	}
	if code, _ := rl.consumerCall(other, "POST", "/api/slots/leases", map[string]any{"kind": "linux", "size": size, "label": "x", "pubkey": bare(holder.PublicKey())}); code != 409 {
		t.Fatalf("another consumer uses the same key: %d", code)
	}

	// The Mac's agent reads its leases with its own client and agent key.
	got, err := slots.Fetch(context.Background(), http.DefaultClient, rl.http.URL, m.cfg.AgentKey)
	if err != nil || len(got.Leases) != 1 || got.Leases[0].ID != id || got.Leases[0].SSHPort != 4400 || !got.Offered {
		t.Fatalf("agent leases = %+v %v", got, err)
	}
	if _, err := slots.Fetch(context.Background(), http.DefaultClient, rl.http.URL, "x"); err == nil {
		t.Fatal("a wrong agent key read the leases")
	}

	// Until it's ready, the holder can't log in.
	if _, err := ssh.Dial("tcp", rl.sshAddr, slotsLogin(rl, holder)); err == nil {
		t.Fatal("the holder logged in before its lease was ready")
	}
	fake.set("big", bigStatus(`[{"id": "`+id+`", "state": "starting"}]`))
	rl.consumerCall(key, "GET", "/api/slots", nil)
	fake.set("big", bigStatus(`[{"id": "`+id+`", "state": "ready", "host_key": "`+bare(newSigner(t).PublicKey())+`"}]`))
	if _, list := rl.consumerCall(key, "GET", "/api/slots", nil); list["leases"].([]any)[0].(map[string]any)["state"] != "ready" {
		t.Fatalf("not ready: %v", list["leases"])
	}

	// The Mac carries the lease's port, on a connection of its own, as the agent does.
	vm := echoServer(t, "SSH-2.0-slot")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go tunnel.RunSlots(ctx, m.cfg, m.signer, func() []tunnel.SlotPort {
		return []tunnel.SlotPort{{Lease: id, Port: 4400, Dial: func() (net.Conn, error) { return net.Dial("tcp", vm) }}}
	})
	rl.waitOnline(4400, true)

	client, err := ssh.Dial("tcp", rl.sshAddr, slotsLogin(rl, holder))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	c, err := client.Dial("tcp", "localhost:4400")
	if err != nil {
		t.Fatal(err)
	}
	if l, _ := bufio.NewReader(c).ReadString('\n'); l != "SSH-2.0-slot\n" {
		t.Fatalf("slot said %q", l)
	}
	if _, err := client.Dial("tcp", fmt.Sprintf("localhost:%d", m.cfg.Ports.SSH)); err == nil {
		t.Fatal("the slots login opened the Mac's own SSH")
	}

	// Released: the holder's login closes, and the Mac's route for the port goes.
	if code, out := rl.consumerCall(key, "DELETE", "/api/slots/leases/"+id, nil); code != 200 || out["state"] != "ended" || out["ended_reason"] != "released by its holder" {
		t.Fatalf("release = %d %v", code, out)
	}
	done := make(chan error, 1)
	go func() { done <- client.Wait() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the holder's login outlived its lease")
	}
	rl.waitOnline(4400, false)
	if !rl.s.Gateway.Online(m.cfg.Ports.Web) {
		t.Fatal("the Mac's own tunnel went with the slot")
	}
	if got, _ := slots.Fetch(context.Background(), http.DefaultClient, rl.http.URL, m.cfg.AgentKey); len(got.Leases) != 0 {
		t.Fatal("an ended lease is still listed to the agent, which would keep running it")
	}

	// Removing a consumer ends its leases and its key stops working.
	code, lease = rl.consumerCall(key, "POST", "/api/slots/leases", map[string]any{"kind": "linux", "size": size, "label": "again", "pubkey": bare(holder.PublicKey())})
	if code != 201 {
		t.Fatalf("lease again: %d %v", code, lease)
	}
	if res, body := owner.do("DELETE", "/api/slot-consumers/checks", nil); res.StatusCode != 200 || string(body) != `{"removed":"checks"}` {
		t.Fatalf("remove = %d %s", res.StatusCode, body)
	}
	if code, _ := rl.consumerCall(key, "GET", "/api/slots", nil); code != 401 {
		t.Fatal("a removed consumer's key still works")
	}
	rl.s.Slots.mu.Lock()
	st := rl.s.Slots.load()
	rl.s.Slots.mu.Unlock()
	for _, l := range st.Leases {
		if l.ID == lease["id"] && (l.State != "ended" || *l.EndedReason != "its consumer was removed") {
			t.Fatalf("its lease: %s", l.State)
		}
	}
}

func slotsLogin(rl *relay, k ssh.Signer) *ssh.ClientConfig {
	return &ssh.ClientConfig{User: "slots", Auth: []ssh.AuthMethod{ssh.PublicKeys(k)},
		HostKeyCallback: ssh.FixedHostKey(rl.host.PublicKey()), Timeout: 5 * time.Second}
}

// Refreshes overlap: a status read before a newer one was applied for the same Mac is left out, or it would
// end a lease the Mac has since taken up.
func TestAnOlderStatusReadDuringANewerRefreshEndsNoLease(t *testing.T) {
	rl := newRelay(t)
	var clock struct {
		sync.Mutex
		now float64
	}
	clock.now = 1_000_000
	rl.s.Slots.Now = func() float64 { clock.Lock(); defer clock.Unlock(); return clock.now }
	fake := &fakeStatus{st: map[string]map[string]any{}}
	rl.s.StatusOf = fake.of
	owner := rl.owner()
	rl.join(owner, "big")
	fake.set("big", bigStatus("[]"))
	key := rl.addConsumer(owner, "checks", "linux")
	code, lease := rl.consumerCall(key, "POST", "/api/slots/leases", map[string]any{"kind": "linux", "label": "x",
		"size": map[string]int{"cpus": 1, "memory_gib": 1, "disk_gib": 1}, "pubkey": bare(newSigner(t).PublicKey())})
	if code != 201 {
		t.Fatal(code, lease)
	}
	id := lease["id"].(string)

	var fired atomic.Bool // the nested refresh runs the hook too, so it fires only on the first call
	fake.mu.Lock()
	fake.hook = func(m *machines.Machine) {
		if !fired.CompareAndSwap(false, true) {
			return
		}
		func() {
			// This refresh has read the clock; the Mac takes the lease up and a newer refresh applies that,
			// before this one's old status (no lease) is read.
			old := fake.st["big"]
			fake.mu.Lock()
			fake.st["big"] = nil
			fake.mu.Unlock()
			fake.set("big", bigStatus(`[{"id": "`+id+`", "state": "starting"}]`))
			clock.Lock()
			clock.now++
			clock.Unlock()
			if _, err := rl.s.refreshSlots(context.Background()); err != nil {
				t.Error(err)
			}
			fake.mu.Lock()
			fake.st["big"] = old
			fake.mu.Unlock()
		}()
	}
	fake.mu.Unlock()
	if _, err := rl.s.refreshSlots(context.Background()); err != nil {
		t.Fatal(err)
	}
	rl.s.Slots.mu.Lock()
	st := rl.s.Slots.load()
	rl.s.Slots.mu.Unlock()
	if st.Leases[0].State != "starting" {
		t.Fatalf("state %s (%v)", st.Leases[0].State, st.Leases[0].EndedReason)
	}
}
