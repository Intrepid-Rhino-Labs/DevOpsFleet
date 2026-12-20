package offload

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/auth"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/machines"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/offloadrules"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/server"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/sshgw"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/store"
	"golang.org/x/crypto/ssh"
)

// The seam (seam_test.go) against the Go relay (fleet-relay), run in this process with one offload pair
// already set up and ready.
func TestAPortTheLeaderAsksForOpensThroughTheGoRelay(t *testing.T) {
	if err := CheckManaged(); err != nil {
		t.Skip(err)
	}
	seamAskForward(t, startGoRelay(t, pairKey))
}

func startGoRelay(t *testing.T, key string) harness {
	t.Helper()
	dir := store.Dir(t.TempDir())
	keys := map[string]string{}
	var reg []*machines.Machine
	for i, id := range []string{"lead", "follow"} {
		pub, _, _ := ed25519.GenerateKey(rand.Reader)
		sp, _ := ssh.NewPublicKey(pub)
		agentKey := make([]byte, 32)
		rand.Read(agentKey)
		keys[id] = hex.EncodeToString(agentKey)
		reg = append(reg, &machines.Machine{ID: id, Label: id, Index: i, Pubkey: string(ssh.MarshalAuthorizedKey(sp)[:len(ssh.MarshalAuthorizedKey(sp))-1]),
			Status: "active", AgentKey: keys[id], Mode: machines.ModeNative, ApprovedBy: "Harness"})
	}
	if err := store.Save(dir.Path("machines.json"), reg, 0o600); err != nil {
		t.Fatal(err)
	}
	people := &auth.People{Dir: dir}
	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	host, _ := ssh.NewSignerFromKey(hostPriv)
	s := &server.Server{Dir: dir, Registry: &machines.Registry{Dir: dir}, People: people, Auth: &auth.Service{People: people},
		AdminKeys: &server.AdminKeys{Dir: dir}, Updates: &server.Updates{Dir: dir}, Vaults: &server.Vaults{Dir: dir},
		Slots: &server.Slots{Dir: dir}, Offload: &server.Offload{Dir: dir}, Plain: true}
	s.Gateway = &sshgw.Gateway{HostKey: host, Authorize: s.Authorize}
	t.Cleanup(s.Gateway.Close)

	state, pair := goReadyPair(t, reg, key)
	if err := store.Save(dir.Path("offload.json"), state, 0o600); err != nil {
		t.Fatal(err)
	}
	code, _ := people.NewSetupCode()
	owner, err := people.ClaimSetup(code, "Harness")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.AssignOwners(); err != nil { // both Macs are the harness's
		t.Fatal(err)
	}
	token, _ := people.NewSession(owner.ID)
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	return harness{URL: srv.URL, Pair: pair, Keys: keys,
		Admin: map[string]string{"Cookie": auth.CookieName + "=" + token, "X-Fleet-Request": "1"}}
}

// goReadyPair is a pair whose setup finished, made through the same rules the relay uses.
func goReadyPair(t *testing.T, reg []*machines.Machine, key string) (*offloadrules.State, string) {
	t.Helper()
	state := offloadrules.Empty()
	sshPort := func(id string) int {
		for _, m := range reg {
			if m.ID == id {
				return m.Ports().SSH
			}
		}
		return 0
	}
	known := map[string]offloadrules.Machine{}
	for _, m := range reg {
		known[m.ID] = offloadrules.Machine{Mode: m.ModeOf(), TunnelKey: m.Pubkey}
	}
	boot := map[string]string{}
	for _, m := range []string{"lead", "follow"} {
		b := make([]byte, 16)
		rand.Read(b)
		boot[m] = hex.EncodeToString(b)
	}
	const hostKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHH"
	st := offloadrules.New(state, time.Now().Unix(), sshPort)
	pair, err := offloadrules.Do(func() *offloadrules.Pair {
		p := st.Create(known, "lead", "follow", []any{"projects"}, false, "harness", false)
		run := p.Run.ID
		for _, m := range []string{"lead", "follow"} {
			st.Task(m, boot[m])
		}
		st.Identify("follow", run, boot["follow"], hostKey, "me")
		text := `{"steps": [], "claude_says": ""}`
		for _, m := range []string{"lead", "follow"} {
			st.SubmitPlan(m, run, boot[m], text, offloadrules.Digest("plan", run, m, "", text))
		}
		for _, m := range []string{"lead", "follow"} {
			st.DecidePlan(p.ID, run, m, offloadrules.Digest("plan", run, m, "", text), true, "harness")
		}
		value, _ := json.Marshal(map[string]any{"key": key, "port": sshPort("follow")})
		rid := "eeeeeeeeeeeeeeee"
		d := offloadrules.Digest("relay-access", run, "lead", rid, string(value))
		st.Request("lead", run, boot["lead"], rid, "relay-access", string(value), d)
		st.Decide(p.ID, run, rid, d, true, "harness")
		st.Take("lead", run, boot["lead"], rid, d)
		for _, what := range []string{"set-up", "checked"} {
			for _, m := range []string{"lead", "follow"} {
				st.Report(m, run, boot[m], what, "")
			}
		}
		return p
	})
	if err != nil {
		t.Fatal(err)
	}
	if pair.Run.State != "ready" {
		t.Fatalf("the harness link ended %s: %s", pair.Run.State, pair.Run.Why)
	}
	return state, pair.ID
}

func TestTheOwnersLimitsReachTheMac(t *testing.T) {
	h := startGoRelay(t, pairKey)
	follow := home(t)
	client, err := newClient(h.URL, h.Keys["follow"], &http.Client{})
	if err != nil {
		t.Fatal(err)
	}
	client.Limits = &Limits{Home: follow, Log: t.Logf}
	var view struct {
		Received bool
		Others   machines.JobLimits
	}
	h.admin(t, "PUT", "/api/machines/follow/limits", map[string]any{"others": map[string]any{"away_min": 15}}, &view)
	if view.Received || view.Others.AwayMin != 15 {
		t.Fatalf("saved %+v", view)
	}
	for range 2 { // the first call is given them, and the second says it has them
		if _, _, err := client.Task(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	h.admin(t, "GET", "/api/machines/follow/limits", nil, &view)
	if !view.Received {
		t.Fatalf("the relay doesn't know they arrived: %+v", view)
	}
	var kept struct {
		Others  map[string]any
		Leaders []string
	}
	data, _ := os.ReadFile(filepath.Join(follow, "offload", "limits.json"))
	if json.Unmarshal(data, &kept) != nil || kept.Others["away_min"] != 15.0 || !slices.Contains(kept.Leaders, "lead") {
		t.Fatalf("the Mac kept %s", data)
	}
}

// sentLimits is one set of limits as the relay sends it.
func sentLimits() any { return machines.JobLimits{} }
