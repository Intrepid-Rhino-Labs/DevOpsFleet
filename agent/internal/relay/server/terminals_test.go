//go:build darwin

package server

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/config"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/machines"
	"golang.org/x/crypto/ssh"
)

// onlyFtermAt checks every way to a Mac except Fleet Terminal. The Mac in these tests would answer all of them, so what
// refuses is the relay.
func onlyFtermAt(t *testing.T, rl *relay, owner *browser, m *mac, id string) {
	t.Helper()
	// Its pages, sockets and data, for its own owner.
	for _, path := range []string{"/", "/screen", "/display", "/vnc", "/ws"} {
		if res, body := owner.do("GET", "/"+id+path, nil); res.StatusCode != 404 {
			t.Errorf("GET %s = %d %s", path, res.StatusCode, body)
		}
	}
	for _, path := range []string{"/ws", "/vnc"} {
		if c, _, err := rl.dialWS(owner, "/"+id+path, rl.http.URL); err == nil {
			c.Close()
			t.Errorf("a socket opened at %s", path)
		}
	}
	for path, body := range map[string]any{"/update": nil, "/auto-update": map[string]bool{"on": true}} {
		if res, b := owner.do("POST", "/api/machines/"+id+path, body); res.StatusCode != 409 {
			t.Errorf("POST %s = %d %s", path, res.StatusCode, b)
		}
	}
	// Its agent's calls, for anything else Fleet does.
	for path, method := range map[string]string{"/api/agent/offload": "POST", "/api/agent/update": "POST", "/api/agent/leases": "GET"} {
		var send any
		if method == "POST" {
			send = map[string]string{"op": "get", "version": "1.0.0"}
		}
		if res, b := rl.browser().do(method, path, send, agentKeyHeader, m.cfg.AgentKey); res.StatusCode != 403 && res.StatusCode != 409 {
			t.Errorf("%s = %d %s", path, res.StatusCode, b)
		}
	}
	// SSH: the owner's own key, and the agents server's.
	reg, _ := rl.s.Registry.Get(id)
	key := newSigner(t).PublicKey()
	if _, err := rl.s.AdminKeys.Add(owner.id(), "laptop", string(ssh.MarshalAuthorizedKey(key))); err != nil {
		t.Fatal(err)
	}
	if g, err := rl.s.Authorize("admin", key); err != nil || len(g.Open) != 0 {
		t.Errorf("the owner's SSH key opens %+v %v", g, err)
	}
	agents := newSigner(t).PublicKey()
	b, _ := json.Marshal(Compute{AgentsPubkey: bare(agents)})
	os.WriteFile(rl.s.Dir.Path("compute.json"), b, 0o600)
	if g, err := rl.s.Authorize("agents", agents); err != nil || len(g.Open) != 0 {
		t.Errorf("the agents server's key opens %+v %v", g, err)
	}
	os.Remove(rl.s.Dir.Path("compute.json"))
	if p := rl.s.offloadPort([]*machines.Machine{reg})(id); p != 0 {
		t.Errorf("offload may use port %d", p)
	}
	if got := lending([]*machines.Machine{reg}); len(got) != 0 {
		t.Error("it may lend slots")
	}
	// Letting others in opens nothing.
	owner.do("PUT", "/api/machines/"+id+"/access", map[string]any{"everyone": machines.Uses, "people": map[string]any{}})
	if a := rl.s.owners().Allowed("anyone", reg); len(a) != 0 {
		t.Errorf("others may %v", a)
	}
}

func TestAMacThatSharesOnlyItsTerminals(t *testing.T) {
	rl := newRelay(t)
	boss := rl.owner()
	ann, admin := rl.invited(boss, "contributor", "Ann"), rl.invited(boss, "admin", "Ada")
	m := rl.joinAs(ann, "studio", machines.ModeTerminals)
	if m.cfg.Ports != (config.Ports{Web: m.cfg.Ports.Web}) || m.cfg.Ports.Web == 0 || m.cfg.Mode != config.ModeTerminals || m.cfg.Compute != nil {
		t.Fatalf("it was told %+v", m.cfg)
	}
	// Its key holds that one port and no other.
	if g, err := rl.s.Authorize("tunnel", m.signer.PublicKey()); err != nil || len(g.Listen) != 1 || !g.Listen[m.cfg.Ports.Web] || len(g.Open) != 0 {
		t.Fatalf("its tunnel = %+v %v", g, err)
	}

	row := func(b *browser) map[string]any {
		_, body := b.do("GET", "/api/machines", nil)
		var list []map[string]any
		json.Unmarshal(body, &list)
		if len(list) != 1 {
			t.Fatalf("machines = %s", body)
		}
		return list[0]
	}
	m.says(map[string]any{"version": "0.0.1", "system": map[string]any{"cpu": 3, "console_user": "ann"}, "fterm": map[string]int{"interface": 2}, "sessions": []any{}})
	r := row(ann)
	if r["mode"] != "terminals" || r["online"] != true || r["fterm"] == nil || len(r["may"].([]any)) != 0 || r["screens"] != nil || r["compute"] != nil {
		t.Errorf("its owner sees %v", r)
	}
	for _, k := range []string{"version", "latest", "auto_update", "update_request"} {
		if _, has := r[k]; has {
			t.Errorf("its owner is told %s", k)
		}
	}
	for _, b := range []*browser{boss, admin} {
		r := row(b)
		if sys, _ := r["system"].(map[string]any); r["fterm"] != nil || r["version"] != nil || sys["console_user"] != nil {
			t.Errorf("someone else sees %v", r)
		}
	}

	app := m.openFterm(t)
	c, _, err := rl.dialWS(ann, "/studio/ft/ws?id=a", rl.http.URL)
	if err != nil {
		t.Fatalf("its owner can't open its terminals: %v", err)
	}
	c.Close()
	if res, body := ann.do("GET", "/studio/ft/api/layout", nil); res.StatusCode != 409 || string(body) != `{"rev":2}` {
		t.Errorf("its data = %d %s", res.StatusCode, body)
	}
	reached := app.last()
	for _, b := range []*browser{boss, admin} {
		if res, _ := b.do("GET", "/studio/ft/api/layout", nil); res.StatusCode != 403 {
			t.Errorf("someone else's request = %d", res.StatusCode)
		}
		if c, _, err := rl.dialWS(b, "/studio/ft/ws?id=a", rl.http.URL); err == nil {
			c.Close()
			t.Error("someone else opened its terminals")
		}
	}
	if app.last() != reached {
		t.Error("someone else's request reached the Mac")
	}
	onlyFtermAt(t, rl, ann, m, "studio")
}

func TestAModeThisRelayDoesntKnowHasNothing(t *testing.T) {
	rl := newRelay(t)
	owner := rl.owner()
	m := rl.join(owner, "studio")
	path := rl.s.Dir.Path("machines.json")
	b, _ := os.ReadFile(path)
	old := `"mode": "native"`
	if !strings.Contains(string(b), old) {
		t.Fatalf("machines.json = %s", b)
	}
	os.WriteFile(path, []byte(strings.Replace(string(b), old, `"mode": "hologram"`, 1)), 0o600)
	if g, err := rl.s.Authorize("tunnel", m.signer.PublicKey()); err == nil {
		t.Errorf("its tunnel = %+v", g)
	}
	if g, err := rl.s.Authorize("boxhost", m.signer.PublicKey()); err == nil {
		t.Errorf("its tunnel as a container Mac = %+v", g)
	}
	if res, _ := owner.do("GET", "/studio/ft/api/layout", nil); res.StatusCode != 404 {
		t.Errorf("its Fleet Terminal = %d", res.StatusCode)
	}
	onlyFtermAt(t, rl, owner, m, "studio")
}
