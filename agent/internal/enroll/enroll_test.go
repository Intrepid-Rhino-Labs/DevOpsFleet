package enroll

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/config"
)

const hostKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHuR1a4tBRb8pHdcRsVLcvN9nPLWl6ZOqLJ0Q6VZ2lmq"

func TestEnsureKeyIsStableAndPrivate(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "tunnel_ed25519")
	_, pub1, err := EnsureKey(p)
	if err != nil {
		t.Fatal(err)
	}
	_, pub2, _ := EnsureKey(p)
	if pub1 != pub2 || !strings.HasPrefix(pub1, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI") || strings.Count(pub1, " ") != 1 {
		t.Fatalf("%q %q", pub1, pub2)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
}

func TestStartWaitApply(t *testing.T) {
	var polls atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("POST /enroll", func(w http.ResponseWriter, r *http.Request) {
		var req Request
		json.NewDecoder(r.Body).Decode(&req)
		if req.Pubkey == "" || req.Arch == "" {
			http.Error(w, `{"error":"bad"}`, 400)
			return
		}
		w.WriteHeader(201)
		json.NewEncoder(w).Encode(Started{Request: "r1", Token: "tok", PairingCode: "K7M-3QX", PollSeconds: 1})
	})
	mux.HandleFunc("GET /enroll/r1", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			http.Error(w, `{"error":"no such request"}`, 404)
			return
		}
		if polls.Add(1) < 2 {
			w.Write([]byte(`{"status":"pending"}`))
			return
		}
		w.Write([]byte(`{"status":"approved","machine":{"id":"studio","label":"Studio","ports":{"ssh":2223,"web":7682,"vnc":5902},"agent_key":"ak"},` +
			`"relay":{"host":"fleet.example","port":22,"user":"tunnel","host_key":"` + hostKey + `"},"admin_pubkey":"ssh-ed25519 AAAA","dashboard":"https://fleet.example/"}`))
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	dir := t.TempDir()
	_, pub, _ := EnsureKey(config.KeyPath(dir))
	s, err := Start(context.Background(), ts.URL, ThisMac(pub))
	if err != nil || s.PairingCode != "K7M-3QX" {
		t.Fatal(s, err)
	}
	ticks := 0
	r, err := Wait(context.Background(), ts.URL, s, func() { ticks++ })
	if err != nil || r.Status != "approved" || ticks != 1 {
		t.Fatal(r, err, ticks)
	}
	c, err := Apply(dir, r)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := config.Load(dir)
	if err != nil || loaded.ID != "studio" || loaded.Ports.Web != 7682 || loaded.Relay.HostKey != hostKey || c.Relay.User != "tunnel" || loaded.AgentKey != "ak" {
		t.Fatalf("%+v %v", loaded, err)
	}
	if _, err := Poll(context.Background(), ts.URL, &Started{Request: "r1", Token: "wrong"}); err == nil || !strings.Contains(err.Error(), "no such request") {
		t.Fatal(err)
	}
}

func TestApplyRejectsBadHostKey(t *testing.T) {
	r := &Result{Status: "approved"}
	r.Machine.ID = "x"
	r.Machine.AgentKey = "ak"
	r.Relay.HostKey = "not a key"
	if _, err := Apply(t.TempDir(), r); err == nil {
		t.Fatal("accepted a bad host key")
	}
}

func TestApplyNeedsAnAgentKey(t *testing.T) {
	_, pub, _ := EnsureKey(config.KeyPath(t.TempDir()))
	r := &Result{Status: "approved"}
	r.Machine.ID = "x"
	r.Relay.HostKey = pub
	if _, err := Apply(t.TempDir(), r); err == nil {
		t.Fatal("approval without an agent key was accepted")
	} else if !strings.Contains(err.Error(), "incomplete") {
		t.Fatal(err)
	}
}

func TestAllowAdminOnce(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	os.MkdirAll(filepath.Join(home, ".ssh"), 0o700)
	os.WriteFile(filepath.Join(home, ".ssh", "authorized_keys"), []byte("ssh-ed25519 AAAAexisting me"), 0o600)
	admin := hostKey + " admin@laptop"
	for i := 0; i < 2; i++ {
		if err := AllowAdmin(admin); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := os.ReadFile(filepath.Join(home, ".ssh", "authorized_keys"))
	if strings.Count(string(b), hostKey) != 1 || !strings.HasPrefix(string(b), "ssh-ed25519 AAAAexisting me\n") {
		t.Fatalf("%q", b)
	}
	if AllowAdmin("garbage") == nil {
		t.Fatal("accepted garbage")
	}
}

func TestApplyContainerMode(t *testing.T) {
	_, pub, _ := EnsureKey(config.KeyPath(t.TempDir()))
	r := &Result{Status: "approved"}
	r.Machine.ID, r.Machine.AgentKey, r.Machine.Mode = "lender", "ak", config.ModeContainer
	r.Machine.Ports = config.Ports{Web: 7682, VMSSH: 3223}
	r.Relay.Host, r.Relay.HostKey, r.Relay.User = "fleet.example", pub, "boxhost"
	if _, err := Apply(t.TempDir(), r); err == nil || !strings.Contains(err.Error(), "container mode") {
		t.Fatalf("approval without compute settings: %v", err)
	}
	r.Compute = &config.Compute{AgentsPubkey: "ssh-ed25519 AAAA", APIPort: 7700}
	dir := t.TempDir()
	if _, err := Apply(dir, r); err != nil {
		t.Fatal(err)
	}
	c, err := config.Load(dir)
	if err != nil || c.Mode != config.ModeContainer || c.Relay.User != "boxhost" || c.HasScreen() || !c.HasVM() {
		t.Fatalf("%+v %v", c, err)
	}
}
