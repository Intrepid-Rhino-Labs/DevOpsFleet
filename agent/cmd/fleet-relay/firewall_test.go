package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/store"
)

func TestFirewallApply(t *testing.T) {
	tmp := t.TempDir()
	dir := store.Dir(filepath.Join(tmp, "data"))
	os.MkdirAll(string(dir), 0o700)
	hostCfg := filepath.Join(tmp, "firewall.json")
	var loaded []string
	runNft = func(s string) error { loaded = append(loaded, s); return nil }
	t.Cleanup(func() { runNft = nil })

	// No host settings: nothing to manage, and nothing loaded.
	if err := firewall(dir, hostCfg, "apply"); err != nil || len(loaded) != 0 {
		t.Fatalf("%v %v", err, loaded)
	}
	os.WriteFile(hostCfg, []byte(`{"port": 2200, "entries": [{"ip": "146.168.192.171", "by": "install"}]}`), 0o644)
	os.WriteFile(dir.Path("admin-access.json"), []byte(`{"entries":[{"ip":"153.66.141.208","expires":"2099-01-01T00:00:00Z"}]}`), 0o600)
	if err := firewall(dir, hostCfg, "apply"); err != nil || len(loaded) != 1 {
		t.Fatalf("%v %v", err, loaded)
	}
	if s := loaded[0]; !strings.Contains(s, "146.168.192.171, 153.66.141.208 timeout") || !strings.Contains(s, "tcp dport 2200 drop") {
		t.Fatalf("script:\n%s", s)
	}
	if err := firewall(dir, hostCfg, "flush"); err == nil {
		t.Fatal("an unknown action ran")
	}
	// A port out of range in root's file is an error, not a guess.
	os.WriteFile(hostCfg, []byte(`{"port": 0}`), 0o644)
	if err := firewall(dir, hostCfg, "apply"); err == nil {
		t.Fatal("port 0 accepted")
	}
}
