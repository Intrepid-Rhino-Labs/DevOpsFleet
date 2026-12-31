package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestLoadChecksMode(t *testing.T) {
	base := func() *Config {
		return &Config{ID: "m", Relay: Relay{Host: "r", HostKey: "k"}, AgentKey: "ak",
			Ports: Ports{SSH: 2222, Web: 7681, VNC: 5901}}
	}
	cases := []struct {
		name string
		edit func(*Config)
		err  string
	}{
		{"old config is native", func(c *Config) {}, ""},
		{"container", func(c *Config) {
			c.Mode, c.Ports, c.Compute = ModeContainer, Ports{Web: 7681, VMSSH: 3222}, &Compute{APIPort: 7700}
		}, ""},
		{"container without compute", func(c *Config) { c.Mode, c.Ports = ModeContainer, Ports{Web: 7681, VMSSH: 3222} }, "incomplete"},
		{"both without vmssh", func(c *Config) { c.Mode, c.Compute = ModeBoth, &Compute{APIPort: 7700} }, "incomplete"},
		{"terminals", func(c *Config) { c.Mode, c.Ports = ModeTerminals, Ports{Web: 7681} }, ""},
		{"terminals with SSH", func(c *Config) { c.Mode, c.Ports = ModeTerminals, Ports{Web: 7681, SSH: 2222} }, "more of this Mac"},
		{"terminals with a screen", func(c *Config) { c.Mode, c.Ports = ModeTerminals, Ports{Web: 7681, VNC: 5901} }, "more of this Mac"},
		{"terminals with a VM", func(c *Config) { c.Mode, c.Ports, c.Compute = ModeTerminals, Ports{Web: 7681}, &Compute{APIPort: 7700} }, "more of this Mac"},
		{"unknown mode", func(c *Config) { c.Mode = "vm" }, "unknown mode"},
	}
	for _, tc := range cases {
		dir := t.TempDir()
		c := base()
		tc.edit(c)
		if err := Save(dir, c); err != nil {
			t.Fatal(err)
		}
		got, err := Load(dir)
		switch {
		case tc.err == "" && err != nil:
			t.Errorf("%s: %v", tc.name, err)
		case tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)):
			t.Errorf("%s: got %v, want %q", tc.name, err, tc.err)
		case tc.err == "" && got.Mode == "":
			t.Errorf("%s: mode not set", tc.name)
		}
	}
}

func TestConcurrentAtomicWritesAllLand(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	var wg sync.WaitGroup
	errs := make(chan error, 400)
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				errs <- WriteFileAtomic(path, map[string]int{"writer": w, "n": i}, 0o600)
			}
		}(w)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("a write failed: %v", err)
		}
	}
	var got map[string]int
	b, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(b, &got) != nil || got["n"] != 49 {
		t.Fatalf("the file holds one whole write: %q, %v", b, err)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	if left, _ := filepath.Glob(path + "*.tmp"); len(left) != 0 {
		t.Fatalf("temp files left: %v", left)
	}
}
