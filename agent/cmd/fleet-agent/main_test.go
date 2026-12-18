package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/config"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/offload"
)

// Run with -race: the timer's saves and the tunnel's callback change the state at once.
func TestStateSavesFromTwoGoroutinesTakeTurns(t *testing.T) {
	f := &stateFile{path: filepath.Join(t.TempDir(), "state.json"), live: func(st *AgentState) { st.Sessions++ }}
	var wg sync.WaitGroup
	for _, change := range []func(*AgentState){nil, func(st *AgentState) { st.Connected = !st.Connected }} {
		wg.Add(1)
		go func(change func(*AgentState)) {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				f.save(change)
			}
		}(change)
	}
	wg.Wait()
	var got AgentState
	b, err := os.ReadFile(f.path)
	if err != nil || json.Unmarshal(b, &got) != nil || got.Sessions != 200 {
		t.Fatalf("every save counted once and the last landed whole: %+v, %v", got, err)
	}
}

func TestOffloadSetupIsWiredUpAndClearsAnOldStatus(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", t.TempDir())
	// What an agent that stopped mid-run left behind: it mustn't still show as running.
	if err := offload.SaveStatus(dir, offload.SetupStatus{Run: "0123456789abcdef", State: "looking"}); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Dashboard: "https://relay.example", AgentKey: "k", Relay: config.Relay{Host: "relay.example", HostKey: "ssh-ed25519 AAAA"}}
	d, err := offloadSetup(dir, cfg, "/Applications/Fleet.app/Contents/MacOS/fleet-agent", new(atomic.Bool))
	if err != nil {
		t.Fatal(err)
	}
	if s := offload.ReadStatus(dir); s.Run != "" {
		t.Fatal(s)
	}
	r, ok := d.Phases.(*offload.Runner)
	if !ok || d.Relay == nil || d.Stopped == nil || d.Show == nil || d.Lost != time.Minute || d.Poll <= 0 {
		t.Fatalf("%+v", d)
	}
	if r.Find == nil || r.Install == nil || r.HostKey == nil || r.Relay == nil || r.Checks == nil ||
		r.Checks.RelayHost != "relay.example" || r.Bundle != "/Applications/Fleet.app/Contents/Resources/offload" || r.Current == nil || r.Leftover == "" || r.Checks.Exec == nil || r.Checks.JobLimit <= 0 || r.Wait != 15*time.Minute {
		t.Fatalf("%+v", r)
	}
	if _, _, err := r.Instructions("m", offload.Task{}, offload.Plan{}); err == nil {
		t.Fatal("instructions that aren't written yet must stop setup")
	}
	if _, err := offloadSetup(dir, &config.Config{Dashboard: "http://relay.example", AgentKey: "k"}, "/agent", new(atomic.Bool)); err == nil {
		t.Fatal("used a relay address that isn't https")
	}
}
