//go:build darwin

package server

import (
	"encoding/json"
	"os"
	"testing"
)

// A Mac an admin switched on is asked for each new release once, with nobody asking, and only when it is
// behind, says so, and has no job running.
func TestAMacInstallsNewReleasesByItselfOnlyWhenSwitchedOn(t *testing.T) {
	rl := newRelay(t)
	owner := rl.owner()
	studio := rl.join(owner, "studio")
	rl.join(owner, "air")
	member := rl.member(owner)
	rl.release("0.3.0")
	tick := func() { ms, _ := rl.s.Registry.Active(); rl.s.autoUpdateFleet(ms) }
	asked := func(id string) *UpdateRequest { r, _ := rl.s.Updates.For(id, ""); return r }
	auto := func(id string) any {
		_, body := owner.do("GET", "/api/machines", nil)
		var out []map[string]any
		json.Unmarshal(body, &out)
		for _, m := range out {
			if m["id"] == id {
				return m["auto_update"]
			}
		}
		t.Fatalf("no %s in %s", id, body)
		return nil
	}
	studio.says(map[string]any{"version": "0.2.9"})

	tick()
	if asked("studio") != nil || auto("studio") != false {
		t.Fatal("a Mac nobody switched on was asked, or shows as on")
	}
	for name, try := range map[string]func() int{
		"a member": func() int {
			r, _ := member.do("POST", "/api/machines/studio/auto-update", map[string]any{"on": true})
			return r.StatusCode - 403
		},
		"an unknown Mac": func() int {
			r, _ := owner.do("POST", "/api/machines/nope/auto-update", map[string]any{"on": true})
			return r.StatusCode - 404
		},
		"not a bool": func() int {
			r, _ := owner.do("POST", "/api/machines/studio/auto-update", map[string]any{"on": "yes"})
			return r.StatusCode - 400
		},
	} {
		if try() != 0 {
			t.Fatalf("%s: wrong answer", name)
		}
	}
	tick()
	if asked("studio") != nil {
		t.Fatal("a refused call switched it on")
	}
	if res, body := owner.do("POST", "/api/machines/studio/auto-update", map[string]any{"on": true}); res.StatusCode != 200 {
		t.Fatalf("switching on = %d %s", res.StatusCode, body)
	}
	if info, _ := os.Stat(rl.s.Dir.Path("auto-update.json")); info.Mode().Perm() != 0o600 {
		t.Fatalf("auto-update.json mode %v", info.Mode())
	}
	if auto("studio") != true || auto("air") != false {
		t.Fatal("the view doesn't show the choice, or shows it on another Mac")
	}

	// Not while a job runs there, nor when it doesn't say what it runs.
	studio.says(map[string]any{"version": "0.2.9", "offload_jobs": []any{map[string]any{"id": "0123456789ab"}}})
	tick()
	studio.says(map[string]any{"version": "dev"})
	tick()
	studio.says(map[string]any{"version": "0.3.0"})
	tick()
	if asked("studio") != nil {
		t.Fatal("asked while busy, unknown or current")
	}
	studio.says(map[string]any{"version": "0.2.9"})
	tick()
	first := asked("studio")
	if first == nil || first.Version != "0.3.0" || first.By != AutoBy {
		t.Fatalf("asked = %+v", first)
	}
	if asked("air") != nil {
		t.Fatal("another Mac was asked")
	}
	// Once for each release: not again while it waits, nor after it failed.
	tick()
	if again := asked("studio"); again.ID != first.ID {
		t.Fatal("asked twice for one release")
	}
	if err := rl.s.Updates.Record("studio", first.ID, false, "couldn't"); err != nil {
		t.Fatal(err)
	}
	tick()
	if again := asked("studio"); again.ID != first.ID || again.Result == nil {
		t.Fatalf("a failed install was asked for again: %+v", again)
	}
	// The next release is asked for, in place of the failed one.
	rl.release("0.3.1")
	tick()
	if next := asked("studio"); next.ID == first.ID || next.Version != "0.3.1" || next.Result != nil {
		t.Fatalf("the next release: %+v", next)
	}
	// One a person already asked for isn't asked for again by the relay.
	rl.release("0.3.2")
	owner.do("POST", "/api/machines/studio/update", nil)
	tick()
	if r := asked("studio"); r.By != "Owner" || r.Version != "0.3.2" {
		t.Fatalf("a person's request was replaced: %+v", r)
	}
	// Off again: nothing more. A Mac that leaves and joins again starts off.
	owner.do("POST", "/api/machines/studio/auto-update", map[string]any{"on": false})
	rl.release("0.3.3")
	tick()
	if r := asked("studio"); r.Version != "0.3.2" {
		t.Fatalf("asked while off: %+v", r)
	}
	owner.do("POST", "/api/machines/studio/auto-update", map[string]any{"on": true})
	if res, _ := owner.do("POST", "/api/machines/studio/revoke", nil); res.StatusCode != 200 {
		t.Fatal("revoke")
	}
	if rl.s.Updates.Auto()["studio"] {
		t.Fatal("a revoked Mac keeps its choice")
	}
}
