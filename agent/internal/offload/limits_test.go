package offload

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTheOwnersLimitsAreKeptAsSent(t *testing.T) {
	h := home(t)
	path := filepath.Join(h, "offload", "limits.json")
	var logged []string
	l := &Limits{Home: h, Log: func(f string, a ...any) { logged = append(logged, f) }}
	none, some := `{"others":{},"mine":{},"leaders":[],"set":false,"id":"n"}`, `{"others":{"cpu":50},"mine":{},"leaders":["m5"],"set":true,"id":"s"}`
	ask := func(limits string) map[string]any {
		t.Helper()
		c, body, _ := relay(t, 200, `{"machine":"m","task":null`+limits+`}`)
		c.Limits = l
		if _, _, err := c.Task(context.Background()); err != nil {
			t.Fatal(err)
		}
		return *body
	}
	kept := func(want string) {
		t.Helper()
		if data, _ := os.ReadFile(path); string(data) != want {
			t.Fatalf("kept %q, want %q", data, want)
		}
	}
	if got := ask(`,"limits":` + none); got["limits"] != "" || got["heeds_limits"] != false {
		t.Fatalf("said %v", got)
	}
	if _, err := os.Lstat(filepath.Dir(path)); err == nil {
		t.Fatal("a Mac with no limits and no jobs was given ~/offload")
	}
	if got := ask(`,"limits":` + some); got["limits"] != "n" { // there's nothing to keep, so it has those
		t.Fatalf("said %v", got)
	}
	kept(some)
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatal(st, err)
	}
	for _, nothing := range []string{"", `,"limits":null`, `,"limits":{}`, `,"limits":5`} {
		if got := ask(nothing); got["limits"] != "s" {
			t.Fatalf("%s: said %v", nothing, got)
		}
		kept(some)
	}
	put(t, path, "changed by hand", 0o600)
	ask(`,"limits":` + some)
	kept(some)
	ask(`,"limits":` + none)
	kept(none) // turned off again

	// What can't be saved isn't claimed, and is logged once.
	if err := os.Chmod(filepath.Dir(path), 0o777); err != nil {
		t.Fatal(err)
	}
	ask(`,"limits":` + some)
	if got := ask(`,"limits":` + some); got["limits"] != "" || len(logged) != 1 {
		t.Fatalf("said %v, logged %q", got, logged)
	}
	kept(none)
}

func TestAnOffloadSaysWhetherItHeedsLimits(t *testing.T) {
	h := home(t)
	worker := filepath.Join(h, ".local", "share", "fleet-offload", "current", "worker.py")
	if Heeds(h) {
		t.Fatal("there's no offload")
	}
	put(t, worker, "SLOTS = 2\n", 0o644)
	if Heeds(h) {
		t.Fatal("an old one")
	}
	data, err := os.ReadFile("../../../offload/worker.py")
	if err != nil {
		t.Fatal(err)
	}
	put(t, worker, string(data), 0o644)
	if !Heeds(h) {
		t.Fatal("this one does")
	}
}

// What the relay sends is what the worker reads: the names match on both sides.
func TestTheWorkerKnowsEveryLimitTheRelaySends(t *testing.T) {
	data, err := os.ReadFile("../../../offload/worker.py")
	if err != nil {
		t.Fatal(err)
	}
	var names map[string]any
	b, _ := json.Marshal(sentLimits())
	if json.Unmarshal(b, &names) != nil {
		t.Fatal(string(b))
	}
	for name := range names {
		if !strings.Contains(string(data), `limits.get("`+name+`")`) {
			t.Errorf("the worker doesn't check %s", name)
		}
	}
}
