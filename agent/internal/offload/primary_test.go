package offload

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func named(n string) *string { return &n }

func TestAFollowersSetupNamesItsPrimaryLeaderBeforeTheKeyIsAllowed(t *testing.T) {
	for _, name := range []string{"lead1", ""} { // "" when no leader is primary
		f, r, calls, _, tk := runner(t)
		ctx := context.Background()
		tk.Role, tk.Leader, tk.Follower, tk.Primary = "follower", "lead2", mac, named(name)
		r.Bundle = bundle(t)
		if err := r.Look(ctx, mac, tk); err != nil {
			t.Fatal(err)
		}
		var sent sentPlan
		if err := strict([]byte(calls.text), &sent); err != nil || len(sent.Steps) != 3 || sent.Steps[1].Name != "set_primary" ||
			sent.Steps[1].Input["primary"] != name || sent.Steps[2].Name != "allow_pair_key" {
			t.Fatal(calls.text, err)
		}
		tk = approve(tk, calls.digest)
		tk.State, tk.PairKey = "setting-up", pairKey
		r.Current = func(context.Context) (*Task, error) { return &tk, nil }
		f.a.answer = "approved"
		if err := r.SetUp(ctx, mac, tk); err != nil {
			t.Fatal(err)
		}
		if data, _ := os.ReadFile(f.at("offload/primary")); string(data) != name+"\n" {
			t.Fatalf("%q", data)
		}
		if err := r.Checks.Follower(tk); err != nil {
			t.Fatal(err)
		}
		put(t, f.at("offload/primary"), "someone\n", 0o600)
		if err := r.Checks.Follower(tk); err == nil || !strings.Contains(err.Error(), "primary leader") {
			t.Fatal(err)
		}
	}
}

func TestMakingALeaderPrimaryDoesNothingElse(t *testing.T) {
	f, r, calls, _, tk := runner(t)
	ctx := context.Background()
	tk.Kind, tk.Role, tk.Leader, tk.Follower, tk.PairKey, tk.Primary = "update", "follower", "lead2", mac, pairKey, named("lead2")
	if err := os.MkdirAll(f.at("offload"), 0o700); err != nil {
		t.Fatal(err)
	}
	put(t, f.at("offload/primary"), "lead1\n", 0o600)
	if err := r.Look(ctx, mac, tk); err != nil {
		t.Fatal(err)
	}
	var sent sentPlan
	if err := strict([]byte(calls.text), &sent); err != nil || len(sent.Steps) != 1 || sent.Steps[0].Name != "set_primary" {
		t.Fatal(calls.text, err)
	}
	if err := r.SetUp(ctx, mac, approve(tk, calls.digest)); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(f.at("offload/primary")); string(data) != "lead2\n" {
		t.Fatalf("%q", data)
	}
	tk.Role = "leader"
	p := PrimaryPlan(tk)
	if len(p.Steps) != 1 || !p.Steps[0].Later || p.Steps[0].Input["command"] != "offload sync-instructions" {
		t.Fatalf("%+v", p)
	}
}

func TestOnlyTheRunsOwnPrimaryLeaderIsSetAndOnlyOnTheFollower(t *testing.T) {
	try := func(role string, primary *string, planned string) error {
		f, r, _, _, tk := runner(t)
		os.MkdirAll(f.at("offload"), 0o700)
		tk.Kind, tk.Role, tk.Primary = "update", role, primary
		if role == "follower" {
			tk.Leader, tk.Follower = "lead2", mac
		}
		text, _ := plain(sentPlan{Steps: []Step{primaryStep(planned)}})
		digest := Digest("plan", runID, mac, "", text)
		r.keep(runID, text, digest)
		err := r.SetUp(context.Background(), mac, approve(tk, digest))
		if (err != nil) == exists(f.at("offload/primary")) {
			t.Fatal("the file doesn't match the answer", err)
		}
		return err
	}
	if err := try("follower", named("lead2"), "lead2"); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		role    string
		primary *string
		planned string
	}{{"leader", named("lead2"), "lead2"}, {"follower", nil, "lead2"}, {"follower", named("lead1"), "lead2"}, {"follower", named("a/b"), "a/b"}} {
		if err := try(c.role, c.primary, c.planned); err == nil || !strings.Contains(err.Error(), "primary leader") {
			t.Fatal(c, err)
		}
	}
}

func TestSetPrimaryNeverWritesThroughALink(t *testing.T) {
	h := home(t)
	os.MkdirAll(filepath.Join(h, "offload"), 0o700)
	put(t, filepath.Join(h, "mine"), "mine", 0o600)
	if err := os.Symlink(filepath.Join(h, "mine"), filepath.Join(h, "offload", "primary")); err != nil {
		t.Fatal(err)
	}
	if _, err := SetPrimary(h, "lead"); err == nil {
		t.Fatal("a link was accepted")
	}
	if data, _ := os.ReadFile(filepath.Join(h, "mine")); string(data) != "mine" {
		t.Fatal("it was written through")
	}
}

func TestAMacCanShareAFollowerOnlyWithThisFleetsOffload(t *testing.T) {
	h := home(t)
	if !CanShare(h, "lead") {
		t.Fatal("a Mac with nothing installed can")
	}
	if _, err := InstallOffload(h, bundle(t)); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(h, settingsDir, "config.json")
	text, err := mergedConfig(h, task())
	if err != nil {
		t.Fatal(err)
	}
	put(t, cfg, text, 0o600)
	if !CanShare(h, "lead") || CanShare(h, "renamed") {
		t.Fatal("its jobs must name it as the relay does")
	}
	put(t, cfg, "not json", 0o600)
	if CanShare(h, "lead") {
		t.Fatal("a config that can't be read")
	}
	put(t, cfg, text, 0o600)
	if err := point(pastOffloadTrees[0], filepath.Join(h, ".local/share/fleet-offload/current")); err != nil {
		t.Fatal(err)
	}
	if CanShare(h, "lead") {
		t.Fatal("an earlier offload doesn't say who it is")
	}
}

func TestAJobSaysWhichLeaderSentIt(t *testing.T) {
	h := home(t)
	jobFolder(t, h, "aaaaaaaaaaaa", `{"rel":"p/a","argv":["x"],"started":2,"leader":"intel"}`, true, false)
	jobFolder(t, h, "bbbbbbbbbbbb", `{"rel":"p/a","argv":["x"],"started":1,"leader":null}`, true, false)
	if got := RunningJobs(h); len(got) != 2 || got[0].Leader != "intel" || got[1].Leader != "" {
		t.Fatalf("%+v", got)
	}
}
