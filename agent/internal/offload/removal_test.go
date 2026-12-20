package offload

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const removalRun = runID // the fake admin signs for this run and Mac

// removal sends this Mac's cleanup plan, approves it and carries it out, as the relay and an admin would.
func removal(t *testing.T, r *Runner, calls *fakeCalls, tk Task) Task {
	t.Helper()
	ctx := context.Background()
	r.Find = func(context.Context) (Claude, error) { return Claude{}, errors.New("Claude was started for a removal") }
	tk.Run, tk.Kind, tk.State, tk.Plan = removalRun, "remove", "looking", nil
	if err := r.Look(ctx, mac, tk); err != nil {
		t.Fatal(err)
	}
	var sent sentPlan
	if err := strict([]byte(calls.text), &sent); err != nil || sent.ClaudeSays != "" {
		t.Fatal(calls.text, err)
	}
	tk = approve(tk, calls.digest)
	tk.State = "setting-up"
	calls.admin.answer = "approved"
	if err := r.SetUp(ctx, mac, tk); err != nil {
		t.Fatal(err)
	}
	return tk
}

func roleTask(role string) Task {
	tk := task()
	tk.Role = role
	if role == "leader" {
		tk.Leader = mac
	} else {
		tk.Leader, tk.Follower = "other", mac
	}
	return tk
}

func TestRemovingAPairTakesTheKeyOutOfTheFollowerAndKeepsTheRest(t *testing.T) {
	_, r, calls, _, _ := runner(t)
	h := followerHome(t)
	r.Home = h
	other := "ssh-ed25519 AAAAmine someone@else"
	put(t, filepath.Join(h, ".ssh", "authorized_keys"), other+"\n"+AuthorizedLine(h, pairKey, nil)+"\n", 0o600)
	tk := removal(t, r, calls, roleTask("follower"))
	if len(calls.admin.asked) != 1 || calls.admin.asked[0].Tool != "fleet:remove_pair_key" {
		t.Fatalf("%+v", calls.admin.asked)
	}
	got, _ := os.ReadFile(filepath.Join(h, ".ssh", "authorized_keys"))
	if string(got) != other+"\n" {
		t.Fatalf("%q", got)
	}
	backup, _ := os.ReadFile(filepath.Join(h, ".ssh", "authorized_keys.before-fleet-"+removalRun))
	if !strings.Contains(string(backup), pairKey) {
		t.Fatal("no backup")
	}
	if _, err := os.Stat(filepath.Join(h, "offload", "entry.py")); err != nil {
		t.Fatal("~/offload didn't stay")
	}
	if err := r.Check(context.Background(), mac, tk); err != nil {
		t.Fatal(err)
	}
}

func TestRemovingAPairUndoesTheLeadersConnectionOnly(t *testing.T) {
	_, r, calls, _, _ := runner(t)
	h, f := home(t), newFake()
	r.Home, r.Checks = h, &Checks{Home: h, Exec: f.exec}
	put(t, filepath.Join(h, ".ssh", "fleet_offload_ed25519"), "private", 0o600)
	put(t, filepath.Join(h, ".ssh", "fleet_offload_ed25519.pub"), pairKey+" pair\n", 0o644)
	config, _ := mergedConfig(h, roleTask("leader"))
	put(t, filepath.Join(h, settingsDir, "config.json"), config, 0o600)
	tk := removal(t, r, calls, roleTask("leader"))
	if len(calls.admin.asked) != 1 || calls.admin.asked[0].Tool != "fleet:delete_pair_key" {
		t.Fatalf("%+v", calls.admin.asked)
	}
	for _, gone := range []string{"fleet_offload_ed25519", "fleet_offload_ed25519.pub"} {
		if _, err := os.Lstat(filepath.Join(h, ".ssh", gone)); err == nil {
			t.Fatal(gone, "is still there")
		}
	}
	var cfg map[string]any
	data, _ := os.ReadFile(filepath.Join(h, settingsDir, "config.json"))
	if err := json.Unmarshal(data, &cfg); err != nil || cfg["connection"] != nil || cfg["tops"] == nil ||
		cfg["followers"] == nil || cfg["followers"].(map[string]any)["follow"] != nil {
		t.Fatalf("%s", data)
	}
	if _, err := os.Stat(filepath.Join(h, settingsDir, "config.json.before-fleet-"+removalRun)); err != nil {
		t.Fatal("no backup")
	}
	if err := r.Check(context.Background(), mac, tk); err != nil {
		t.Fatal(err)
	}
}

func TestAnotherKeyIsKeptAndAKeyInAnotherFormChangesNothing(t *testing.T) {
	h, f := home(t), newFake()
	f.keygen = otherKey + " later"
	put(t, PairKeyPath(h, "follow"), "private", 0o600)
	if got, err := DeletePairKey(context.Background(), &Checks{Exec: f.exec}, h, "follow", pairKey); err != nil || !strings.Contains(got, "kept") {
		t.Fatal(got, err)
	}
	if _, err := os.Stat(PairKeyPath(h, "follow")); err != nil {
		t.Fatal("a later link's key was deleted")
	}
	keys := filepath.Join(h, ".ssh", "authorized_keys")
	put(t, keys, pairKey+"\n", 0o600) // no limits: someone added it by hand
	if _, err := RemovePairKey(h, pairKey, "~/.ssh/authorized_keys.before-fleet-"+removalRun); err == nil {
		t.Fatal("changed a line it didn't add")
	}
	if got, _ := os.ReadFile(keys); string(got) != pairKey+"\n" {
		t.Fatal("changed")
	}
	if FollowerRemoved(h, pairKey) == nil {
		t.Fatal("the check passed with the key still there")
	}
}

func TestARemovalWithoutAnApprovedKeyOnlyStopsTheConnection(t *testing.T) {
	h := home(t)
	if p := RemovalPlan(h, roleTask("follower"), ""); len(p.Steps) != 0 || len(p.Problems) != 0 {
		t.Fatal(p)
	}
	config, _ := mergedConfig(h, roleTask("leader"))
	put(t, filepath.Join(h, settingsDir, "config.json"), config, 0o600)
	p := RemovalPlan(h, roleTask("leader"), "")
	var names []string
	for _, s := range p.Steps {
		names = append(names, s.Name)
	}
	if !slices.Equal(names, []string{"write_file"}) {
		t.Fatal(names, p.Problems)
	}
	if p := RemovalPlan(h, roleTask("leader"), "ssh-rsa AAAA"); len(p.Problems) == 0 {
		t.Fatal("an odd key was used")
	}
}

func TestRemovalStepsNeedARemovalAndTheRelaysKey(t *testing.T) {
	_, r, calls, _, _ := runner(t)
	h := followerHome(t)
	r.Home = h
	put(t, filepath.Join(h, ".ssh", "authorized_keys"), AuthorizedLine(h, pairKey, nil)+"\n", 0o600)
	tk := roleTask("follower")
	tk.Run, tk.Kind = removalRun, "remove"
	plan := RemovalPlan(h, tk, pairKey)
	plan.Steps[0].Input["line"] = AuthorizedLine(h, otherKey, nil) // a plan that names another key
	text, _ := plain(sentPlan{Steps: plan.Steps})
	digest := Digest("plan", removalRun, mac, "", text)
	r.keep(removalRun, text, digest)
	tk = approve(tk, digest)
	calls.admin.answer = "approved"
	if err := r.SetUp(context.Background(), mac, tk); err == nil || !strings.Contains(err.Error(), "isn't this link's") {
		t.Fatal(err)
	}
	tk.Kind = "setup" // the same step in a setup
	if err := r.SetUp(context.Background(), mac, tk); err == nil {
		t.Fatal("a removal step ran in a setup")
	}
	if got, _ := os.ReadFile(filepath.Join(h, ".ssh", "authorized_keys")); !strings.Contains(string(got), pairKey) {
		t.Fatal("the key was taken out")
	}
}
