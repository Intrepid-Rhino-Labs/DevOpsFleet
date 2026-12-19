package offload

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// keptEntry is an entry script an earlier Fleet installed, kept in testdata/past-entries by its SHA-256.
func keptEntry(t *testing.T, sha string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "past-entries", sha+".py"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// firstEntry is the entry script of Fleet's first offload pairs.
const firstEntry = "09741b44923c538bdbbae933bf1032c5b44a943ba82e1e58593903ca78c925b8"

// pastEntrySHAs is exactly the scripts kept in testdata/past-entries, each named by its own SHA-256, and
// never today's. Changing offload/entry.py means keeping the old one there and adding its SHA.
func TestPastEntrySHAsAreTheKeptEarlierEntryScripts(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("testdata", "past-entries", "*.py"))
	if err != nil {
		t.Fatal(err)
	}
	var kept []string
	for _, f := range files {
		b, _ := os.ReadFile(f)
		sum := sha256.Sum256(b)
		s := hex.EncodeToString(sum[:])
		if s+".py" != filepath.Base(f) {
			t.Fatalf("%s holds %s", f, s)
		}
		if s == EntrySHA {
			t.Fatalf("%s is today's entry script", f)
		}
		kept = append(kept, s)
	}
	want := slices.Clone(pastEntrySHAs)
	slices.Sort(want)
	slices.Sort(kept)
	if !slices.Equal(kept, want) {
		t.Fatalf("pastEntrySHAs %q, kept %q", want, kept)
	}
	today, err := os.ReadFile("../../../offload/entry.py")
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(today); hex.EncodeToString(sum[:]) != EntrySHA {
		t.Fatal("offload/entry.py changed: keep the old one in testdata/past-entries, add its SHA to pastEntrySHAs, and update EntrySHA")
	}
}

func TestStaleIsAnEarlierFleetsOffloadOrEntry(t *testing.T) {
	h, b := home(t), bundle(t)
	if Stale(h) {
		t.Fatal("nothing installed is stale")
	}
	if _, err := InstallOffload(h, b); err != nil {
		t.Fatal(err)
	}
	if Stale(h) {
		t.Fatal("this Fleet's offload is stale")
	}
	current := filepath.Join(h, ".local/share/fleet-offload/current")
	if err := point(pastOffloadTrees[0], current); err != nil {
		t.Fatal(err)
	}
	if !Stale(h) || Other(h) {
		t.Fatal("a tree an earlier Fleet bundled isn't stale")
	}
	// One from a checkout, which may be newer than Fleet's: not stale, so nothing offers to replace it.
	mine := "0000000000000000000000000000000000000000"
	if err := point(mine, current); err != nil {
		t.Fatal(err)
	}
	if Stale(h) || !Other(h) {
		t.Fatal("a tree Fleet never installed is stale")
	}
	// A tree Fleet installed here is in this Mac's record, and stays Fleet's once a later Fleet has another.
	if err := recordInstalled(filepath.Dir(current), mine); err != nil {
		t.Fatal(err)
	}
	if !Stale(h) || Other(h) {
		t.Fatal("a tree in this Mac's record isn't stale")
	}
	if data, _ := os.ReadFile(filepath.Join(filepath.Dir(current), installedByFleet)); string(data) != OffloadTree+"\n"+mine+"\n" {
		t.Fatalf("the record is %q", data)
	}
	h = home(t)
	put(t, filepath.Join(h, "offload/entry.py"), string(keptEntry(t, firstEntry)), 0o644)
	if !Stale(h) {
		t.Fatal("an earlier entry isn't stale")
	}
	put(t, filepath.Join(h, "offload/entry.py"), "mine", 0o644)
	if Stale(h) {
		t.Fatal("an entry Fleet never installed is stale")
	}
}

// An offload installed from a checkout that is exactly this Fleet's is recorded as Fleet's, so that the next
// Fleet updates it instead of leaving it alone as someone's own copy.
func TestAnOffloadThatMatchesThisFleetsIsRecordedAsFleets(t *testing.T) {
	h, b := home(t), bundle(t)
	base := filepath.Join(h, ".local/share/fleet-offload")
	record := filepath.Join(base, installedByFleet)
	if err := os.MkdirAll(filepath.Join(base, OffloadTree), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := copyTree(b, filepath.Join(base, OffloadTree)); err != nil { // as offload/install leaves it
		t.Fatal(err)
	}
	if err := point(OffloadTree, filepath.Join(base, "current")); err != nil {
		t.Fatal(err)
	}
	if Stale(h) || Other(h) {
		t.Fatal("this Fleet's own tree is stale or someone else's")
	}
	if data, _ := os.ReadFile(record); string(data) != OffloadTree+"\n" {
		t.Fatalf("the record is %q", data)
	}
	Stale(h)
	if data, _ := os.ReadFile(record); string(data) != OffloadTree+"\n" {
		t.Fatalf("recorded twice: %q", data)
	}
	// One whose files aren't that tree's, or that is some other tree, is never recorded.
	h = home(t)
	base = filepath.Join(h, ".local/share/fleet-offload")
	put(t, filepath.Join(base, OffloadTree, "README.md"), "changed", 0o644)
	if err := point(OffloadTree, filepath.Join(base, "current")); err != nil {
		t.Fatal(err)
	}
	Stale(h)
	if _, err := os.Stat(filepath.Join(base, installedByFleet)); err == nil {
		t.Fatal("a changed copy was recorded")
	}
	mine := "0000000000000000000000000000000000000000"
	if err := point(mine, filepath.Join(base, "current")); err != nil {
		t.Fatal(err)
	}
	if Stale(h) || !Other(h) {
		t.Fatal("another tree became Fleet's")
	}
	if _, err := os.Stat(filepath.Join(base, installedByFleet)); err == nil {
		t.Fatal("another tree was recorded")
	}
}

func TestTheLeadersUpdateInstallsOffloadOnlyIfItsFromAnEarlierFleet(t *testing.T) {
	h, b := home(t), bundle(t)
	tk := task()
	tk.Kind = "update"
	names := func(p Plan) (out []string) {
		for _, s := range p.Steps {
			out = append(out, s.Name+" "+s.Input["command"])
		}
		return out
	}
	later := []string{"offload offload setup", "offload offload sync-instructions"}
	p := UpdatePlan(h, tk)
	if len(p.Problems) != 0 || !slices.Equal(names(p), append([]string{"install_offload ~/.local/bin/offload"}, later...)) ||
		p.Steps[0].Input["replaces"] != "none" {
		t.Fatal(p)
	}
	if _, err := InstallOffload(h, b); err != nil {
		t.Fatal(err)
	}
	// A pair from before Fleet installed the skill: a person's update adds it, the relay's own doesn't.
	if p = UpdatePlan(h, tk); len(p.Steps) != 3 || p.Steps[0].Input["skill"] != skillHome {
		t.Fatal(p)
	}
	tk.Auto = true
	if p = UpdatePlan(h, tk); len(p.Problems) != 0 || !slices.Equal(names(p), later) {
		t.Fatal(p)
	}
	tk.Auto = false
	if _, err := InstallSkill(h); err != nil {
		t.Fatal(err)
	}
	if p = UpdatePlan(h, tk); len(p.Problems) != 0 || !slices.Equal(names(p), later) {
		t.Fatal(p)
	}
	// An offload Fleet didn't install: a person's update says so on the step, and the relay's own leaves it.
	current := filepath.Join(h, ".local/share/fleet-offload/current")
	if err := point("0000000000000000000000000000000000000000", current); err != nil {
		t.Fatal(err)
	}
	p = UpdatePlan(h, tk)
	if len(p.Problems) != 0 || len(p.Steps) != 3 || p.Steps[0].Input["not_fleets"] != "yes" ||
		!strings.Contains(p.Steps[0].Why, "may be newer") {
		t.Fatal(p)
	}
	tk.Auto = true
	if p = UpdatePlan(h, tk); len(p.Problems) != 0 || !slices.Equal(names(p), later) {
		t.Fatal(p)
	}
	if err := point(pastOffloadTrees[0], current); err != nil {
		t.Fatal(err)
	}
	if p = UpdatePlan(h, tk); len(p.Steps) != 3 || p.Steps[0].Input["not_fleets"] != "" {
		t.Fatal(p)
	}
	if p.Steps[0].Name != "install_offload" || p.Steps[0].Input["replaces"] != pastOffloadTrees[0] {
		t.Fatal(p)
	}
	os.Remove(filepath.Join(h, ".local/bin/offload"))
	put(t, filepath.Join(h, ".local/bin/offload"), "mine", 0o755)
	if p = UpdatePlan(h, tk); len(p.Problems) != 1 || !strings.Contains(p.Problems[0], "isn't a link") {
		t.Fatal(p)
	}
}

func TestTheFollowersUpdateReplacesOnlyAnEarlierFleetsEntry(t *testing.T) {
	h, b := home(t), bundle(t)
	tk := task()
	tk.Kind, tk.Role = "update", "follower"
	entry := filepath.Join(h, "offload/entry.py")
	if p := UpdatePlan(h, tk); len(p.Steps) != 1 || p.Steps[0].Name != "install_entry" {
		t.Fatal(p)
	}
	if _, err := InstallEntry(h, b); err != nil {
		t.Fatal(err)
	}
	if p := UpdatePlan(h, tk); len(p.Steps) != 0 || len(p.Problems) != 0 {
		t.Fatal(p)
	}
	os.WriteFile(entry, keptEntry(t, firstEntry), 0o644)
	p := UpdatePlan(h, tk)
	if len(p.Steps) != 1 || p.Steps[0].Name != "update_entry" || p.Steps[0].Input["replaces_sha256"] != pastEntrySHAs[0] {
		t.Fatal(p)
	}
	if text, err := UpdateEntry(h, b); err != nil || !strings.Contains(text, "Updated") {
		t.Fatal(text, err)
	}
	if data, _ := os.ReadFile(entry); shaOf(data) != EntrySHA {
		t.Fatal("not replaced")
	}
	if text, err := UpdateEntry(h, b); err != nil || !strings.Contains(text, "already") {
		t.Fatal(text, err)
	}
	os.WriteFile(entry, []byte("mine"), 0o644)
	if p := UpdatePlan(h, tk); len(p.Problems) != 1 || !strings.Contains(p.Problems[0], "isn't one Fleet installed") {
		t.Fatal(p)
	}
	if _, err := UpdateEntry(h, b); err == nil {
		t.Fatal("an entry Fleet never installed was replaced")
	}
	if data, _ := os.ReadFile(entry); string(data) != "mine" {
		t.Fatal("it changed")
	}
}

func TestAFollowersUpdateRunsWithoutClaudeAndPassesFleetsChecks(t *testing.T) {
	f, r, calls, _, tk := runner(t)
	ctx := context.Background()
	tk.Kind, tk.Role, tk.Leader, tk.Follower, tk.PairKey = "update", "follower", "lead2", mac, pairKey
	r.Bundle = bundle(t)
	r.Find = func(context.Context) (Claude, error) { return Claude{}, errors.New("no Claude here") }
	if err := os.WriteFile(f.at("offload/entry.py"), keptEntry(t, firstEntry), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := AllowPairKey(f.home, pairKey, nil); err != nil {
		t.Fatal(err)
	}
	if err := r.Look(ctx, mac, tk); err != nil {
		t.Fatal(err)
	}
	var sent sentPlan
	if err := strict([]byte(calls.text), &sent); err != nil || len(sent.Steps) != 1 || sent.Steps[0].Name != "update_entry" || sent.ClaudeSays != "" {
		t.Fatal(calls.text, err)
	}
	tk = approve(tk, calls.digest)
	tk.State = "setting-up"
	if err := r.SetUp(ctx, mac, tk); err != nil {
		t.Fatal(err)
	}
	if err := r.Checks.Follower(tk); err != nil {
		t.Fatal("Fleet's checks don't pass after the update:", err)
	}
	if len(f.a.asked) != 0 {
		t.Fatal("an update asked again:", f.a.asked)
	}
}

func TestAnUpdateStepIsRefusedOutsideAnUpdate(t *testing.T) {
	_, r, calls, _, tk := runner(t)
	tk.Role, tk.Leader, tk.Follower = "follower", "lead2", mac
	r.Bundle = bundle(t)
	text, _ := plain(sentPlan{Steps: []Step{{Name: "update_entry", Input: map[string]string{"path": "~/offload/entry.py"}}}})
	digest := Digest("plan", runID, mac, "", text)
	r.keep(runID, text, digest)
	tk = approve(tk, digest)
	if err := r.SetUp(context.Background(), mac, tk); err == nil || !strings.Contains(err.Error(), "only for an update") {
		t.Fatal(err)
	}
	_ = calls
}

func shaOf(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestALeadersUpdateInstallsThisOffloadThenPassesFleetsChecks(t *testing.T) {
	_, r, calls, _, _ := runner(t)
	ctx, h, f := context.Background(), home(t), newFake()
	os.MkdirAll(filepath.Join(h, "projects"), 0o700)
	r.Home, r.Bundle, r.Checks = h, bundle(t), &Checks{Home: h, RelayHost: "relay.example", RelayHostKey: relayKey, Exec: f.exec}
	tk := task()
	plan := PlanFor(h, r.Bundle, tk, r.Checks.RelayHost, r.Checks.RelayHostKey)
	text, _ := plain(sentPlan{Steps: plan.Steps, ClaudeSays: "notes"})
	digest := Digest("plan", runID, mac, "", text)
	r.keep(runID, text, digest)
	calls.admin.answer = "approved"
	if err := r.SetUp(ctx, mac, approve(tk, digest)); err != nil {
		t.Fatal(err)
	}
	if err := r.Check(ctx, mac, approve(tk, digest)); err != nil {
		t.Fatal(err)
	}
	current := filepath.Join(h, ".local/share/fleet-offload/current")
	if err := point(strings.Repeat("0", 40), current); err != nil {
		t.Fatal(err)
	}
	asked, ran := len(calls.admin.asked), len(f.calls)

	up := task()
	up.Run, up.Kind = "fedcba9876543210", "update"
	if err := r.Look(ctx, mac, up); err != nil {
		t.Fatal(err)
	}
	up = approve(up, calls.digest)
	if err := r.SetUp(ctx, mac, up); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.Readlink(current); got != OffloadTree {
		t.Fatal("offload wasn't updated:", got)
	}
	if err := r.Check(ctx, mac, up); err != nil {
		t.Fatal(err)
	}
	if len(calls.admin.asked) != asked {
		t.Fatal("an update asked for a key or access:", calls.admin.asked[asked:])
	}
	if !slices.ContainsFunc(f.calls[ran:], func(c string) bool { return strings.HasSuffix(c, "/bin/offload setup --on follow") }) {
		t.Fatal("offload's setup of the follower didn't run again:", f.calls[ran:])
	}
}

func TestAMacWithNothingToUpdateSendsAnEmptyListOfSteps(t *testing.T) {
	f, r, calls, _, tk := runner(t)
	tk.Kind, tk.Role, tk.Leader, tk.Follower = "update", "follower", "lead2", mac
	r.Bundle = bundle(t)
	if _, err := InstallEntry(f.home, r.Bundle); err != nil {
		t.Fatal(err)
	}
	if err := r.Look(context.Background(), mac, tk); err != nil {
		t.Fatal(err)
	}
	if calls.text != `{"steps":[],"claude_says":""}` {
		t.Fatal(calls.text)
	}
}
