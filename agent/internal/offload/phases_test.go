package offload

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

var _ Phases = (*Runner)(nil)
var _ Calls = Run{}

// fakePhase is the stand-in Claude using the gate's real socket. It returns false for anything else.
func fakePhase(what string, say func(any)) bool {
	if what != "sends-plan" && what != "no-plan" {
		return false
	}
	arg := func(name string) string { return os.Args[slices.Index(os.Args, name)+1] }
	var c struct {
		Servers map[string]struct{ Args []string } `json:"mcpServers"`
	}
	if err := json.Unmarshal([]byte(arg("--mcp-config")), &c); err != nil {
		panic(err)
	}
	pass := Dial(c.Servers["fleet"].Args[1], 10*time.Second)
	say(goodInit(Launch{Phase: Looking}))
	if what == "sends-plan" {
		_, _ = pass(Call{"submit_plan", json.RawMessage(`{"notes":"Nothing here gets in the way."}`)})
	}
	fmt.Println(goodEnd)
	return true
}

type fakeCalls struct {
	*admin
	text, digest string
	err          error
	who          []string
	reports      []string
}

func (c *fakeCalls) Identify(_ context.Context, key, login string) error {
	c.who = append(c.who, key+" "+login)
	return c.err
}

func (c *fakeCalls) Report(_ context.Context, what, text string) (string, error) {
	c.reports = append(c.reports, what+": "+text)
	return "setting-up", nil
}

func (c *fakeCalls) SendPlan(_ context.Context, text, digest string) (string, error) {
	c.text, c.digest = text, digest
	return "pending", c.err
}

func runner(t *testing.T) (*fixture, *Runner, *fakeCalls, *string, Task) {
	t.Helper()
	if err := CheckManaged(); err != nil {
		t.Skip(err)
	}
	f := newFixture(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", socketDir(t)) // short enough for a socket, and a link on macOS
	calls, what := &fakeCalls{admin: f.a}, ""
	r := &Runner{Home: f.home, User: "me", Agent: exe, Model: "m", Poll: time.Millisecond, Wait: time.Second,
		Relay: func(string) Calls { return calls },
		Find:  func(context.Context) (Claude, error) { return Claude{exe, tested[0]}, nil },
		Instructions: func(string, Task, Plan) (string, string, error) {
			return "r", "FAKE " + f.at("offload") + " " + what, nil
		},
		Checks: &Checks{Home: f.home, RelayHost: "relay.example", RelayHostKey: relayKey}}
	tk := Task{Run: runID, Kind: "setup", Role: "leader", Leader: mac, Follower: "fol", Folders: []string{"code"}, FollowerPort: 2201,
		FollowerPlan: `{"steps":[],"claude_says":"an older follower's own notes"}`}
	tk.FollowerHost = task().FollowerHost
	return f, r, calls, &what, tk
}

func approve(task Task, digest string) Task {
	_ = json.Unmarshal([]byte(`{"plan":{"status":"approved","digest":"`+digest+`"}}`), &task)
	return task
}

func TestTheFollowersStepsAreSentThenCarriedOutByFleet(t *testing.T) {
	f, r, calls, _, task := runner(t)
	ctx := context.Background()
	task.Role, task.Leader, task.Follower = "follower", "lead2", mac
	r.Bundle = bundle(t)
	// A follower never runs Claude, so it needs none: the leader's Claude reviews its steps and facts.
	r.Find = func(context.Context) (Claude, error) { return Claude{}, errors.New("no Claude here") }
	if err := r.Look(ctx, mac, task); err != nil {
		t.Fatal(err)
	}
	var sent sentPlan
	if err := strict([]byte(calls.text), &sent); err != nil || calls.digest != Digest("plan", runID, mac, "", calls.text) ||
		sent.ClaudeSays != "" || sent.Facts == nil || sent.Facts.CPUs == 0 || len(sent.Steps) != 2 || sent.Steps[1].Name != "allow_pair_key" {
		t.Fatal(calls.text, err)
	}
	if left, _ := os.ReadDir(os.Getenv("TMPDIR")); len(left) != 0 {
		t.Fatal("the gate's folder is still there")
	}
	task = approve(task, calls.digest)
	task.State, task.PairKey = "setting-up", pairKey
	r.Current = func(context.Context) (*Task, error) { return &task, nil }
	f.a.answer = "approved"
	if err := r.SetUp(ctx, mac, task); err != nil {
		t.Fatal(err)
	}
	// Only the key asked again, with the exact line.
	if len(f.a.asked) != 1 || f.a.asked[0].Tool != "fleet:allow_pair_key" || !strings.Contains(string(f.a.asked[0].Input), pairKey) {
		t.Fatalf("%+v", f.a.asked)
	}
	if len(calls.reports) != 2 {
		t.Fatal(calls.reports)
	}
	if err := (&Checks{Home: f.home}).Follower(task); err != nil {
		t.Fatal("Fleet's checks don't pass on what its steps made:", err)
	}
}

func TestADeniedStepStopsTheRest(t *testing.T) {
	f, r, calls, what, task := runner(t)
	task.Role, task.Leader, task.Follower = "follower", "lead2", mac
	r.Bundle = bundle(t)
	*what = "sends-plan"
	if err := r.Look(context.Background(), mac, task); err != nil {
		t.Fatal(err)
	}
	task = approve(task, calls.digest)
	task.State, task.PairKey = "setting-up", pairKey
	r.Current = func(context.Context) (*Task, error) { return &task, nil }
	if err := r.SetUp(context.Background(), mac, task); err == nil || !strings.Contains(err.Error(), "allow_pair_key") {
		t.Fatal(err)
	}
	if exists(f.at(".ssh/authorized_keys")) {
		t.Fatal("the key was added anyway")
	}
}

func TestTheLeadersStepsLeadToFleetsChecksPassing(t *testing.T) {
	_, r, calls, _, _ := runner(t)
	ctx, h, f := context.Background(), home(t), newFake()
	os.MkdirAll(filepath.Join(h, "projects"), 0o700)
	r.Home, r.Bundle, r.Checks = h, bundle(t), &Checks{Home: h, RelayHost: "relay.example", RelayHostKey: relayKey, Exec: f.exec}
	tk := task()
	plan := PlanFor(h, r.Bundle, tk, r.Checks.RelayHost, r.Checks.RelayHostKey)
	if len(plan.Problems) != 0 {
		t.Fatal(plan.Problems)
	}
	text, _ := plain(sentPlan{Steps: plan.Steps, ClaudeSays: "notes"})
	digest := Digest("plan", runID, mac, "", text)
	r.keep(runID, text, digest)
	tk = approve(tk, digest)
	calls.admin.answer = "approved"
	if err := r.SetUp(ctx, mac, tk); err != nil {
		t.Fatal(err)
	}
	var asked []string
	for _, a := range calls.admin.asked {
		asked = append(asked, a.Tool)
	}
	if !slices.Equal(asked, []string{"fleet:make_pair_key", "relay-access"}) || !strings.Contains(calls.admin.texts[1], `"port":2224`) {
		t.Fatal(asked, calls.admin.texts)
	}
	if slices.ContainsFunc(f.calls, func(c string) bool { return strings.Contains(c, "offload setup") }) {
		t.Fatal("offload ran before both Macs were set up")
	}
	if err := r.Check(ctx, mac, tk); err != nil {
		t.Fatal(err)
	}
	// Each only for this pair's follower.
	setup := slices.IndexFunc(f.calls, func(c string) bool { return strings.HasSuffix(c, "/bin/offload setup --on follow") })
	check := slices.IndexFunc(f.calls, func(c string) bool { return strings.HasSuffix(c, "/bin/offload setup --check --on follow") })
	if setup < 0 || check < setup {
		t.Fatal(f.calls)
	}
}

func TestARefusedPlanFailsTheRun(t *testing.T) {
	_, r, calls, what, task := runner(t)
	*what = "sends-plan"
	calls.err = &Refused{409, "nothing can be changed in this phase"}
	if err := r.Look(context.Background(), mac, task); !errors.Is(err, calls.err) {
		t.Fatal(err)
	}
}

func TestProblemsFleetFindsAreExplainedNotSent(t *testing.T) {
	f, r, calls, what, task := runner(t)
	put(t, f.at(".local/bin/offload"), "mine", 0o755)
	*what = "sends-plan"
	err := r.Look(context.Background(), mac, task)
	if err == nil || !strings.Contains(err.Error(), "isn't a link") || !strings.Contains(err.Error(), "Nothing here gets in the way.") || calls.text != "" {
		t.Fatal(err, calls.text)
	}
}

func TestTheLeadersPlanWritesOnlyOffloadsSettings(t *testing.T) {
	f, r, _, _, task := runner(t)
	put(t, f.at(settingsDir+"/config.json"), `{"exceptions":["code/app/x.pem"],"machine":"old","connection":{"key":"~/.ssh/old"},"tops":["other","code"]}`, 0o600)
	p := PlanFor(f.home, "", task, r.Checks.RelayHost, r.Checks.RelayHostKey)
	if len(p.Problems) != 0 {
		t.Fatal(p.Problems)
	}
	var names []string
	for _, s := range p.Steps {
		names = append(names, s.Name)
		if s.Name == "write_file" && s.Input["path"] == "~/"+settingsDir+"/config.json" {
			var c map[string]any
			if err := json.Unmarshal([]byte(s.Input["content"]), &c); err != nil || c["machine"] != nil || c["connection"] != nil ||
				c["followers"].(map[string]any)["fol"] == nil ||
				fmt.Sprint(c["exceptions"]) != "[code/app/x.pem]" || fmt.Sprint(c["tops"]) != "[other code]" || s.Input["replaces_sha256"] == "" {
				t.Fatal(s.Input, err)
			}
		}
	}
	want := []string{"install_offload", "make_pair_key", "request_relay_access", "write_file", "write_file", "write_file", "offload", "offload"}
	if !slices.Equal(names, want) {
		t.Fatal(names)
	}
	if s := p.Steps[0]; s.Input["skill"] != skillHome || !strings.Contains(s.Why, "send heavy commands to followers") {
		t.Fatal("pairing doesn't install the skill, or doesn't say so", s)
	}
	for _, s := range p.Steps {
		if s.Name == "write_file" {
			if _, err := writeFile(f.home, s.Input); err != nil {
				t.Fatal(s.Input["path"], err)
			}
		}
	}
	backup := f.at(settingsDir + "/config.json.before-fleet-" + runID)
	if data, _ := os.ReadFile(backup); !strings.Contains(string(data), `"old"`) {
		t.Fatal("no backup", string(data))
	}
	// A later run's plan can't name a backup that's already there, and a backup is never replaced.
	if p := PlanFor(f.home, "", task, r.Checks.RelayHost, r.Checks.RelayHostKey); len(p.Problems) != 1 || !strings.Contains(p.Problems[0], "backup") {
		t.Fatal(p.Problems)
	}
	if _, err := writeFile(f.home, map[string]string{"path": "~/" + settingsDir + "/config.json", "content": "{}",
		"replaces_sha256": sha(t, f.at(settingsDir+"/config.json")), "backup": "~/" + settingsDir + "/config.json.before-fleet-" + runID}); err == nil {
		t.Fatal("replaced a backup")
	}
	if data, _ := os.ReadFile(backup); !strings.Contains(string(data), `"old"`) {
		t.Fatal("the user's original was lost")
	}
	// Changed after the plan was made: not replaced.
	put(t, f.at(settingsDir+"/hosts"), "x\n", 0o600)
	if _, err := writeFile(f.home, map[string]string{"path": "~/" + settingsDir + "/hosts", "content": "y\n"}); err == nil {
		t.Fatal("replaced a file that appeared after the plan")
	}
	if _, err := writeFile(f.home, map[string]string{"path": "~/.zshrc", "content": "y"}); err == nil {
		t.Fatal("wrote outside offload's settings")
	}
}

func TestOnlyTheFollowerSaysWhoItIsAndAgainBeforeTheChecks(t *testing.T) {
	_, r, calls, _, lead := runner(t)
	r.Checks = nil
	ctx, key := context.Background(), "k1"
	var off error
	r.HostKey = func(context.Context) (string, error) { return key, off }
	if err := r.Join(ctx, mac, lead); err != nil || calls.who != nil {
		t.Fatal(err, calls.who)
	}
	follow := lead
	follow.Role, follow.Leader, follow.Follower = "follower", "other", mac
	if err := r.Join(ctx, mac, follow); err != nil {
		t.Fatal(err)
	}
	key = "k2"
	if err := r.Check(ctx, mac, follow); !errors.Is(err, errNoChecks) || !slices.Equal(calls.who, []string{"k1 me", "k2 me"}) {
		t.Fatal(err, calls.who)
	}
	calls.err = errors.New("the relay ended the run")
	if err := r.Check(ctx, mac, follow); !errors.Is(err, calls.err) {
		t.Fatal(err)
	}
	calls.err, off = nil, errors.New("Remote Login is off")
	if err := r.Join(ctx, mac, follow); !errors.Is(err, off) || len(calls.who) != 3 {
		t.Fatal(err, calls.who)
	}
	follow.Kind = "remove" // cleaning up doesn't need it
	if err := r.Join(ctx, mac, follow); err != nil || len(calls.who) != 3 {
		t.Fatal(err, calls.who)
	}
}

func TestCheckUsesFleetsChecksForEachRole(t *testing.T) {
	_, r, _, _, lead := runner(t)
	ctx, key := context.Background(), hostKey
	r.HostKey = func(context.Context) (string, error) { return key, nil }
	h, f := leaderHome(t), newFake()
	r.Checks = leaderChecks(h, f)
	plan := `{"steps":[],"claude_says":"x"}`
	r.keep(runID, plan, Digest("plan", runID, mac, "", plan))
	lead = approve(lead, Digest("plan", runID, mac, "", plan))
	full := task()
	lead.Kind, lead.PairKey, lead.FollowerHost, lead.FollowerPort, lead.Folders = "setup", pairKey, full.FollowerHost, 2224, full.Folders
	lead.Follower = "follow"
	if err := r.Check(ctx, mac, lead); err != nil {
		t.Fatal(err)
	}
	f.portCode = 0
	if err := r.Check(ctx, mac, lead); err == nil || !strings.Contains(err.Error(), "another port") {
		t.Fatal(err)
	}
	follow := lead
	follow.Role, follow.Leader, follow.Follower = "follower", "other", mac
	r.Checks = &Checks{Home: followerHome(t)}
	if err := r.Check(ctx, mac, follow); err != nil {
		t.Fatal(err)
	}
	key = otherKey // changed since it joined
	if err := r.Check(ctx, mac, follow); err == nil || !strings.Contains(err.Error(), "host key changed") {
		t.Fatal(err)
	}
	follow.Kind = "move"
	if err := r.Check(ctx, mac, follow); !errors.Is(err, errUnknownKind) {
		t.Fatal(err)
	}
}

func TestClaudeIsDownloadedOnlyIfTheRunAllowsIt(t *testing.T) {
	_, r, _, _, task := runner(t)
	ctx, installed := context.Background(), 0
	r.Install = func(context.Context) (Claude, error) { installed++; return Claude{"/fleet/claude", tested[0]}, nil }
	for _, c := range []struct {
		found   error
		allowed bool
		install int
	}{
		{errNoClaude, false, 0},
		{errNoClaude, true, 1},
		{errors.New("Claude Code 9.9.9 hasn't been tested with setup"), true, 1},
		{fmt.Errorf("Fleet's copy isn't used: %w", errChanged), true, 0},
		{nil, true, 0},
	} {
		installed = 0
		r.Find = func(context.Context) (Claude, error) { return Claude{"/mine", tested[0]}, c.found }
		task.InstallClaude = c.allowed
		got, err := r.findClaude(ctx, task)
		if installed != c.install || (c.install == 1) != (got.Path == "/fleet/claude") || (c.found == nil) != (err == nil) && c.install == 0 {
			t.Fatalf("%v allowed=%v: installed %d, got %v %v", c.found, c.allowed, installed, got, err)
		}
	}
}

func TestLookingNeedsAPlan(t *testing.T) {
	_, r, _, what, task := runner(t)
	*what = "no-plan"
	if err := r.Look(context.Background(), mac, task); err == nil || !strings.Contains(err.Error(), "without sending its notes") {
		t.Fatal(err)
	}
}

func TestOnlyThisMacsApprovedPlanIsUsed(t *testing.T) {
	_, r, calls, what, task := runner(t)
	ctx := context.Background()
	*what = "sends-plan"
	calls.err = errors.New("the answer was lost") // but the relay has the plan
	if err := r.Look(ctx, mac, task); err != nil {
		t.Fatal(err)
	}
	if _, _, err := r.approved(approve(task, calls.digest)); err != nil {
		t.Fatal(err)
	}
	other := approve(task, calls.digest)
	other.Run = strings.Repeat("f", 16)
	waiting := approve(task, calls.digest)
	waiting.Plan.Status = "pending"
	for name, bad := range map[string]Task{"no plan": task, "waiting": waiting, "other run": other, "other plan": approve(task, strings.Repeat("0", 64))} {
		if err := r.SetUp(ctx, mac, bad); err == nil || !strings.Contains(err.Error(), "plan") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestATaskMustBeForThisMac(t *testing.T) {
	_, r, _, _, good := runner(t)
	r.Find = func(context.Context) (Claude, error) { t.Error("Claude was looked for"); return Claude{}, errNoClaude }
	for name, change := range map[string]func(*Task){
		"run": func(t *Task) { t.Run = "../x" }, "role": func(t *Task) { t.Role = "admin" }, "other Mac": func(t *Task) { t.Leader = "x" },
		"same Mac": func(t *Task) { t.Follower = mac }, "port": func(t *Task) { t.FollowerPort = 0 }, "no folders": func(t *Task) { t.Folders = nil },
		"outside": func(t *Task) { t.Folders = []string{"../x"} }, "home": func(t *Task) { t.Folders = []string{"."} },
	} {
		bad := good
		change(&bad)
		if err := r.Look(context.Background(), mac, bad); err == nil {
			t.Error(name)
		}
	}
}

func TestOnlyNamedFilesCanBeReadWhileLooking(t *testing.T) {
	f := newFixture(t)
	put(t, f.at(settingsDir+"/config.json"), `{"blocked":["projects/agents"]}`, 0o600)
	for _, repo := range []string{"projects/app", "projects/agents"} {
		put(t, f.at(repo+"/.git/config"), "", 0o600)
		put(t, f.at(repo+"/go.mod"), "module x", 0o600)
		put(t, f.at(repo+"/notes.txt"), "private", 0o600)
	}
	put(t, f.at(".claude/CLAUDE.md"), "rules", 0o600)
	put(t, f.at(".claude/settings.json"), "{}", 0o600)
	put(t, f.at("work/note"), "x", 0o600)
	f.g.Phase, f.g.Roots = Looking, readable(f.home, f.at("work"), Take(context.Background(), f.home, []string{"projects"}).Projects)
	f.want("Read", obj("file_path", f.at("work/note")), true, 0)
	f.want("Read", obj("file_path", f.at(".claude/CLAUDE.md")), true, 0)
	f.want("Read", obj("file_path", f.at(".claude/settings.json")), false, 0)
	f.want("Read", obj("file_path", f.at("projects/app/go.mod")), true, 0)
	for _, p := range []string{"projects/app/notes.txt", "projects/app/.git/config", "projects/agents/go.mod"} {
		f.want("Read", obj("file_path", f.at(p)), false, 0)
	}
	for _, p := range []string{"projects", "projects/app", "projects/agents"} {
		f.want("Grep", obj("pattern", "x", "path", f.at(p)), false, 0)
		f.want("Glob", obj("pattern", "*", "path", f.at(p)), false, 0)
	}
}

func TestSetupsFolderIsPrivateAndNeverALink(t *testing.T) {
	f := newFixture(t)
	dir, err := workFolder(f.home, runID)
	if err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(dir); err != nil || st.Mode().Perm() != 0o700 || Protected(f.home, dir) {
		t.Fatal(st, err)
	}
	g := newFixture(t)
	if err := os.Symlink(g.at("code"), g.at(".fleet-offload-setup")); err != nil {
		t.Fatal(err)
	}
	if _, err := workFolder(g.home, runID); err == nil || exists(g.at("code/"+runID)) {
		t.Fatal("a link was followed")
	}
}

func TestThisUsersRulesAreUsedOrSetupStops(t *testing.T) {
	f := newFixture(t)
	path := f.at(".claude/CLAUDE.md")
	if s, err := ownRules(f.home); err != nil || s != "" {
		t.Fatal(s, err)
	}
	put(t, path, "never use pkill", 0o600)
	if s, err := ownRules(f.home); err != nil || !strings.Contains(s, "never use pkill") {
		t.Fatal(s, err)
	}
	put(t, path, strings.Repeat("x", maxRules+1), 0o600)
	if _, err := ownRules(f.home); err == nil {
		t.Fatal("too long")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(f.home, "missing"), path); err != nil {
		t.Fatal(err)
	}
	if _, err := ownRules(f.home); err == nil {
		t.Fatal("a link")
	}
}

func TestClaudesShareStaysWithinWhatAdminsAreTold(t *testing.T) {
	if a := Shares[Looking]; len(Shares) != 1 || a.Budget <= 0 || a.Limit <= 0 || a.Budget > 3 || a.Limit > 15*time.Minute {
		t.Fatal(Shares)
	}
}

func TestAnUnknownKindOfRunDoesNothing(t *testing.T) {
	_, r, calls, what, task := runner(t)
	*what = "sends-plan"
	task.Kind = "move"
	if err := r.Look(context.Background(), mac, task); !errors.Is(err, errUnknownKind) || calls.text != "" {
		t.Fatal(err, calls.text)
	}
	if err := r.SetUp(context.Background(), mac, task); !errors.Is(err, errUnknownKind) {
		t.Fatal(err)
	}
}

func sha(t *testing.T, path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestStepsStopWhenTold(t *testing.T) {
	_, r, calls, _, _ := runner(t)
	d := &doer{r: r, t: task(), gate: &Gate{Run: runID, Machine: mac, Asker: calls, Poll: time.Millisecond, Wait: time.Second}, calls: calls}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := d.run(ctx, []Step{{Name: "write_file", Input: map[string]string{"path": "~/" + settingsDir + "/hosts", "content": "x"}}}, false)
	if err == nil || exists(filepath.Join(r.Home, settingsDir, "hosts")) {
		t.Fatal(err)
	}
}

func TestOddMacNamesNeverReachAFile(t *testing.T) {
	good := task()
	for _, bad := range []string{"follow\nmini 1.2.3.4 me 22", "a b", "-x", ""} {
		tk := good
		tk.Follower = bad
		if checkTask("lead", tk) == nil {
			t.Errorf("%q", bad)
		}
	}
}

func TestTheMergedConfigAddsThePairsFoldersAndRefusesOddOnes(t *testing.T) {
	h, err := filepath.EvalSymlinks(t.TempDir()) // /var is a link on macOS
	if err != nil {
		t.Fatal(err)
	}
	task := Task{Leader: "lead", Follower: "fol", Folders: []string{"projects"}}
	at := expand(h, "~/"+settingsDir+"/config.json")
	for give, want := range map[string]string{
		``:                                     `[projects]`,
		`{}`:                                   `[projects]`,
		`{"tops":["projects","work","tools"]}`: `[projects work tools]`,
		`{"tops":["work"]}`:                    `[work projects]`,
		`{"tops":[]}`:                          `[projects]`,
	} {
		os.Remove(at)
		if give != "" {
			put(t, at, give, 0o600)
		}
		out, err := mergedConfig(h, task)
		var c map[string]any
		if err != nil || json.Unmarshal([]byte(out), &c) != nil || fmt.Sprint(c["tops"]) != want {
			t.Fatalf("%s: %v %s", give, err, out)
		}
	}
	for _, give := range []string{`{"tops":"work"}`, `{"tops":["../x"]}`, `{"tops":[3]}`} {
		put(t, at, give, 0o600)
		if _, err := mergedConfig(h, task); err == nil {
			t.Fatal("accepted", give)
		}
	}
}

func TestTheLeaderWaitsForTheFollowersPlanAndReviewsIt(t *testing.T) {
	_, r, calls, what, task := runner(t)
	*what = "sends-plan"
	keyPoll = time.Millisecond
	t.Cleanup(func() { keyPoll = 5 * time.Second })
	followerText := `{"steps":[{"step":"install_entry","input":{"path":"~/offload/entry.py"},"why":"The entry script."}],"claude_says":"","facts":{"chip":"arm64","tools":{"node":"22.23.3"}}}`
	task.FollowerPlan, task.State = "", "looking"
	polls := 0
	r.Current = func(context.Context) (*Task, error) {
		polls++
		now := task
		if polls > 2 {
			now.FollowerPlan = followerText
		}
		return &now, nil
	}
	var seen Task
	r.Instructions = func(_ string, tk Task, _ Plan) (string, string, error) {
		seen = tk
		return "r", "FAKE x sends-plan", nil
	}
	if err := r.Look(context.Background(), mac, task); err != nil {
		t.Fatal(err)
	}
	if polls != 3 || seen.FollowerPlan != followerText || calls.text == "" {
		t.Fatal(polls, seen.FollowerPlan, calls.text)
	}
}

func TestTheLeaderRefusesABadFollowerPlanOrAMovedOnRun(t *testing.T) {
	_, r, calls, what, task := runner(t)
	*what = "sends-plan"
	keyPoll = time.Millisecond
	t.Cleanup(func() { keyPoll = 5 * time.Second })
	for _, bad := range []string{"{", `{"steps":[],"claude_says":"","facts":[1]}`, `{"steps":[],"facts":"` + strings.Repeat("x", maxFollowerPlan) + `"}`} {
		task.FollowerPlan = bad
		if err := r.Look(context.Background(), mac, task); err == nil || calls.text != "" {
			t.Fatal(bad[:10], err)
		}
	}
	task.FollowerPlan = ""
	r.Current = func(context.Context) (*Task, error) { now := task; now.State = "failed"; return &now, nil }
	if err := r.Look(context.Background(), mac, task); err == nil || !strings.Contains(err.Error(), "moved on") {
		t.Fatal(err)
	}
	r.Current = func(context.Context) (*Task, error) { now := task; now.State = "looking"; return &now, nil }
	r.Wait = 20 * time.Millisecond
	if err := r.Look(context.Background(), mac, task); err == nil || !strings.Contains(err.Error(), "in time") {
		t.Fatal(err)
	}
}

func TestWithoutAReviewTheLeadersStepsAreSentAndClaudeIsNeverStarted(t *testing.T) {
	f, r, calls, _, task := runner(t)
	r.Bundle = bundle(t)
	r.Find = func(context.Context) (Claude, error) { t.Error("Claude was looked for"); return Claude{}, errNoClaude }
	task.Review, task.FollowerPlan = noReview, "" // it doesn't wait for the follower's plan either
	want := PlanFor(f.home, r.Bundle, task, r.Checks.RelayHost, r.Checks.RelayHostKey)
	if err := r.Look(context.Background(), mac, task); err != nil {
		t.Fatal(err)
	}
	var sent sentPlan
	if err := strict([]byte(calls.text), &sent); err != nil || sent.ClaudeSays != "" || len(sent.Steps) == 0 || len(sent.Steps) != len(want.Steps) {
		t.Fatal(calls.text, err)
	}
	calls.text, task.Review = "", "some-later-choice"
	if err := r.Look(context.Background(), mac, task); err == nil || !strings.Contains(err.Error(), "update Fleet") || calls.text != "" {
		t.Fatal(err, calls.text)
	}
}
