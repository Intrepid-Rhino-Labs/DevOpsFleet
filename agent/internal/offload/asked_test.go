package offload

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

type fakeAsks struct {
	asked, status []string
	answer        map[string][2]string // op → state, why
	err           error
}

func (f *fakeAsks) AskForward(_ context.Context, follower string, port int) (string, string, error) {
	f.asked = append(f.asked, follower)
	a := f.answer["ask"]
	return a[0], a[1], f.err
}

func (f *fakeAsks) ForwardStatus(_ context.Context, follower string, port int) (string, string, error) {
	f.status = append(f.status, follower)
	a := f.answer["status"]
	return a[0], a[1], f.err
}

func askFile(t *testing.T, h, name, text string) string {
	t.Helper()
	dir := filepath.Join(h, AsksDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(dir, name), text, 0o600)
	return filepath.Join(dir, name)
}

func readBack(t *testing.T, path string) Ask {
	t.Helper()
	var a Ask
	data, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(data, &a) != nil {
		t.Fatalf("%s: %v", data, err)
	}
	return a
}

func TestAsksGoToTheRelayAndTheirAnswersComeBack(t *testing.T) {
	h := home(t)
	path := askFile(t, h, "big-54329.json", `{"follower":"big","port":54329}`)
	f := &fakeAsks{answer: map[string][2]string{"ask": {"pending", ""}, "status": {"allowed", ""}}}
	AnswerAsks(context.Background(), h, f, t.Logf)
	if a := readBack(t, path); !a.Asked || a.State != "pending" || len(f.asked) != 1 {
		t.Fatalf("%+v %v", a, f.asked)
	}
	AnswerAsks(context.Background(), h, f, t.Logf)
	if a := readBack(t, path); a.State != "allowed" || len(f.asked) != 1 || len(f.status) != 1 {
		t.Fatalf("%+v %v %v", a, f.asked, f.status)
	}
	AnswerAsks(context.Background(), h, f, t.Logf) // answered: left for offload
	if len(f.asked)+len(f.status) != 2 {
		t.Fatal("an answered ask was sent again")
	}
}

func TestABusyAskIsSentAgainAndARefusalIsWritten(t *testing.T) {
	h := home(t)
	path := askFile(t, h, "big-54329.json", `{"follower":"big","port":54329}`)
	f := &fakeAsks{answer: map[string][2]string{"ask": {"busy", "a run for big is still going"}}}
	AnswerAsks(context.Background(), h, f, t.Logf)
	AnswerAsks(context.Background(), h, f, t.Logf)
	if len(f.asked) != 2 || readBack(t, path).State != "busy" {
		t.Fatal(f.asked)
	}
	f.err = &Refused{404, "this Mac doesn't send jobs to big"}
	AnswerAsks(context.Background(), h, f, t.Logf)
	if a := readBack(t, path); a.State != "refused" || a.Why != "this Mac doesn't send jobs to big" {
		t.Fatalf("%+v", a)
	}
	// The relay out of reach: the ask isn't sent yet, and offload is told why.
	p2 := askFile(t, h, "big-5432.json", `{"follower":"big","port":5432}`)
	f.err = &Refused{503, "the saved offload pairs can't be read"}
	AnswerAsks(context.Background(), h, f, t.Logf)
	if a := readBack(t, p2); a.Asked || a.State != "" || a.Trouble != "the relay refused (503): the saved offload pairs can't be read" {
		t.Fatalf("%+v", a)
	}
	n := len(f.asked)
	f.err, f.answer["ask"] = nil, [2]string{"pending", ""}
	AnswerAsks(context.Background(), h, f, t.Logf)
	if a := readBack(t, p2); !a.Asked || a.State != "pending" || a.Trouble != "" || len(f.asked) != n+1 {
		t.Fatalf("once the relay answers, the trouble goes: %+v", a)
	}
}

func TestOnlyAsksWhoseNameMatchesAreSent(t *testing.T) {
	h := home(t)
	askFile(t, h, "big-54329.json", `{"follower":"other","port":54329}`)
	askFile(t, h, "big-22.json", `{"follower":"big","port":22}`)
	askFile(t, h, "big-5432.json", `{"follower":"big","port":5432,"extra":1}`)
	askFile(t, h, "notes.txt", `{"follower":"big","port":5432}`)
	f := &fakeAsks{answer: map[string][2]string{"ask": {"pending", ""}}}
	AnswerAsks(context.Background(), h, f, t.Logf)
	if len(f.asked) != 0 {
		t.Fatal(f.asked)
	}
}

func TestTheLeadersPlanAddsOnlyThePortsItLacks(t *testing.T) {
	h := home(t)
	put(t, filepath.Join(h, settingsDir, "config.json"), `{"forwards":[5432],"remote":{"battery_min":25}}`, 0o600)
	leader := Task{Kind: "forward", Role: "leader", Forwards: []int{5432, 54329}}
	p := ForwardPlan(h, leader)
	if len(p.Problems) != 0 || len(p.Steps) != 1 || p.Steps[0].Name != "allow_forward" || p.Steps[0].Input["adds"] != "54329" {
		t.Fatalf("%+v", p)
	}
	if p := ForwardPlan(h, Task{Kind: "forward", Role: "leader", Forwards: []int{5432}}); len(p.Steps) != 0 {
		t.Fatalf("%+v", p)
	}
	put(t, filepath.Join(h, settingsDir, "config.json"), `{"forwards":"5432"}`, 0o600)
	if p := ForwardPlan(h, leader); len(p.Problems) != 1 {
		t.Fatalf("%+v", p)
	}
}

func TestAllowForwardAddsThePortAndKeepsTheRest(t *testing.T) {
	h := home(t)
	path := filepath.Join(h, settingsDir, "config.json")
	put(t, path, `{"forwards":[5432],"remote":{"battery_min":25}}`, 0o600)
	task := Task{Kind: "forward", Role: "leader", Forwards: []int{5432, 54329}}
	if _, err := AllowForward(h, task, "54329"); err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	data, _ := os.ReadFile(path)
	if json.Unmarshal(data, &cfg) != nil || !reflect.DeepEqual(cfg["forwards"], []any{5432.0, 54329.0}) ||
		!reflect.DeepEqual(cfg["remote"], map[string]any{"battery_min": 25.0}) {
		t.Fatalf("%s", data)
	}
	if out, err := AllowForward(h, task, "54329"); err != nil || out != "This Mac already shares those ports." {
		t.Fatal(out, err)
	}
	for _, bad := range []struct {
		t    Task
		adds string
	}{{task, "6000"}, {task, "x"}, {Task{Kind: "setup", Role: "leader", Forwards: []int{6000}}, "6000"},
		{Task{Kind: "forward", Role: "follower", Forwards: []int{6000}}, "6000"}} {
		if _, err := AllowForward(h, bad.t, bad.adds); err == nil {
			t.Fatalf("%+v allowed", bad)
		}
	}
}

func TestAFollowersPlanIsItsKeyLineOnly(t *testing.T) {
	h := home(t)
	// No key line Fleet wrote, and ports asked for: Fleet says what's wrong instead of changing anything.
	p := ForwardPlan(h, Task{Kind: "forward", Role: "follower", PairKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + strings.Repeat("A", 43), Forwards: []int{54329}})
	if len(p.Steps) != 0 || len(p.Problems) != 1 {
		t.Fatalf("%+v", p)
	}
}

func TestAFollowersForwardRunAddsThePortToItsKeyLineOnly(t *testing.T) {
	f, r, calls, _, tk := runner(t)
	ctx := context.Background()
	tk.Kind, tk.Role, tk.Leader, tk.Follower, tk.PairKey, tk.Forwards = "forward", "follower", "lead2", mac, pairKey, []int{54329}
	r.Bundle = bundle(t)
	if _, err := InstallEntry(f.home, r.Bundle); err != nil {
		t.Fatal(err)
	}
	if _, err := AllowPairKey(f.home, pairKey, nil); err != nil {
		t.Fatal(err)
	}
	if err := r.Look(ctx, mac, tk); err != nil {
		t.Fatal(err)
	}
	var sent sentPlan
	if err := strict([]byte(calls.text), &sent); err != nil || len(sent.Steps) != 1 || sent.Steps[0].Name != "update_pair_key" || sent.ClaudeSays != "" {
		t.Fatal(calls.text, err)
	}
	tk = approve(tk, calls.digest)
	tk.State = "setting-up"
	f.a.answer = "approved" // the relay approves the key line itself in a forward run
	if err := r.SetUp(ctx, mac, tk); err != nil {
		t.Fatal(err)
	}
	if len(f.a.asked) != 1 || f.a.asked[0].Tool != "fleet:update_pair_key" {
		t.Fatal(f.a.asked)
	}
	data, _ := os.ReadFile(filepath.Join(f.home, ".ssh", "authorized_keys"))
	if !strings.Contains(string(data), AuthorizedLine(f.home, pairKey, []int{54329})) {
		t.Fatalf("%s", data)
	}
}

func TestALeadersUpdateAddsThePairsNewPortsToItsOwnList(t *testing.T) {
	h := home(t)
	put(t, filepath.Join(h, settingsDir, "config.json"), `{"forwards":[5432]}`, 0o600)
	p := UpdatePlan(h, Task{Kind: "update", Role: "leader", Follower: "big", Forwards: []int{5432, 6000}})
	last := p.Steps[len(p.Steps)-1]
	if last.Name != "allow_forward" || last.Input["adds"] != "6000" {
		t.Fatalf("%+v", p)
	}
	if _, err := AllowForward(h, Task{Kind: "update", Role: "leader", Forwards: []int{5432, 6000}}, "6000"); err != nil {
		t.Fatal(err)
	}
	if got, _ := sharedPorts(h); !reflect.DeepEqual(got, []int{5432, 6000}) {
		t.Fatal(got)
	}
}
