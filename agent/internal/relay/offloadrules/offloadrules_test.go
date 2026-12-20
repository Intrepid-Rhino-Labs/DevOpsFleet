package offloadrules

// web/tests/test_offload_setup.py ported, test for test. Values that came from JSON in Python are passed as
// encoding/json decodes them: float64 for numbers, []any for lists, map[string]any for objects.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
	"unicode/utf8"
)

var (
	testPorts   = map[string]int{"lead": 2223, "follow": 2224, "other": 2225, "third": 2226}
	testTunnels = map[string]string{"lead": "ssh-ed25519 Tlead", "follow": "ssh-ed25519 Tfollow",
		"other": "ssh-ed25519 Tother", "third": "ssh-ed25519 Tthird"}
	tKey  = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + strings.Repeat("A", 43)
	tKey2 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + strings.Repeat("B", 43)
	tHost = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + strings.Repeat("H", 43)
	tBoot = map[string]string{"lead": strings.Repeat("a", 32), "follow": strings.Repeat("b", 32),
		"other": strings.Repeat("c", 32), "third": strings.Repeat("d", 32)}
	tRID = strings.Repeat("1", 16)
)

// testMachines is the registry: each Mac's mode and its tunnel key without the comment, and one that only
// runs containers.
func testMachines() map[string]Machine {
	out := map[string]Machine{}
	for m := range testPorts {
		out[m] = Machine{Mode: "native", TunnelKey: testTunnels[m], Shares: true}
	}
	out["boxes"] = Machine{Mode: "container"}
	return out
}

func tunnelOf(tunnels map[string]string) func(string) string {
	return func(m string) string { return tunnels[m] }
}

func action(command string) map[string]any {
	return map[string]any{"tool": "Bash", "input": map[string]any{"command": command}, "cwd": "/Users/x", "reason": "because"}
}

func textOf(v any) string {
	var b strings.Builder
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(v); err != nil {
		panic(err)
	}
	return strings.TrimSuffix(b.String(), "\n")
}

func stepOf(path, content string) map[string]any {
	return map[string]any{"step": "write_file", "input": map[string]any{"path": path, "content": content}, "why": "because"}
}

func step() map[string]any { return stepOf("~/.config/offload/hosts", "x") }

func planOf(steps []any, says any) string {
	if steps == nil {
		steps = []any{}
	}
	return textOf(map[string]any{"steps": steps, "claude_says": says})
}

// with is dict(m, k=v).
func with(m map[string]any, kv ...any) map[string]any {
	out := map[string]any{}
	for k, v := range m {
		out[k] = v
	}
	for i := 0; i+1 < len(kv); i += 2 {
		out[kv[i].(string)] = kv[i+1]
	}
	return out
}

// ports is a JSON list of numbers.
func ports(ns ...int) []any {
	out := []any{}
	for _, n := range ns {
		out = append(out, n)
	}
	return out
}

func portRange(from, to int) []any {
	var ns []int
	for n := from; n < to; n++ {
		ns = append(ns, n)
	}
	return ports(ns...)
}

func val[T any](p *T) any {
	if p == nil {
		return nil
	}
	return *p
}

func eq(t *testing.T, got, want any, what ...any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%sgot %#v, want %#v", fmt.Sprintln(what...), got, want)
	}
}

func contains(t *testing.T, s, part string) {
	t.Helper()
	if !strings.Contains(s, part) {
		t.Fatalf("%q doesn't contain %q", s, part)
	}
}

func eqOpens(t *testing.T, got, want []Open) {
	t.Helper()
	if len(got) == 0 && len(want) == 0 {
		return
	}
	eq(t, got, want)
}

// ---- the fixture (Base) ----

type fx struct {
	t     *testing.T
	state *State
	now   int64
	log   []map[string]any
	ports map[string]int
}

func newFx(t *testing.T) *fx {
	p := map[string]int{}
	for k, v := range testPorts {
		p[k] = v
	}
	return &fx{t: t, state: Empty(), now: 1000, ports: p}
}

func copyState(t *testing.T, s *State) *State {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	var out State
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return &out
}

func stateJSON(t *testing.T, s *State) string {
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// try is fleet-api's way: a change is saved only if it worked. A panic that isn't a Problem is an error too,
// so one test failing doesn't stop the rest.
func (f *fx) try(fn func(*Setup) any) (out any, err error) {
	state := copyState(f.t, f.state)
	st := New(state, f.now, func(m string) int { return f.ports[m] })
	defer func() {
		if r := recover(); r != nil {
			out, err = nil, fmt.Errorf("panic: %v", r)
		}
	}()
	out, err = Do(func() any { return fn(st) })
	if err == nil {
		f.state = copyState(f.t, state)
		f.log = append(f.log, st.Events...)
	}
	return out, err
}

func (f *fx) do(fn func(*Setup) any) any {
	f.t.Helper()
	out, err := f.try(fn)
	if err != nil {
		f.t.Fatalf("refused: %v", err)
	}
	return out
}

func (f *fx) refused(code int, fn func(*Setup) any) string {
	f.t.Helper()
	before := stateJSON(f.t, f.state)
	_, err := f.try(fn)
	p, ok := err.(*Problem)
	if !ok {
		f.t.Fatalf("want a refusal %d, got %v", code, err)
	}
	if p.Code != code {
		f.t.Fatalf("want %d, got %d: %s", code, p.Code, p.Text)
	}
	if stateJSON(f.t, f.state) != before {
		f.t.Fatalf("a refusal changed the state")
	}
	return p.Text
}

func createFn(leader, follower, folders, docker any, user string, installClaude any) func(*Setup) any {
	return func(s *Setup) any {
		return s.Create(testMachines(), leader, follower, folders, docker, user, installClaude)
	}
}

func (f *fx) create(leader, follower string) string {
	f.t.Helper()
	return f.do(createFn(leader, follower, []any{"projects"}, false, "admin", false)).(*Pair).ID
}

func (f *fx) pair(pid string) *Pair {
	f.t.Helper()
	p := f.state.Pairs[pid]
	if p == nil {
		f.t.Fatalf("no link %s", pid)
	}
	return p
}

func (f *fx) runOf(pid string) *Run { f.t.Helper(); return f.pair(pid).Run }

func (f *fx) task(m, boot string) *Task {
	f.t.Helper()
	return f.do(func(s *Setup) any { return s.Task(m, boot) }).(*Task)
}

// mustTask is a task that must be there, so its fields can be read.
func (f *fx) mustTask(m, boot string) *Task {
	f.t.Helper()
	t := f.task(m, boot)
	if t == nil {
		f.t.Fatalf("no task for %s", m)
	}
	return t
}

func (f *fx) join(pid string) {
	f.t.Helper()
	p := f.pair(pid)
	for _, m := range []string{p.Leader, p.Follower} {
		f.task(m, tBoot[m])
	}
	run, follower := f.runOf(pid), f.pair(pid).Follower
	if run.Kind == "setup" {
		id := run.ID
		f.do(func(s *Setup) any { return s.Identify(follower, id, tBoot[follower], tHost, "me") })
	}
}

// plan sends m's plan: steps nil is one write_file step.
func (f *fx) plan(pid, m string, steps []any) string {
	f.t.Helper()
	if steps == nil {
		steps = []any{step()}
	}
	run, text := f.runOf(pid).ID, planOf(steps, "Claude's notes")
	d := Digest("plan", run, m, "", text)
	f.do(func(s *Setup) any { return s.SubmitPlan(m, run, tBoot[m], text, d) })
	return d
}

func (f *fx) decidePlans(pid string, macs ...string) {
	f.t.Helper()
	for _, m := range macs {
		run := f.runOf(pid)
		d := run.Macs[m].Plan.Digest
		f.do(func(s *Setup) any { return s.DecidePlan(pid, run.ID, m, d, true, "admin") })
	}
}

func (f *fx) toSettingUp() string {
	f.t.Helper()
	pid := f.create("lead", "follow")
	f.join(pid)
	for _, m := range []string{"lead", "follow"} {
		f.plan(pid, m, nil)
	}
	f.decidePlans(pid, "lead", "follow")
	eq(f.t, f.runOf(pid).State, "setting-up")
	return pid
}

// ask: value nil is action("true").
func (f *fx) ask(pid, m, rid, kind string, value any) string {
	f.t.Helper()
	if value == nil {
		value = action("true")
	}
	run, text := f.runOf(pid).ID, textOf(value)
	d := Digest(kind, run, m, rid, text)
	f.do(func(s *Setup) any { return s.Request(m, run, tBoot[m], rid, kind, text, d) })
	return d
}

func (f *fx) decide(pid, d string, approve bool, rid string) *Pair {
	f.t.Helper()
	run := f.runOf(pid).ID
	return f.do(func(s *Setup) any { return s.Decide(pid, run, rid, d, approve, "admin") }).(*Pair)
}

func (f *fx) take(pid, d, m, rid string) string {
	f.t.Helper()
	run := f.runOf(pid).ID
	return f.do(func(s *Setup) any { return s.Take(m, run, tBoot[m], rid, d) }).(string)
}

func (f *fx) report(pid, m, what, text string) string {
	f.t.Helper()
	run := f.runOf(pid).ID
	return f.do(func(s *Setup) any { return s.Report(m, run, tBoot[m], what, text) }).(string)
}

func (f *fx) openAccess(pid string) {
	f.t.Helper()
	rid := strings.Repeat("e", 16)
	d := f.ask(pid, "lead", rid, "relay-access", map[string]any{"key": tKey, "port": 2224})
	f.decide(pid, d, true, rid)
	eq(f.t, f.take(pid, d, "lead", rid), "approved")
}

func (f *fx) reportAll(pid string, macs ...string) {
	f.t.Helper()
	for _, what := range []string{"set-up", "checked"} {
		for _, m := range macs {
			f.report(pid, m, what, "")
		}
	}
}

func (f *fx) toReady() string {
	f.t.Helper()
	pid := f.toSettingUp()
	f.openAccess(pid)
	f.reportAll(pid, "lead", "follow")
	eq(f.t, f.runOf(pid).State, "ready")
	return pid
}

func (f *fx) access() []Open {
	return Opens(f.state, func(m string) int { return f.ports[m] }, tunnelOf(testTunnels))
}

func (f *fx) cancel(pid string) {
	f.t.Helper()
	f.do(func(s *Setup) any { return s.Cancel(pid, "admin") })
}

func retryFn(pid string, ic any) func(*Setup) any {
	return func(s *Setup) any { return s.Retry(pid, "admin", ic) }
}

func removeFn(pid string) func(*Setup) any {
	return func(s *Setup) any { return s.Remove(pid, "admin") }
}

func updateFn(pid string, forwards any) func(*Setup) any {
	return func(s *Setup) any { return s.Update(pid, "admin", forwards) }
}

func goneFn(m string) func(*Setup) any {
	return func(s *Setup) any { return s.MachineGone(m) }
}

func anyEvent(log []map[string]any, ok func(map[string]any) bool) bool {
	return slices.ContainsFunc(log, ok)
}

// ---- FollowerHost ----

func identifyFn(f *fx, pid, m string, key, login any, boot string) func(*Setup) any {
	run := f.runOf(pid).ID
	if boot == "" {
		boot = tBoot[m]
	}
	return func(s *Setup) any { return s.Identify(m, run, boot, key, login) }
}

func TestSetupWaitsForItInEitherOrder(t *testing.T) {
	f := newFx(t)
	pid := f.create("lead", "follow")
	f.task("follow", tBoot["follow"])
	eq(t, f.do(identifyFn(f, pid, "follow", tHost, "me", "")), "waiting") // the leader hasn't joined
	eq(t, f.mustTask("lead", tBoot["lead"]).State, "looking")
	for _, m := range []string{"lead", "follow"} {
		eq(t, val(f.mustTask(m, tBoot[m]).FollowerHost), Host{Key: tHost, Login: "me"})
	}
}

func TestOnlyTheFollowerCanGiveIt(t *testing.T) {
	f := newFx(t)
	pid := f.create("lead", "follow")
	f.refused(409, identifyFn(f, pid, "follow", tHost, "me", "")) // it hasn't joined
	for _, m := range []string{"lead", "follow"} {
		f.task(m, tBoot[m])
	}
	f.refused(403, identifyFn(f, pid, "lead", tHost, "me", ""))
	f.refused(404, identifyFn(f, pid, "other", tHost, "me", ""))
	f.refused(409, identifyFn(f, pid, "follow", tHost, "me", strings.Repeat("e", 32)))
	for _, key := range []any{nil, "", tHost + " x", "x " + tHost, tHost + "\n", tHost[:len(tHost)-1],
		strings.Replace(tHost, "ed25519 ", "rsa ", 1)} {
		f.refused(400, identifyFn(f, pid, "follow", key, "me", ""))
	}
	for _, login := range []any{nil, "", "-x", "a b", "a\n", "a@b", strings.Repeat("x", 65)} {
		f.refused(400, identifyFn(f, pid, "follow", tHost, login, ""))
	}
	eq(t, f.runOf(pid).State, "waiting")
}

func TestAChangeFailsTheRunAndEndsAccess(t *testing.T) {
	for _, c := range [][2]string{{tKey2, "me"}, {tHost, "you"}} {
		f := newFx(t)
		pid := f.toSettingUp()
		f.openAccess(pid)
		eq(t, f.do(identifyFn(f, pid, "follow", tHost, "me", "")), "setting-up") // the same again is fine
		eq(t, len(f.access()), 1)
		eq(t, f.do(identifyFn(f, pid, "follow", c[0], c[1], "")), "failed")
		eqOpens(t, f.access(), nil)
		f.refused(409, identifyFn(f, pid, "follow", tHost, "me", ""))
	}
}

func TestANewRunNeedsItAgainAndACleanupDoesNot(t *testing.T) {
	f := newFx(t)
	pid := f.toSettingUp()
	f.cancel(pid)
	f.do(retryFn(pid, false))
	if f.runOf(pid).Host != nil {
		t.Fatal("a new run keeps the host")
	}
	f.do(removeFn(pid))
	for _, m := range []string{"lead", "follow"} {
		f.task(m, tBoot[m])
	}
	eq(t, f.runOf(pid).State, "looking")
	f.refused(403, identifyFn(f, pid, "follow", tHost, "me", ""))
}

// ---- Pairs ----

func TestWhoCanBePaired(t *testing.T) {
	f := newFx(t)
	v := []any{"projects"}
	f.refused(404, createFn("lead", "missing", v, false, "a", false))
	f.refused(404, createFn(nil, "lead", v, false, "a", false))
	f.refused(400, createFn("lead", "lead", v, false, "a", false))
	contains(t, f.refused(409, createFn("lead", "boxes", v, false, "a", false)), "containers")
	first := f.create("lead", "follow")
	contains(t, f.refused(409, createFn("lead", "other", v, false, "a", false)), "still going")
	f.cancel(first)
	for _, c := range [][3]string{{"other", "lead", "can't follow"}, {"follow", "other", "can't lead"},
		{"lead", "follow", "already follows lead"}} {
		contains(t, f.refused(409, createFn(c[0], c[1], v, false, "a", false)), c[2])
	}
	f.create("other", "third")
}

func TestFoldersMustBeNamed(t *testing.T) {
	f := newFx(t)
	eleven := []any{}
	for range 11 {
		eleven = append(eleven, "a")
	}
	for _, bad := range []any{nil, []any{}, "projects", []any{""}, []any{"."}, []any{".."}, []any{"/"}, []any{".ssh"},
		[]any{"a/b"}, []any{"Library"}, []any{"applications"}, []any{"a", "a"}, []any{1}, []any{"a\n"}, eleven} {
		f.refused(400, createFn("lead", "follow", bad, false, "a", false))
	}
	f.refused(400, createFn("lead", "follow", []any{"projects"}, "yes", "a", false))
}

// ---- Phases ----

func TestAWholeSetup(t *testing.T) {
	f := newFx(t)
	pid := f.create("lead", "follow")
	eq(t, f.mustTask("lead", tBoot["lead"]).State, "waiting")
	eq(t, f.mustTask("follow", tBoot["follow"]).State, "waiting")
	eq(t, f.do(identifyFn(f, pid, "follow", tHost, "me", "")), "looking")
	f.plan(pid, "lead", nil)
	eq(t, f.runOf(pid).State, "looking")
	f.plan(pid, "follow", nil)
	eq(t, f.runOf(pid).State, "planned")
	f.state, f.log = Empty(), nil
	pid = f.toReady()
	eqOpens(t, f.access(), []Open{{tKey, 2224, pid}})
	var what []any
	for _, e := range f.log {
		what = append(what, e["what"])
	}
	for _, w := range []string{"created", "joined", "plan-sent", "plan-approved", "asked", "approved", "used", "ready"} {
		if !slices.Contains(what, any(w)) {
			t.Fatalf("no %q event", w)
		}
	}
}

func TestNothingChangesBeforeBothPlansAreApproved(t *testing.T) {
	f := newFx(t)
	pid := f.create("lead", "follow")
	run := f.runOf(pid).ID
	f.join(pid)
	text := textOf(action("true"))
	request := func(s *Setup) any {
		return s.Request("lead", run, tBoot["lead"], tRID, "action", text, Digest("action", run, "lead", tRID, text))
	}
	f.refused(409, request)
	d := f.plan(pid, "lead", nil)
	decideLead := func(s *Setup) any { return s.DecidePlan(pid, run, "lead", d, true, "admin") }
	f.refused(409, decideLead) // the other plan isn't in yet
	f.plan(pid, "follow", nil)
	f.do(decideLead)
	f.refused(409, request)
	f.refused(409, func(s *Setup) any { return s.Report("lead", run, tBoot["lead"], "set-up", "") })
}

func TestDownloadingClaudeIsAllowedPerRun(t *testing.T) {
	f := newFx(t)
	pid := f.do(createFn("lead", "follow", []any{"projects"}, false, "admin", true)).(*Pair).ID
	for _, m := range []string{"lead", "follow"} {
		eq(t, f.mustTask(m, tBoot[m]).InstallClaude, true)
	}
	f.cancel(pid)
	f.do(retryFn(pid, false)) // not carried over
	eq(t, f.mustTask("lead", strings.Repeat("c", 32)).InstallClaude, false)
	f.cancel(pid)
	f.do(retryFn(pid, true))
	eq(t, f.runOf(pid).InstallClaude, true)
	f.do(removeFn(pid))
	eq(t, f.runOf(pid).InstallClaude, false) // removing never downloads it
	// Python's None is JSON null, which decodes to nil.
	for _, bad := range []any{"yes", 1, nil} {
		f.refused(400, createFn("other", "third", []any{"projects"}, false, "admin", bad))
	}
}

func TestBothMacsGetTheApprovedKeyOnlyOnceItIsApproved(t *testing.T) {
	f := newFx(t)
	pid := f.toSettingUp()
	for _, m := range []string{"lead", "follow"} {
		eq(t, val(f.mustTask(m, tBoot[m]).PairKey), nil)
	}
	f.openAccess(pid)
	for _, m := range []string{"lead", "follow"} {
		eq(t, val(f.mustTask(m, tBoot[m]).PairKey), tKey)
	}
}

func TestASetupWithoutRelayAccessIsNotReady(t *testing.T) {
	f := newFx(t)
	pid := f.toSettingUp()
	f.reportAll(pid, "lead", "follow")
	eq(t, f.runOf(pid).State, "failed")
}

func TestPhasesCannotBeSkippedOrFinishedWithARequestWaiting(t *testing.T) {
	f := newFx(t)
	pid := f.toSettingUp()
	run := f.runOf(pid).ID
	rep := func(what string) func(*Setup) any {
		return func(s *Setup) any { return s.Report("lead", run, tBoot["lead"], what, "") }
	}
	f.refused(409, rep("checked"))
	f.refused(409, rep("ready"))
	d := f.ask(pid, "lead", tRID, "action", nil)
	f.refused(409, rep("set-up"))
	// Approved but not taken yet still waits: it can't be used once the run has moved on.
	f.decide(pid, d, true, tRID)
	f.refused(409, rep("set-up"))
	eq(t, f.take(pid, d, "lead", tRID), "approved")
	f.do(rep("set-up"))
	f.refused(409, func(s *Setup) any { // not a 500
		return s.DecidePlan(pid, run, []any{"lead"}, strings.Repeat("0", 64), true, "admin")
	})
}

func TestAFollowerThatNeedsSomeoneIsReadyAndSaysWhatFor(t *testing.T) {
	f := newFx(t)
	pid := f.toSettingUp()
	f.openAccess(pid)
	f.report(pid, "lead", "set-up", "ignored")
	f.report(pid, "follow", "set-up", "")
	needs := "xcode, claude token\nxcode: install Xcode from the App Store there, then: setup --here\n" +
		"claude token: on your Mac, in a terminal: claude setup-token, then offload token --on follow\n" +
		`on that mac: /usr/bin/python3 -I "$(ls -t ~/offload/bin/worker-*.py | head -1)" setup --here --ios`
	f.report(pid, "follow", "checked", "only the leader's checks say")
	eq(t, f.runOf(pid).Needs, "")
	f.report(pid, "lead", "checked", needs)
	eq(t, f.runOf(pid).State, "ready")
	eq(t, f.runOf(pid).Needs, needs)
}

func TestAnAgentRestartFailsTheRunAndNothingIsRepeated(t *testing.T) {
	f := newFx(t)
	pid := f.toSettingUp()
	run := f.runOf(pid).ID
	d := f.ask(pid, "lead", tRID, "action", nil)
	f.decide(pid, d, true, tRID)
	newBoot := strings.Repeat("f", 32)
	f.refused(409, func(s *Setup) any { return s.Take("lead", run, newBoot, tRID, d) }) // the new agent can't use the old approval
	if f.task("lead", newBoot) != nil {
		t.Fatal("a restarted agent got a task")
	}
	eq(t, []string{f.runOf(pid).State, f.runOf(pid).Requests[tRID].Status}, []string{"failed", "denied"})
	f.refused(409, func(s *Setup) any { return s.Take("lead", run, tBoot["lead"], tRID, d) })
}

func TestFailedCancelledAndRetried(t *testing.T) {
	f := newFx(t)
	pid := f.toSettingUp()
	f.openAccess(pid)
	d := f.ask(pid, "lead", tRID, "action", nil)
	f.decide(pid, d, true, tRID)
	old := f.runOf(pid).ID
	f.refused(409, retryFn(pid, false))
	f.cancel(pid)
	eqOpens(t, f.access(), nil)
	f.refused(409, func(s *Setup) any { return s.Cancel(pid, "admin") })
	takeOld := func(s *Setup) any { return s.Take("lead", old, tBoot["lead"], tRID, d) }
	f.refused(409, takeOld)
	f.do(retryFn(pid, false))
	run := f.runOf(pid)
	eq(t, run.State, "waiting")
	eq(t, run.Requests, map[string]*Request{})
	if run.Macs["lead"].Plan != nil {
		t.Fatal("a retried run has a plan")
	}
	f.refused(404, takeOld)
	f.join(pid)
	f.report(pid, "lead", "failed", "no space")
	eq(t, []string{f.runOf(pid).State, f.runOf(pid).Why}, []string{"failed", "lead: no space"})
}

// ---- Plans ----

func plansFx(t *testing.T) (*fx, string, string) {
	f := newFx(t)
	pid := f.create("lead", "follow")
	f.join(pid)
	return f, pid, f.runOf(pid).ID
}

// send: d "" is the right digest.
func (f *fx) send(code int, runID string, text any, d, m string) string {
	f.t.Helper()
	if d == "" {
		s, _ := text.(string)
		d = Digest("plan", runID, m, "", s)
	}
	return f.refused(code, func(s *Setup) any { return s.SubmitPlan(m, runID, tBoot[m], text, d) })
}

func TestInvalidPlansAreRefused(t *testing.T) {
	f, pid, run := plansFx(t)
	tooMany := []any{}
	for range MaxSteps + 1 {
		tooMany = append(tooMany, step())
	}
	for _, text := range []any{"", "[]", "{", `{"steps": 1, "claude_says": ""}`, `{"steps": [], "claude_says": "", "more": 1}`,
		`{"steps": [], "steps": [], "claude_says": ""}`, textOf(map[string]any{"steps": []any{}}), planOf(nil, 1),
		planOf(nil, strings.Repeat("x", MaxClaudeSays+1)), planOf([]any{map[string]any{}}, ""),
		planOf([]any{with(step(), "extra", 1)}, ""), planOf([]any{with(step(), "step", "Bash")}, ""),
		planOf([]any{with(step(), "input", "ls")}, ""), planOf([]any{with(step(), "input", map[string]any{"path": 1})}, ""),
		planOf([]any{with(step(), "asks_again", false)}, ""), planOf([]any{action("true")}, ""), planOf(tooMany, ""),
		nil, strings.Repeat("[", 100000)} {
		f.send(400, run, text, "", "lead")
	}
	f.send(413, run, planOf([]any{stepOf("~/.config/offload/hosts", strings.Repeat("x", MaxPlan))}, ""), "", "lead")
	f.plan(pid, "lead", []any{with(step(), "asks_again", true, "after_both_macs_are_set_up", true)})
}

func TestTheFollowerMaySendFactsAndTheLeaderGetsItsPlan(t *testing.T) {
	f, pid, run := plansFx(t)
	facts := map[string]any{"chip": "arm64", "macos": "26.5", "tools": map[string]any{"node": "22.23.3"}}
	eq(t, val(f.mustTask("lead", tBoot["lead"]).FollowerPlan), nil)
	f.send(400, run, textOf(map[string]any{"steps": []any{}, "claude_says": "", "facts": facts}), "", "lead") // only a follower's
	for _, bad := range []any{[]any{}, "x", map[string]any{"x": strings.Repeat("y", MaxFacts)}} {
		f.send(400, run, textOf(map[string]any{"steps": []any{}, "claude_says": "", "facts": bad}), "", "follow")
	}
	text := textOf(map[string]any{"steps": []any{step()}, "claude_says": "", "facts": facts})
	f.do(func(s *Setup) any {
		return s.SubmitPlan("follow", run, tBoot["follow"], text, Digest("plan", run, "follow", "", text))
	})
	eq(t, val(f.mustTask("lead", tBoot["lead"]).FollowerPlan), text)
	eq(t, val(f.mustTask("follow", tBoot["follow"]).FollowerPlan), nil, "only the leader gets it")
	f.plan(pid, "lead", nil)
	eq(t, f.runOf(pid).State, "planned")
	eq(t, val(f.mustTask("lead", tBoot["lead"]).FollowerPlan), nil, "only while looking")
}

func TestSecretsAreRefusedEvenWhenEscaped(t *testing.T) {
	f, _, run := plansFx(t)
	secret := "-----BEGIN " + "OPENSSH PRIVATE KEY-----"
	token := "gh" + "p_" + strings.Repeat("a1", 18)
	escaped := strings.ReplaceAll(planOf([]any{stepOf("~/.config/offload/hosts", "x")}, "Claude's notes"), `"x"`,
		`"`+strings.Replace(token, "p_", `p\u005f`, 1)+`"`)
	for _, text := range []string{planOf([]any{stepOf("~/.config/offload/hosts", "echo "+secret)}, "Claude's notes"),
		planOf([]any{stepOf("~/.config/offload/hosts", token)}, "Claude's notes"), planOf(nil, token), escaped} {
		if strings.Contains(f.send(422, run, text, "", "lead"), token) {
			t.Fatal("the refusal shows the secret")
		}
	}
}

func TestTheDigestCoversTheTextMacAndRun(t *testing.T) {
	f, _, run := plansFx(t)
	text := planOf([]any{step()}, "Claude's notes")
	for _, d := range []string{strings.Repeat("0", 64), Digest("plan", run, "follow", "", text),
		Digest("plan", strings.Repeat("0", 16), "lead", "", text), Digest("action", run, "lead", "", text),
		Digest("plan", run, "lead", "", text+" ")} {
		f.send(400, run, text, d, "lead")
	}
	if Digest("a", "bc", "", "", "") == Digest("ab", "c", "", "", "") {
		t.Fatal("parts can shift into each other")
	}
}

func TestAMacSendsOnePlanPerRun(t *testing.T) {
	f, pid, run := plansFx(t)
	first := f.plan(pid, "lead", nil)
	f.plan(pid, "follow", nil)
	decide := func(seen, approve any, user string) func(*Setup) any {
		return func(s *Setup) any { return s.DecidePlan(pid, run, "lead", seen, approve, user) }
	}
	// A different plan is refused, before and after approval, so the admin approves what they read.
	f.send(409, run, planOf([]any{stepOf("~/.config/offload/hosts", "other")}, "Claude's notes"), "", "lead")
	f.refused(409, decide(strings.Repeat("0", 64), true, "admin"))
	f.refused(400, decide(first, "yes", "admin"))
	f.do(decide(first, true, "admin"))
	f.refused(409, decide(first, true, "admin2"))
	eq(t, f.plan(pid, "lead", nil), first) // sending the same one again is fine
	f.send(409, run, planOf([]any{stepOf("~/.config/offload/hosts", "third")}, "Claude's notes"), "", "lead")
	n := 0
	for _, e := range f.log {
		if e["what"] == "plan-sent" && e["machine"] == "lead" {
			n++
		}
	}
	eq(t, n, 1)
}

func TestDenyingAPlanEndsTheRun(t *testing.T) {
	f, pid, run := plansFx(t)
	d := f.plan(pid, "lead", nil)
	f.plan(pid, "follow", nil)
	f.do(func(s *Setup) any { return s.DecidePlan(pid, run, "lead", d, false, "admin") })
	eq(t, f.runOf(pid).State, "cancelled")
}

// ---- Approvals ----

func approvalsFx(t *testing.T) (*fx, string, string) {
	f := newFx(t)
	pid := f.toSettingUp()
	return f, pid, f.runOf(pid).ID
}

func TestAnApprovalWorksOnce(t *testing.T) {
	f, pid, run := approvalsFx(t)
	d := f.ask(pid, "lead", tRID, "action", nil)
	eq(t, f.take(pid, d, "lead", tRID), "pending")
	f.decide(pid, d, true, tRID)
	var got []string
	for range 3 {
		got = append(got, f.take(pid, d, "lead", tRID))
	}
	eq(t, got, []string{"approved", "used", "used"})
	f.refused(409, func(s *Setup) any { return s.Decide(pid, run, tRID, d, true, "admin") })
	f.ask(pid, "lead", tRID, "action", nil) // asking again doesn't renew it
	eq(t, f.take(pid, d, "lead", tRID), "used")
}

func TestDeniedAndExpiredStayThatWay(t *testing.T) {
	f, pid, run := approvalsFx(t)
	d := f.ask(pid, "lead", tRID, "action", nil)
	f.decide(pid, d, false, tRID)
	eq(t, f.take(pid, d, "lead", tRID), "denied")
	for _, c := range []struct {
		rid          string
		approveFirst bool
	}{{strings.Repeat("2", 16), false}, {strings.Repeat("3", 16), true}} {
		d := f.ask(pid, "lead", c.rid, "action", nil)
		if c.approveFirst {
			f.decide(pid, d, true, c.rid)
		}
		f.now += Expires
		f.refused(409, func(s *Setup) any { return s.Decide(pid, run, c.rid, d, true, "admin") })
		eq(t, f.take(pid, d, "lead", c.rid), "expired")
	}
}

func TestJustBeforeItExpiresIsFine(t *testing.T) {
	f, pid, _ := approvalsFx(t)
	d := f.ask(pid, "lead", tRID, "action", nil)
	f.now += Expires - 1
	f.decide(pid, d, true, tRID)
	eq(t, f.take(pid, d, "lead", tRID), "approved")
}

func TestADecisionIsForExactlyWhatWasSeen(t *testing.T) {
	f, pid, run := approvalsFx(t)
	d := f.ask(pid, "lead", tRID, "action", nil)
	upper := strings.ToUpper(d)
	if upper == d {
		upper = "x"
	}
	decide := func(runID, rid, seen, approve any) func(*Setup) any {
		return func(s *Setup) any { return s.Decide(pid, runID, rid, seen, approve, "admin") }
	}
	for _, seen := range []any{strings.Repeat("0", 64), nil, d[:len(d)-1], upper} {
		f.refused(409, decide(run, tRID, seen, true))
	}
	for _, bad := range []any{nil, 1, "true"} {
		f.refused(400, decide(run, tRID, d, bad))
	}
	f.refused(409, decide(strings.Repeat("0", 16), tRID, d, true))
	f.refused(409, decide(run, strings.Repeat("9", 16), d, true))
	text := textOf(action("something else"))
	f.refused(409, func(s *Setup) any {
		return s.Request("lead", run, tBoot["lead"], tRID, "action", text, Digest("action", run, "lead", tRID, text))
	})
}

func TestOneMacCannotUseAnothers(t *testing.T) {
	f, pid, run := approvalsFx(t)
	d := f.ask(pid, "lead", tRID, "action", nil)
	f.decide(pid, d, true, tRID)
	f.refused(404, func(s *Setup) any { return s.Take("follow", run, tBoot["follow"], tRID, d) })
	f.refused(404, func(s *Setup) any { return s.Take("other", run, tBoot["other"], tRID, d) })
	f.refused(404, func(s *Setup) any { return s.Report("other", run, tBoot["other"], "failed", "") })
	if f.task("other", tBoot["other"]) != nil {
		t.Fatal("a Mac outside the run got a task")
	}
	eq(t, f.take(pid, d, "lead", tRID), "approved")
}

func TestLimits(t *testing.T) {
	f, pid, run := approvalsFx(t)
	request := func(rid, kind any, text, d string) func(*Setup) any {
		return func(s *Setup) any { return s.Request("lead", run, tBoot["lead"], rid, kind, text, d) }
	}
	text := textOf(action(strings.Repeat("x", MaxAction)))
	f.refused(413, request(tRID, "action", text, Digest("action", run, "lead", tRID, text)))
	for n := range MaxPending {
		f.ask(pid, "lead", fmt.Sprintf("%016x", n), "action", nil)
	}
	text = textOf(action("true"))
	f.refused(429, request(tRID, "action", text, Digest("action", run, "lead", tRID, text)))
	f.ask(pid, "follow", strings.Repeat("f", 16), "action", nil)
	for _, rid := range []any{"", "../x", strings.Repeat("1", 15), 1, nil} {
		f.refused(400, request(rid, "action", text, strings.Repeat("0", 64)))
	}
	f.refused(400, request(tRID, "shell", text, strings.Repeat("0", 64)))
}

func TestARunsRequestsHaveASizeBudget(t *testing.T) {
	f, pid, run := approvalsFx(t)
	big := action(strings.Repeat("x", MaxAction-200))
	fits := MaxRequestText / utf8.RuneCountInString(textOf(big))
	for n := range fits { // each is decided, so the limit on waiting requests isn't what stops it
		rid := fmt.Sprintf("%016x", n)
		f.decide(pid, f.ask(pid, "lead", rid, "action", big), false, rid)
	}
	text, rid := textOf(big), strings.Repeat("f", 16)
	f.refused(429, func(s *Setup) any {
		return s.Request("lead", run, tBoot["lead"], rid, "action", text, Digest("action", run, "lead", rid, text))
	})
}

func TestNotesAreShortAndHoldNoSecrets(t *testing.T) {
	f, pid, run := approvalsFx(t)
	f.report(pid, "lead", "note", strings.Repeat("x", 5000))
	eq(t, utf8.RuneCountInString(f.runOf(pid).Macs["lead"].Note), MaxNote)
	f.refused(422, func(s *Setup) any {
		return s.Report("lead", run, tBoot["lead"], "result", "gh"+"p_"+strings.Repeat("a1", 18))
	})
}

// ---- Access ----

func (f *fx) wantsText(code int, pid, text, m string) string {
	f.t.Helper()
	run := f.runOf(pid).ID
	return f.refused(code, func(s *Setup) any {
		return s.Request(m, run, tBoot[m], tRID, "relay-access", text, Digest("relay-access", run, m, tRID, text))
	})
}

func (f *fx) wants(code int, pid string, value any, m string) string {
	f.t.Helper()
	return f.wantsText(code, pid, textOf(value), m)
}

func TestOnlyTheLeadersBareKeyToItsFollowersPort(t *testing.T) {
	f := newFx(t)
	pid := f.toSettingUp()
	for _, port := range []int{2223, 2225, 22, 0, -1, 5903} {
		f.wants(403, pid, map[string]any{"key": tKey, "port": port}, "lead")
	}
	for _, port := range []any{"2224", true, nil, []any{2224}, []any{2224, 2225}} {
		f.wants(403, pid, map[string]any{"key": tKey, "port": port}, "lead")
	}
	// Python's 2224.0: JSON text with a fraction, which Python reads as a float, not an int.
	f.wantsText(403, pid, `{"key": "`+tKey+`", "port": 2224.0}`, "lead")
	for _, key := range []any{"", nil, tKey + " comment", "restrict " + tKey, `command="sh" ` + tKey, tKey + "\n" + tKey2,
		tKey + "\n", tKey[:len(tKey)-1], strings.Replace(tKey, "ed25519", "rsa", 1), "ssh-rsa AAAA"} {
		f.wants(400, pid, map[string]any{"key": key, "port": 2224}, "lead")
	}
	f.wants(400, pid, map[string]any{"key": tKey, "port": 2224, "ports": []any{2225}}, "lead")
	f.wants(400, pid, map[string]any{"key": tKey}, "lead")
	f.wants(403, pid, map[string]any{"key": tKey, "port": 2224}, "follow")
	eqOpens(t, f.access(), nil)
}

func TestItOpensOnlyWhenApprovedAndClosesWhenTheRunEnds(t *testing.T) {
	f := newFx(t)
	pid := f.toSettingUp()
	d := f.ask(pid, "lead", tRID, "relay-access", map[string]any{"key": tKey, "port": 2224})
	eqOpens(t, f.access(), nil)
	f.decide(pid, d, false, tRID)
	eqOpens(t, f.access(), nil)
	f.openAccess(pid)
	eqOpens(t, f.access(), []Open{{tKey, 2224, pid}})
	f.report(pid, "follow", "failed", "")
	eqOpens(t, f.access(), nil)
}

func TestItIsCheckedAgainWhenApprovedAndWhenUsed(t *testing.T) {
	f := newFx(t)
	pid := f.toSettingUp()
	d := f.ask(pid, "lead", tRID, "relay-access", map[string]any{"key": tKey, "port": 2224})
	run := f.runOf(pid).ID
	f.ports["follow"] = 2230
	f.refused(403, func(s *Setup) any { return s.Decide(pid, run, tRID, d, true, "admin") })
	f.ports["follow"] = 2224
	f.decide(pid, d, true, tRID)
	f.ports["follow"] = 2230
	eqOpens(t, f.access(), nil)
	f.ports["follow"] = 0 // Python's None: no SSH port
	eqOpens(t, f.access(), nil)
	f.ports["follow"] = 2224
	f.state.Pairs[pid].Access.Key = `command="sh" ` + tKey
	eqOpens(t, f.access(), nil)
}

func TestTwoPairsCannotShareAKey(t *testing.T) {
	f := newFx(t)
	first := f.toSettingUp()
	f.openAccess(first)
	pid := f.create("other", "third")
	f.join(pid)
	for _, m := range []string{"other", "third"} {
		f.plan(pid, m, nil)
	}
	f.decidePlans(pid, "other", "third")
	f.wants(409, pid, map[string]any{"key": tKey, "port": 2226}, "other")
	f.state.Pairs[pid].Access = &Access{Key: tKey, Port: 2226}
	eqOpens(t, f.access(), []Open{{tKey, 2224, first}})
}

func TestRemovingAPairClosesItAtOnceAndCleanupCannotOpenIt(t *testing.T) {
	f := newFx(t)
	pid := f.toReady()
	eq(t, len(f.access()), 1)
	f.do(removeFn(pid))
	eqOpens(t, f.access(), nil)
	eq(t, f.runOf(pid).Kind, "remove")
	f.refused(409, removeFn(pid))
	f.join(pid)
	for _, m := range []string{"lead", "follow"} {
		f.plan(pid, m, nil)
	}
	f.decidePlans(pid, "lead", "follow")
	f.wants(403, pid, map[string]any{"key": tKey, "port": 2224}, "lead")
	f.reportAll(pid, "lead", "follow")
	eq(t, f.runOf(pid).State, "ready")
	eqOpens(t, f.access(), nil)
}

func TestOnlyARemovedPairThatHasStoppedIsDeleted(t *testing.T) {
	f := newFx(t)
	deleteFn := func(pid string) func(*Setup) any {
		return func(st *Setup) any { return st.Delete(pid, "admin") }
	}
	pid := f.toReady()
	f.refused(409, deleteFn(pid))
	eq(t, len(f.access()), 1)
	f.do(removeFn(pid))
	f.refused(409, deleteFn(pid)) // its cleanup is going
	f.cancel(pid)
	f.do(deleteFn(pid))
	if f.state.Pairs[pid] != nil {
		t.Fatal("it's still listed")
	}
	f.refused(404, deleteFn(pid))
	if f.task("lead", tBoot["lead"]) != nil {
		t.Fatal("its leader still has work from it")
	}
	f.create("lead", "follow") // the two can be linked again
}

func TestARemovalIsToldTheKeyItMustTakeOut(t *testing.T) {
	f := newFx(t)
	pid := f.toReady()
	f.do(removeFn(pid))
	eqOpens(t, f.access(), nil)
	for _, m := range []string{"lead", "follow"} {
		eq(t, val(f.mustTask(m, tBoot[m]).PairKey), tKey)
	}
}

func TestASetupThatFailedAfterItsKeyWasApprovedStillRemovesIt(t *testing.T) {
	f := newFx(t)
	pid := f.toSettingUp()
	f.openAccess(pid) // the follower may have added the key by now
	f.report(pid, "lead", "failed", "a check failed")
	eq(t, f.runOf(pid).State, "failed")
	eqOpens(t, f.access(), nil)
	f.do(removeFn(pid))
	eq(t, val(f.mustTask("follow", tBoot["follow"]).PairKey), tKey)
	f.cancel(pid)
	other := f.create("lead", "follow") // a new pair never gets an old key
	eq(t, val(f.mustTask("lead", tBoot["lead"]).PairKey), nil)
	eq(t, f.runOf(other).Kind, "setup")
}

func TestAMacIsNeverInTwoRuns(t *testing.T) {
	f := newFx(t)
	first := f.toReady()
	f.do(removeFn(first))
	f.refused(409, createFn("lead", "other", []any{"projects"}, false, "a", false))
	f.cancel(first) // frees the Macs, such as when one is offline
	second := f.create("lead", "other")
	f.refused(409, retryFn(first, false))
	eq(t, f.mustTask("lead", tBoot["lead"]).Run, f.runOf(second).ID)
	if f.task("follow", tBoot["follow"]) != nil {
		t.Fatal("follow got a task")
	}
	n := 0
	for _, p := range f.state.Pairs {
		if _, in := p.Run.Macs["lead"]; in && isActive(p.Run.State) {
			n++
		}
	}
	eq(t, n, 1)
}

func TestAutomaticUpdatesAreOneSettingForALeader(t *testing.T) {
	set := func(pid string, on bool) func(*Setup) any {
		return func(s *Setup) any { return s.SetAutoUpdate(pid, "admin", on) }
	}
	f := newFx(t)
	first := f.toReady()
	second := f.create("lead", "other")
	f.cancel(second)
	f.do(set(second, false)) // set on one pair, off for both
	eq(t, []any{f.state.AutoOn("lead"), f.candidates(), f.autoStart(first, "1/1")}, []any{false, []string{}, false})
	eq(t, f.state.AutoOn("other"), true) // another Mac's is its own
	f.do(set(first, true))
	eq(t, []any{f.state.AutoOn("lead"), f.candidates()}, []any{true, []string{first}})

	// From when each pair had its own: one that was off holds the leader's, and still does once that pair ends.
	for _, gone := range []bool{false, true} {
		f := newFx(t)
		first := f.toReady()
		second := f.create("lead", "other")
		f.pair(second).AutoUpdate = &AutoUpdate{By: "admin", At: 5}
		f.pair(first).AutoUpdate = &AutoUpdate{On: true, Tried: "1/1"}
		eq(t, f.state.AutoOn("lead"), false)
		if gone {
			f.do(goneFn("other"))
		} else {
			f.do(removeFn(second))
		}
		eq(t, f.state.AutoOn("lead"), false)
		eq(t, *f.pair(first).AutoUpdate, AutoUpdate{By: "admin", At: 5, Tried: "1/1"})
	}

	// A new pair of a leader whose updates are off is held too, even once the older pair is removed.
	f = newFx(t)
	first = f.toReady()
	f.do(set(first, false))
	second = f.create("lead", "other")
	f.do(removeFn(first))
	eq(t, []any{f.state.AutoOn("lead"), f.pair(second).AutoUpdate.On}, []any{false, false})
}

func TestARemovedPairCannotBeRetriedOnceAMacIsGone(t *testing.T) {
	f := newFx(t)
	pid := f.toReady()
	f.do(removeFn(pid))
	f.do(goneFn("follow"))
	f.refused(409, retryFn(pid, false))
	f.create("lead", "other")
}

func TestAMacLeavingFleetEndsItsPair(t *testing.T) {
	f := newFx(t)
	pid := f.toSettingUp()
	f.openAccess(pid)
	eq(t, len(f.do(goneFn("other")).([]string)), 0)
	eq(t, f.do(goneFn("follow")), []string{pid})
	eqOpens(t, f.access(), nil)
	eq(t, f.runOf(pid).State, "failed")
	eq(t, len(f.do(goneFn("follow")).([]string)), 0)
	f.refused(409, retryFn(pid, false))
	f.create("lead", "follow")
}

func TestAReplacedOrRevokedMacClosesAndEndsItsPairEvenIfMissed(t *testing.T) {
	f := newFx(t)
	pid := f.toSettingUp()
	f.openAccess(pid)
	eq(t, len(f.access()), 1)
	replaced := map[string]string{}
	revoked := map[string]string{}
	for k, v := range testTunnels {
		replaced[k], revoked[k] = v, v
	}
	replaced["follow"] = "ssh-ed25519 Tnew"
	delete(revoked, "lead")
	sshPort := func(m string) int { return f.ports[m] }
	eqOpens(t, Opens(f.state, sshPort, tunnelOf(replaced)), nil) // closed before anything is saved
	f.do(func(s *Setup) any { return s.Reconcile(tunnelOf(testTunnels)) })
	eq(t, f.runOf(pid).State, "setting-up") // nothing changed: nothing ends
	f.do(func(s *Setup) any { return s.Reconcile(tunnelOf(replaced)) })
	eqOpens(t, f.access(), nil)
	eq(t, f.runOf(pid).State, "failed")
	eq(t, f.pair(pid).Gone, true)
	other := f.create("other", "third")
	f.do(func(s *Setup) any { return s.Reconcile(tunnelOf(revoked)) })
	eq(t, f.pair(other).Gone, false) // other pairs carry on
}

// ---- OneLeaderManyFollowers ----

func (f *fx) ready(leader, follower string) string {
	f.t.Helper()
	pid := f.create(leader, follower)
	f.join(pid)
	for _, m := range []string{leader, follower} {
		f.plan(pid, m, nil)
	}
	f.decidePlans(pid, leader, follower)
	key := tKey2
	if follower == "follow" {
		key = tKey
	}
	rid := strings.Repeat("e", 16)
	d := f.ask(pid, leader, rid, "relay-access", map[string]any{"key": key, "port": testPorts[follower]})
	f.decide(pid, d, true, rid)
	eq(f.t, f.take(pid, d, leader, rid), "approved")
	f.reportAll(pid, leader, follower)
	eq(f.t, f.runOf(pid).State, "ready")
	return pid
}

func TestALeaderGetsASecondFollowerWithItsOwnKey(t *testing.T) {
	f := newFx(t)
	a := f.ready("lead", "follow")
	b := f.ready("lead", "other")
	got := f.access()
	sort.Slice(got, func(i, j int) bool { return got[i].Key < got[j].Key })
	eqOpens(t, got, []Open{{tKey, 2224, a}, {tKey2, 2225, b}})
}

func TestOneKeyCannotOpenTwoFollowers(t *testing.T) {
	f := newFx(t)
	f.ready("lead", "follow")
	pid := f.create("lead", "other")
	f.join(pid)
	for _, m := range []string{"lead", "other"} {
		f.plan(pid, m, nil)
	}
	f.decidePlans(pid, "lead", "other")
	run, text := f.runOf(pid).ID, textOf(map[string]any{"key": tKey, "port": 2225})
	d := Digest("relay-access", run, "lead", tRID, text)
	f.refused(409, func(s *Setup) any { return s.Request("lead", run, tBoot["lead"], tRID, "relay-access", text, d) })
}

// readyWith is ready with a key of the pair's own, for a follower with several leaders.
func (f *fx) readyWith(leader, follower, key string) string {
	f.t.Helper()
	pid := f.create(leader, follower)
	f.join(pid)
	for _, m := range []string{leader, follower} {
		f.plan(pid, m, nil)
	}
	f.decidePlans(pid, leader, follower)
	rid := strings.Repeat("e", 16)
	d := f.ask(pid, leader, rid, "relay-access", map[string]any{"key": key, "port": testPorts[follower]})
	f.decide(pid, d, true, rid)
	f.take(pid, d, leader, rid)
	f.reportAll(pid, leader, follower)
	eq(f.t, f.runOf(pid).State, "ready")
	return pid
}

func primaryFn(pid string, machines map[string]Machine) func(*Setup) any {
	return func(s *Setup) any { return s.MakePrimary(machines, pid, "admin") }
}

func TestAMacNeverBothLeadsAndFollowsNorIsPairedTwice(t *testing.T) {
	f := newFx(t)
	f.ready("lead", "follow")
	v := []any{"projects"}
	contains(t, f.refused(409, createFn("lead", "follow", v, false, "a", false)), "already follows lead")
	contains(t, f.refused(409, createFn("other", "lead", v, false, "a", false)), "can't follow")
	contains(t, f.refused(409, createFn("follow", "other", v, false, "a", false)), "can't lead")
}

func TestAFollowerServesSeveralLeadersEachWithItsOwnKey(t *testing.T) {
	f := newFx(t)
	a := f.readyWith("lead", "follow", tKey)
	b := f.readyWith("other", "follow", tKey2)
	eq(t, f.pair(a).Shared, false)
	eq(t, f.pair(b).Shared, true)
	both := []Open{{tKey, 2224, a}, {tKey2, 2224, b}}
	eqOpens(t, f.access(), both)
	// One leader's update leaves the other's access open, and the follower is in one run at a time.
	f.do(updateFn(a, nil))
	eqOpens(t, f.access(), both)
	contains(t, f.refused(409, updateFn(b, nil)), "still going")
	f.cancel(a)
	f.do(removeFn(a))
	eqOpens(t, f.access(), both[1:])
	eq(t, f.pair(b).Shared, true) // nobody is promoted by itself
}

func TestRemovingASharedLeaderLeavesThePrimaryOpen(t *testing.T) {
	f := newFx(t)
	a := f.readyWith("lead", "follow", tKey)
	b := f.readyWith("other", "follow", tKey2)
	f.do(removeFn(b))
	eqOpens(t, f.access(), []Open{{tKey, 2224, a}})
}

func TestSharingAFollowerNeedsEveryMacUpToDate(t *testing.T) {
	for _, old := range []string{"lead", "other", "follow"} {
		f := newFx(t)
		f.readyWith("lead", "follow", tKey)
		ms := testMachines()
		ms[old] = Machine{Mode: "native", TunnelKey: testTunnels[old]}
		create := func(s *Setup) any { return s.Create(ms, "other", "follow", []any{"projects"}, false, "a", false) }
		contains(t, f.refused(409, create), old+" must be online with the latest Fleet")
		f2 := newFx(t)
		f2.readyWith("lead", "follow", tKey)
		b := f2.readyWith("other", "follow", tKey2)
		contains(t, f2.refused(409, primaryFn(b, ms)), old+" must be online")
	}
	// A first leader needs none of that.
	f := newFx(t)
	ms := map[string]Machine{"lead": {Mode: "native"}, "follow": {Mode: "native"}}
	f.do(func(s *Setup) any { return s.Create(ms, "lead", "follow", []any{"projects"}, false, "a", false) })
}

func TestASetupTellsBothMacsWhoIsPrimary(t *testing.T) {
	f := newFx(t)
	a := f.create("lead", "follow")
	eq(t, val(f.mustTask("follow", tBoot["follow"]).Primary), "lead")
	f.cancel(a)
	f.create("other", "follow")
	eq(t, val(f.mustTask("follow", tBoot["follow"]).Primary), "lead")

	f = newFx(t) // the primary is gone: nobody is
	a = f.readyWith("lead", "follow", tKey)
	b := f.readyWith("other", "follow", tKey2)
	f.do(removeFn(a))
	f.cancel(a)
	f.create("third", "follow")
	eq(t, val(f.mustTask("follow", tBoot["follow"]).Primary), "")
	eq(t, f.pair(b).Shared, true)
}

func TestMakePrimaryChangesOnlyOnceItIsReady(t *testing.T) {
	f := newFx(t)
	a := f.readyWith("lead", "follow", tKey)
	contains(t, f.refused(409, primaryFn(a, testMachines())), "only leader")
	b := f.readyWith("other", "follow", tKey2)
	f.do(updateFn(a, nil))
	if f.mustTask("follow", tBoot["follow"]).Primary != nil {
		t.Fatal("an ordinary update says who is primary")
	}
	f.cancel(a)

	f.do(primaryFn(b, testMachines()))
	eq(t, val(f.mustTask("follow", tBoot["follow"]).Primary), "other")
	f.report(b, "follow", "failed", "no")
	eq(t, []bool{f.pair(a).Shared, f.pair(b).Shared}, []bool{false, true})
	f.do(retryFn(b, false)) // still the same change
	f.join(b)
	for _, m := range []string{"other", "follow"} {
		eq(t, val(f.mustTask(m, tBoot[m]).Primary), "other")
		f.plan(b, m, []any{map[string]any{"step": "set_primary", "input": map[string]any{"primary": "other"}, "why": "w"}})
	}
	eq(t, f.runOf(b).State, "planned") // a person approves it, never the relay
	f.decidePlans(b, "other", "follow")
	eq(t, []bool{f.pair(a).Shared, f.pair(b).Shared}, []bool{false, true})
	f.reportAll(b, "other", "follow")
	eq(t, []bool{f.pair(a).Shared, f.pair(b).Shared}, []bool{true, false})
	eqOpens(t, f.access(), []Open{{tKey, 2224, a}, {tKey2, 2224, b}})
	f.do(updateFn(b, nil)) // an update after it changes nobody
	eq(t, f.runOf(b).Primary, false)
}

func TestRemovingOneFollowerLeavesTheOtherOpen(t *testing.T) {
	f := newFx(t)
	a := f.ready("lead", "follow")
	b := f.ready("lead", "other")
	f.do(removeFn(a))
	eqOpens(t, f.access(), []Open{{tKey2, 2225, b}})
	eq(t, val(f.mustTask("lead", tBoot["lead"]).PairKey), tKey)
	if f.task("other", tBoot["other"]) != nil {
		t.Fatal("other got a task")
	}
}

func TestARemovalWhileTheLeaderSetsUpAnotherClosesAccessAndWaitsForARetry(t *testing.T) {
	f := newFx(t)
	a := f.ready("lead", "follow")
	b := f.create("lead", "other")
	f.do(removeFn(a))
	eqOpens(t, f.access(), nil)
	eq(t, []string{f.runOf(a).Kind, f.runOf(a).State}, []string{"remove", "failed"})
	contains(t, f.runOf(a).Why, "still going")
	eq(t, f.mustTask("lead", tBoot["lead"]).Run, f.runOf(b).ID)
	contains(t, f.refused(409, retryFn(a, false)), "still going")
	f.cancel(b)
	f.do(retryFn(a, false))
	eq(t, f.mustTask("lead", tBoot["lead"]).Run, f.runOf(a).ID)
}

func TestTwoRunsForOneMacMakeItDoNothing(t *testing.T) {
	f := newFx(t)
	a := f.create("lead", "follow")
	b := f.create("other", "third")
	mac := *f.runOf(b).Macs["other"]
	mac.Role = "leader"
	f.state.Pairs[b].Run.Macs["lead"] = &mac
	if f.task("lead", tBoot["lead"]) != nil {
		t.Fatal("a Mac in two runs got a task")
	}
	eq(t, f.runOf(a).State, "waiting")
}

// ---- Notes ----

func TestALongNoteKeepsWhatFailedAndWhy(t *testing.T) {
	text := "step 7 (offload): it failed (1): " + strings.Repeat("node ready\n", 100) + "java 21 missing: the reason"
	got := Note(text)
	eq(t, utf8.RuneCountInString(got), MaxNote)
	if !strings.HasPrefix(got, "step 7 (offload): it failed (1): ") || !strings.HasSuffix(got, "java 21 missing: the reason") {
		t.Fatalf("lost its start or end: %q", got)
	}
	contains(t, got, " … ")
	eq(t, Note("short"), "short")
	eq(t, Note(nil), "")
}

// ---- Updates ----

func (f *fx) updateRun(pid string) string {
	f.t.Helper()
	f.do(updateFn(pid, nil))
	run := f.runOf(pid)
	eq(f.t, []any{run.Kind, run.State, val(run.Host)}, []any{"update", "waiting", Host{Key: tHost, Login: "me"}})
	f.join(pid)
	eq(f.t, f.runOf(pid).State, "looking") // the follower isn't asked for its host key again
	return run.ID
}

func TestOnlyAPairThatsSetUpAndIdleCanBeUpdated(t *testing.T) {
	f := newFx(t)
	other := f.create("lead", "other")
	f.refused(409, updateFn(other, nil)) // not set up
	f.cancel(other)
	f.refused(409, updateFn(other, nil))
	pid := f.toReady()
	f.updateRun(pid)
	f.refused(409, updateFn(pid, nil)) // one is going
	f.cancel(pid)
	f.do(removeFn(pid))
	f.refused(409, updateFn(pid, nil))
	f.refused(404, updateFn(strings.Repeat("f", 16), nil))
}

func TestAccessStaysOpenThroughAnUpdateAndAfterItFails(t *testing.T) {
	f := newFx(t)
	pid := f.toReady()
	eq(t, len(f.access()), 1)
	f.updateRun(pid)
	eq(t, len(f.access()), 1)
	f.report(pid, "lead", "failed", "offload setup failed")
	eq(t, f.runOf(pid).State, "failed")
	eq(t, len(f.access()), 1)
	if f.pair(pid).Access == nil {
		t.Fatal("the link lost its access")
	}
	f.do(retryFn(pid, false))
	eq(t, f.runOf(pid).Kind, "update")
	eq(t, len(f.access()), 1)
}

func TestAnUpdateGoesThroughPlansAndChecksToReady(t *testing.T) {
	f := newFx(t)
	pid := f.toReady()
	run := f.updateRun(pid)
	task := f.mustTask("lead", tBoot["lead"])
	eq(t, []any{task.Kind, val(task.PairKey), val(task.FollowerPlan)}, []any{"update", tKey, nil})
	for _, m := range []string{"lead", "follow"} {
		f.plan(pid, m, []any{})
	}
	f.decidePlans(pid, "lead", "follow")
	value, rid := textOf(map[string]any{"key": tKey, "port": 2224}), strings.Repeat("e", 16)
	f.refused(403, func(s *Setup) any {
		return s.Request("lead", run, tBoot["lead"], rid, "relay-access", value, Digest("relay-access", run, "lead", rid, value))
	})
	f.reportAll(pid, "lead", "follow")
	eq(t, f.runOf(pid).State, "ready")
	eq(t, len(f.access()), 1)
	if !anyEvent(f.log, func(e map[string]any) bool { return e["what"] == "update-started" }) {
		t.Fatal("no update-started event")
	}
}

// finishUpdate takes an update that has started through to ready, with both plans empty.
func (f *fx) finishUpdate(pid string) {
	f.t.Helper()
	f.join(pid)
	for _, m := range []string{"lead", "follow"} {
		f.plan(pid, m, []any{})
	}
	f.decidePlans(pid, "lead", "follow")
	f.reportAll(pid, "lead", "follow")
}

func pairForwards(p *Pair) []int {
	if p.Forwards == nil {
		return []int{}
	}
	return *p.Forwards
}

func runForwards(r *Run) []int {
	if r.Forwards == nil {
		return nil
	}
	return *r.Forwards
}

func TestAnUpdateSetsThePairsPortsOnceItIsReady(t *testing.T) {
	f := newFx(t)
	pid := f.toReady()
	eq(t, pairForwards(f.pair(pid)), []int{})
	f.do(updateFn(pid, ports(54329, 5432)))
	f.join(pid)
	for _, m := range []string{"lead", "follow"} {
		eq(t, f.mustTask(m, tBoot[m]).Forwards, []int{5432, 54329})
	}
	eq(t, pairForwards(f.pair(pid)), []int{}) // not until both Macs' checks pass
	// Updates.finish_update: the Macs have joined already.
	for _, m := range []string{"lead", "follow"} {
		f.plan(pid, m, []any{})
	}
	f.decidePlans(pid, "lead", "follow")
	f.reportAll(pid, "lead", "follow")
	eq(t, f.runOf(pid).State, "ready")
	eq(t, pairForwards(f.pair(pid)), []int{5432, 54329})
	if !anyEvent(f.log, func(e map[string]any) bool {
		return e["what"] == "update-started" && reflect.DeepEqual(e["forwards"], []int{5432, 54329})
	}) {
		t.Fatal("no update-started event with the ports")
	}
	// nil keeps them; [] takes them away.
	f.do(updateFn(pid, nil))
	eq(t, runForwards(f.runOf(pid)), []int{5432, 54329})
	f.cancel(pid)
	f.do(updateFn(pid, []any{}))
	eq(t, runForwards(f.runOf(pid)), []int{})
}

func TestAFailedUpdateKeepsTheOldPortsAndARetryAsksForTheNewOnesAgain(t *testing.T) {
	f := newFx(t)
	pid := f.toReady()
	f.do(updateFn(pid, ports(54329)))
	f.join(pid)
	f.report(pid, "follow", "failed", "the key line couldn't be changed")
	eq(t, pairForwards(f.pair(pid)), []int{})
	f.do(retryFn(pid, false))
	eq(t, f.runOf(pid).Kind, "update")
	eq(t, runForwards(f.runOf(pid)), []int{54329})
}

func TestOnlyPlainPortLists(t *testing.T) {
	f := newFx(t)
	pid := f.toReady()
	for _, bad := range []any{ports(22), ports(70000), []any{"54329"}, []any{true}, ports(54329, 54329),
		portRange(2000, 2009), 54329, "54329"} {
		f.refused(400, updateFn(pid, bad))
	}
}

// ---- AskedPorts ----

func keyStep(ports string) map[string]any {
	return map[string]any{"step": "update_pair_key", "input": map[string]any{"path": "~/.ssh/authorized_keys", "line": ports},
		"why": "x", "asks_again": true}
}

func (f *fx) allowed(pid string, only ...int) {
	f.t.Helper()
	f.do(func(s *Setup) any { return s.SetForwarding(pid, "admin", true, ports(only...)) })
}

func (f *fx) planSays(pid, m string, steps []any, says string) string {
	f.t.Helper()
	run, text := f.runOf(pid).ID, planOf(steps, says)
	return f.do(func(s *Setup) any { return s.SubmitPlan(m, run, tBoot[m], text, Digest("plan", run, m, "", text)) }).(string)
}

func (f *fx) askForward(m, follower string, port any) Answer {
	f.t.Helper()
	return f.do(func(s *Setup) any { return s.AskForward(m, follower, port) }).(Answer)
}

func (f *fx) forwardStatus(m, follower string, port any) Answer {
	f.t.Helper()
	return f.do(func(s *Setup) any { return s.ForwardStatus(m, follower, port) }).(Answer)
}

// finish takes a forward run through to ready, with no one approving anything. Steps nil are the defaults.
func (f *fx) finish(pid string, leadSteps, followSteps []any) string {
	f.t.Helper()
	run := f.runOf(pid).ID
	f.join(pid)
	if leadSteps == nil {
		leadSteps = []any{map[string]any{"step": "allow_forward", "input": map[string]any{"ports": "54329"}, "why": "x"}}
	}
	f.planSays(pid, "lead", leadSteps, "")
	if !isActive(f.runOf(pid).State) {
		return run
	}
	if followSteps == nil {
		followSteps = []any{keyStep("54329")}
	}
	f.planSays(pid, "follow", followSteps, "")
	if f.runOf(pid).State != "setting-up" {
		return run
	}
	value := textOf(map[string]any{"tool": "fleet:update_pair_key", "input": map[string]any{"line": "x"}, "cwd": "/Users/x", "reason": "x"})
	d := Digest("action", run, "follow", tRID, value)
	// The agent counts only an approval it takes, so asking answers "pending" (0.2.22's first live run).
	eq(f.t, f.do(func(s *Setup) any { return s.Request("follow", run, tBoot["follow"], tRID, "action", value, d) }), "pending")
	eq(f.t, f.take(pid, d, "follow", tRID), "approved")
	eq(f.t, f.take(pid, d, "follow", tRID), "used")
	f.reportAll(pid, "lead", "follow")
	return run
}

func TestRefusedWhileTheSwitchIsOffAndForPortsOutsideItsList(t *testing.T) {
	f := newFx(t)
	pid := f.toReady()
	eq(t, f.askForward("lead", "follow", 54329).State, "refused")
	f.allowed(pid, 5432)
	out := f.askForward("lead", "follow", 54329)
	eq(t, out, Answer{"refused", "the link allows the leader to open only 5432"})
	eq(t, f.runOf(pid).Kind, "setup")
	ask := func(m, follower string, port any) func(*Setup) any {
		return func(s *Setup) any { return s.AskForward(m, follower, port) }
	}
	f.refused(404, ask("follow", "lead", 5432)) // only the leader asks
	f.refused(404, ask("lead", "other", 5432))
	for _, bad := range []any{22, 70000, "5432", true} {
		f.refused(400, ask("lead", "follow", bad))
	}
}

func TestAPortOpensWithNoOneApprovingAndRecordsWhoAsked(t *testing.T) {
	f := newFx(t)
	pid := f.toReady()
	f.allowed(pid)
	eq(t, f.askForward("lead", "follow", 54329).State, "pending")
	run := f.runOf(pid)
	eq(t, []any{run.Kind, runForwards(run), val(run.Asked), val(run.By)}, []any{"forward", []int{54329}, 54329, "lead"})
	eq(t, f.askForward("lead", "follow", 54329).State, "pending") // asking again
	eq(t, f.forwardStatus("lead", "follow", 54329).State, "pending")
	eq(t, len(f.access()), 1)
	f.finish(pid, nil, nil)
	eq(t, f.runOf(pid).State, "ready")
	eq(t, pairForwards(f.pair(pid)), []int{54329})
	eq(t, val(f.pair(pid).ForwardOrigins["54329"]), Origin{By: "lead", At: f.now, Asked: true})
	eq(t, f.forwardStatus("lead", "follow", 54329).State, "allowed")
	eq(t, f.askForward("lead", "follow", 54329).State, "allowed")
	if !anyEvent(f.log, func(e map[string]any) bool {
		by, _ := e["by"].(string)
		return e["what"] == "plan-approved" && strings.HasPrefix(by, "relay")
	}) {
		t.Fatal("no plan approved by the relay")
	}
}

func TestAPlanThatDoesMoreFailsTheRunAndAccessStays(t *testing.T) {
	for i, c := range []struct{ lead, follow []any }{
		{[]any{step()}, nil},
		{nil, []any{keyStep("54329"), map[string]any{"step": "install_entry", "input": map[string]any{}, "why": "x"}}},
		{[]any{map[string]any{"step": "update_pair_key", "input": map[string]any{}, "why": "x"}}, nil},
	} {
		f := newFx(t)
		pid := f.toReady()
		f.allowed(pid)
		f.askForward("lead", "follow", 54329)
		f.finish(pid, c.lead, c.follow)
		eq(t, f.runOf(pid).State, "failed", "case", i)
		contains(t, f.runOf(pid).Why, "may only change the link's ports")
		eq(t, pairForwards(f.pair(pid)), []int{})
		eq(t, len(f.access()), 1)
		eq(t, f.forwardStatus("lead", "follow", 54329).State, "failed")
	}
}

func TestClaudesNotesOrAnotherActionFailItToo(t *testing.T) {
	f := newFx(t)
	pid := f.toReady()
	f.allowed(pid)
	f.askForward("lead", "follow", 54329)
	f.join(pid)
	f.planSays(pid, "lead", []any{}, "I also want to")
	eq(t, f.runOf(pid).State, "failed")
	f.askForward("lead", "follow", 54329)
	f.join(pid)
	f.planSays(pid, "lead", []any{}, "")
	f.planSays(pid, "follow", []any{keyStep("54329")}, "")
	eq(t, f.runOf(pid).State, "setting-up")
	f.ask(pid, "follow", tRID, "action", nil) // a Bash action
	eq(t, f.runOf(pid).State, "failed")
}

func TestBusyMacsThePortCapAndRetry(t *testing.T) {
	f := newFx(t)
	pid := f.toReady()
	f.allowed(pid)
	f.do(updateFn(pid, nil))
	eq(t, f.askForward("lead", "follow", 54329).State, "busy")
	f.cancel(pid)
	f.do(updateFn(pid, portRange(2000, 2008)))
	f.finishUpdate(pid)
	eq(t, f.askForward("lead", "follow", 54329).State, "refused")
	f.askForward("lead", "follow", 2001)
	eq(t, f.forwardStatus("lead", "follow", 2001).State, "allowed")
}

func TestAFailedAskIsAskedAgainByTheLeaderNotRetriedOnTheDashboard(t *testing.T) {
	f := newFx(t)
	pid := f.toReady()
	f.allowed(pid)
	f.askForward("lead", "follow", 54329)
	f.cancel(pid)
	f.refused(409, retryFn(pid, false))
	eq(t, f.askForward("lead", "follow", 54329).State, "pending")
}

func TestSwitchingOffTakesAwayOnlyTheAskedForPorts(t *testing.T) {
	f := newFx(t)
	pid := f.toReady()
	setFwd := func(on, only any) func(*Setup) any {
		return func(s *Setup) any { return s.SetForwarding(pid, "admin", on, only) }
	}
	f.do(updateFn(pid, ports(5432)))
	f.finishUpdate(pid)
	eq(t, f.pair(pid).ForwardOrigins["5432"].Asked, false)
	f.do(setFwd(false, []any{})) // nothing asked for: just recorded
	eq(t, f.runOf(pid).State, "ready")
	f.allowed(pid)
	f.askForward("lead", "follow", 54329)
	f.finish(pid, nil, nil)
	eq(t, pairForwards(f.pair(pid)), []int{5432, 54329})
	f.do(setFwd(false, []any{}))
	run := f.runOf(pid)
	eq(t, []any{run.Kind, runForwards(run), run.State}, []any{"update", []int{5432}, "waiting"})
	eq(t, f.pair(pid).AllowForwards.On, false)
	// Taking ports back waits for a run that's going; turning it on doesn't take anything back, so it may.
	eq(t, f.do(setFwd(true, []any{})).(*Pair).AllowForwards.On, true)
	f.do(setFwd(false, []any{})) // already being taken back: recorded only
	f.finishUpdate(pid)
	eq(t, pairForwards(f.pair(pid)), []int{5432})
	for _, bad := range []any{ports(22), []any{"1"}, portRange(2000, 2009)} {
		f.refused(400, setFwd(true, bad))
	}
	f.refused(400, setFwd("yes", []any{}))
}

// ---- StepNames ----

// TestEveryStepTheAgentCanPlanIsOneAPlanMayHave reads the Go agent's plans, as the Python test did: a name
// missing here refuses the whole plan (0.2.21's port changes).
func TestEveryStepTheAgentCanPlanIsOneAPlanMayHave(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join("..", "..", "offload", "*.go"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("no agent source: %v", err)
	}
	re := regexp.MustCompile(`Step\{Name: "([a-z_]+)"`)
	names := map[string]bool{}
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			names[m[1]] = true
		}
	}
	if !names["update_pair_key"] {
		t.Fatal("update_pair_key wasn't found")
	}
	var missing []string
	for n := range names {
		if !slices.Contains(Steps, n) {
			missing = append(missing, n)
		}
	}
	eq(t, len(missing), 0, "missing", missing)
	for n := range names {
		if _, err := Do(func() any { checkStep(map[string]any{"step": n, "input": map[string]any{}, "why": "x"}); return nil }); err != nil {
			t.Fatalf("%s: %v", n, err)
		}
	}
}

// ---- Updates the relay starts by itself ----

func autoStep(name string, input ...string) map[string]any {
	in := map[string]any{}
	for i := 0; i < len(input); i += 2 {
		in[input[i]] = input[i+1]
	}
	return map[string]any{"step": name, "input": in, "why": "because"}
}

// autoPlan sends m's plan as an update's is: Fleet's steps alone, with no notes from Claude.
func (f *fx) autoPlan(pid, m string, steps ...any) string {
	f.t.Helper()
	run, text := f.runOf(pid).ID, planOf(steps, "")
	d := Digest("plan", run, m, "", text)
	return f.do(func(s *Setup) any { return s.SubmitPlan(m, run, tBoot[m], text, d) }).(string)
}

func (f *fx) autoStart(pid, versions string) bool {
	f.t.Helper()
	return f.do(func(s *Setup) any { return s.AutoStart(pid, versions) }).(bool)
}

func (f *fx) candidates() []string {
	f.t.Helper()
	ids := []string{}
	for _, p := range f.do(func(s *Setup) any { return s.AutoCandidates() }).([]*Pair) {
		ids = append(ids, p.ID)
	}
	return ids
}

func TestTheRelayUpdatesAPairByItselfAndApprovesOnlyWhatAnUpdateNeeds(t *testing.T) {
	f := newFx(t)
	pid := f.toReady()
	eq(t, f.candidates(), []string{pid})
	eq(t, f.autoStart(pid, "0.2.31/0.2.31"), true)
	run := f.runOf(pid)
	eq(t, []any{run.Kind, run.Auto, val(run.By)}, []any{"update", true, AutoBy})
	f.join(pid)
	eq(t, f.mustTask("lead", tBoot["lead"]).Auto, true)
	eq(t, f.autoPlan(pid, "lead", autoStep("install_offload", "tree", "x", "replaces", "y"), autoStep("offload", "command", "offload setup")), "approved")
	eq(t, f.autoPlan(pid, "follow", autoStep("update_entry", "path", "~/offload/entry.py")), "approved")
	if !anyEvent(f.log, func(e map[string]any) bool { return e["what"] == "plan-approved" && e["by"] == AutoBy }) {
		t.Fatal("the log doesn't say the relay approved it")
	}
	// What its steps ask as they run is approved the same way, and nothing else is.
	rid := strings.Repeat("a", 16)
	d := f.ask(pid, "lead", rid, "action", with(action("x"), "tool", "fleet:install_offload"))
	eq(t, f.take(pid, d, "lead", rid), "approved")
	f.reportAll(pid, "lead", "follow")
	eq(t, f.runOf(pid).State, "ready")
	eq(t, len(f.access()), 1)
}

func TestTheRelayLeavesAnythingMoreThanAnUpdateToAPerson(t *testing.T) {
	for what, steps := range map[string][]any{
		"an offload Fleet didn't install": {autoStep("install_offload", "tree", "x", "not_fleets", "yes")},
		"offload's skill":                 {autoStep("install_offload", "tree", "x", "skill", "~/.claude/skills/offload")},
		"a step of another kind":          {autoStep("update_pair_key", "x", "y")},
	} {
		f := newFx(t)
		pid := f.toReady()
		f.autoStart(pid, "1/1")
		f.join(pid)
		eq(t, f.autoPlan(pid, "lead", steps...), "denied", what)
		run := f.runOf(pid)
		eq(t, run.State, "failed", what)
		contains(t, run.Why, "use Update offload")
		eq(t, len(f.access()), 1, what) // the pair still works
	}
	f := newFx(t)
	pid := f.toReady()
	f.autoStart(pid, "1/1")
	f.join(pid)
	f.autoPlan(pid, "lead")
	f.autoPlan(pid, "follow")
	rid := strings.Repeat("a", 16)
	run, text := f.runOf(pid).ID, textOf(action("rm -rf x"))
	got := f.do(func(s *Setup) any {
		return s.Request("lead", run, tBoot["lead"], rid, "action", text, Digest("action", run, "lead", rid, text))
	})
	eq(t, []any{got, f.runOf(pid).State}, []any{"denied", "failed"})
	// A person's update of the same pair is read and approved by a person, as before.
	f.do(updateFn(pid, nil))
	f.join(pid)
	eq(t, f.runOf(pid).Auto, false)
	eq(t, f.autoPlan(pid, "lead", autoStep("install_offload", "tree", "x", "not_fleets", "yes")), "pending")
}

func TestTheRelayTriesOnceForEachFleetVersionAndOnlyWhenThePairIsFree(t *testing.T) {
	f := newFx(t)
	pid := f.toReady()
	eq(t, f.autoStart(pid, ""), false) // a Mac's version isn't known
	eq(t, f.autoStart(pid, "1/1"), true)
	eq(t, f.candidates(), []string{}) // its run is going
	eq(t, f.autoStart(pid, "2/1"), false)
	f.join(pid)
	f.report(pid, "lead", "failed", "offload setup failed")
	eq(t, f.candidates(), []string{pid})
	eq(t, f.autoStart(pid, "1/1"), false) // it failed for these, so a person takes it from here
	eq(t, f.runOf(pid).State, "failed")
	eq(t, f.autoStart(pid, "2/1"), true) // a Mac's Fleet was updated
	f.cancel(pid)

	// Turned off, nothing starts; what was tried is kept for when it's turned on again.
	f.do(func(s *Setup) any { return s.SetAutoUpdate(pid, "admin", false) })
	eq(t, []any{f.state.AutoOn("lead"), f.candidates(), f.autoStart(pid, "3/1")}, []any{false, []string{}, false})
	f.refused(400, func(s *Setup) any { return s.SetAutoUpdate(pid, "admin", "yes") })
	f.do(func(s *Setup) any { return s.SetAutoUpdate(pid, "admin", true) })
	eq(t, []any{f.autoStart(pid, "2/1"), f.autoStart(pid, "3/1")}, []any{false, true})
	f.cancel(pid)

	// Not set up, or removed: never.
	other := f.create("lead", "other")
	eq(t, f.autoStart(other, "1/1"), false)
	f.do(removeFn(pid))
	eq(t, f.autoStart(pid, "9/9"), false)
	eq(t, f.autoStart(strings.Repeat("f", 16), "1/1"), false)
}

func TestASetupCanGoWithoutClaudesReview(t *testing.T) {
	f := newFx(t)
	pid := f.create("lead", "follow")
	choose := func(review any, can bool) func(*Setup) any {
		return func(s *Setup) any { s.ChooseReview(s.S.Pairs[pid], review, can); return nil }
	}
	for _, bad := range []any{nil, 1, "all", "../x", "0123456789abcdeF"} {
		f.refused(400, choose(bad, true))
	}
	f.refused(409, choose("0123456789abcdef", false)) // an account its leader doesn't have
	f.do(choose("0123456789abcdef", true))
	eq(t, f.mustTask("lead", tBoot["lead"]).Review, "0123456789abcdef")
	f.refused(409, choose(NoReview, false)) // an earlier Fleet would start Claude anyway
	f.do(choose(NoReview, true))
	eq(t, f.mustTask("lead", tBoot["lead"]).Review, NoReview)
	f.cancel(pid)
	f.do(retryFn(pid, false)) // not carried over
	eq(t, f.runOf(pid).Review, "")
	f.do(removeFn(pid))
	f.refused(409, choose(NoReview, true)) // a removal has no review to skip
}
