package offload

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeRelay struct {
	mu      sync.Mutex
	task    *Task
	err     error
	hang    bool
	reports []string
	fails   int // how many reports fail before one works
	refuse  bool
}

func (r *fakeRelay) set(run, state string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.err, r.task = nil, nil
	if run != "" {
		r.task = &Task{Run: run, State: state}
	}
}

func (r *fakeRelay) Task(ctx context.Context) (string, *Task, error) {
	r.mu.Lock()
	hang, task, err := r.hang, r.task, r.err
	r.mu.Unlock()
	if hang {
		<-ctx.Done()
		return "", nil, ctx.Err()
	}
	return "lead", task, err
}

func (r *fakeRelay) Report(_ context.Context, run, what, text string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.refuse {
		r.reports = append(r.reports, "refused")
		return &Refused{409, "no"}
	}
	if r.fails > 0 {
		r.fails--
		return errors.New("away")
	}
	r.reports = append(r.reports, strings.TrimSpace(run+" "+what+" "+text))
	return nil
}

func (r *fakeRelay) said() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.Join(r.reports, "; ")
}

type fakePhases struct {
	mu      sync.Mutex
	calls   []string
	running int
	most    int
	do      func(ctx context.Context, state string) error
}

func (p *fakePhases) phase(ctx context.Context, name string, t Task) error {
	p.mu.Lock()
	p.calls = append(p.calls, t.Run+" "+name)
	p.running++
	p.most = max(p.most, p.running)
	do := p.do
	p.mu.Unlock()
	defer func() { p.mu.Lock(); p.running--; p.mu.Unlock() }()
	if do != nil {
		return do(ctx, t.State)
	}
	return nil
}

func (p *fakePhases) Join(c context.Context, _ string, t Task) error  { return p.phase(c, "join", t) }
func (p *fakePhases) Look(c context.Context, _ string, t Task) error  { return p.phase(c, "look", t) }
func (p *fakePhases) SetUp(c context.Context, _ string, t Task) error { return p.phase(c, "setup", t) }
func (p *fakePhases) Check(c context.Context, _ string, t Task) error { return p.phase(c, "check", t) }

func (p *fakePhases) did() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return strings.Join(p.calls, "; ")
}

func (p *fakePhases) idle() bool { p.mu.Lock(); defer p.mu.Unlock(); return p.running == 0 }

func drive(t *testing.T, opts ...func(*Driver)) (*fakeRelay, *fakePhases, func()) {
	t.Helper()
	r, p := &fakeRelay{}, &fakePhases{}
	d := &Driver{Relay: r, Phases: p, Poll: 5 * time.Millisecond, Lost: 150 * time.Millisecond, Log: func(string, ...any) {}}
	for _, o := range opts {
		o(d)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan struct{})
	go func() { d.Run(ctx); close(ended) }()
	stop := func() {
		t.Helper()
		cancel()
		select {
		case <-ended:
		case <-time.After(5 * time.Second):
			t.Fatal("the driver didn't stop")
		}
	}
	t.Cleanup(stop)
	return r, p, stop
}

func until(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(2 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("never: %s", what)
}

func wait(ctx context.Context, _ string) error { <-ctx.Done(); return nil } // even if it says it worked

func TestEachPartOfARunIsDoneOnce(t *testing.T) {
	r, p, stop := drive(t)
	for _, s := range []string{"waiting", "looking", "planned", "setting-up", "checking", "ready", "something-new"} {
		r.set("a", s)
		time.Sleep(40 * time.Millisecond)
	}
	for _, s := range []string{"waiting", "looking", "setting-up", "checking"} { // the relay never goes back, but if it did
		r.set("a", s)
		time.Sleep(30 * time.Millisecond)
	}
	if got := p.did(); got != "a join; a look; a setup; a check" {
		t.Fatal(got)
	}
	if got := r.said(); got != "a set-up; a checked" {
		t.Fatal(got)
	}
	r.set("b", "looking")
	until(t, "a new run starts over", func() bool { return strings.HasSuffix(p.did(), "; b look") })
	stop()
	if p.most != 1 {
		t.Fatalf("%d things ran at once", p.most)
	}
}

func TestAFailureIsReportedAndNotTriedAgain(t *testing.T) {
	for name, do := range map[string]func(context.Context, string) error{
		"no space":             func(context.Context, string) error { return errors.New("no space") },
		"Fleet's agent failed": func(context.Context, string) error { panic("secret details") },
	} {
		r, p, stop := drive(t)
		p.do = do
		r.set("a", "setting-up")
		until(t, name, func() bool { return r.said() != "" })
		time.Sleep(50 * time.Millisecond)
		stop()
		if p.did() != "a setup" || r.said() != "a failed "+name {
			t.Fatalf("%q; %q", p.did(), r.said())
		}
	}
}

func TestWorkStopsWhenTheRunEndsChangesOrMovesOn(t *testing.T) {
	for name, next := range map[string][2]string{"ended": {"", ""}, "new run": {"b", "waiting"}, "moved on": {"a", "checking"}} {
		r, p, stop := drive(t)
		p.do = func(ctx context.Context, state string) error {
			if state == "setting-up" {
				return wait(ctx, state)
			}
			return nil
		}
		r.set("a", "setting-up")
		until(t, "it starts", func() bool { return p.did() == "a setup" })
		r.set(next[0], next[1])
		until(t, name+": it stops", p.idle)
		time.Sleep(30 * time.Millisecond)
		stop()
		if strings.Contains(r.said(), "set-up") {
			t.Fatalf("%s: stopped work was reported as done: %q", name, r.said())
		}
	}
}

func TestLosingTheRelayStopsWork(t *testing.T) {
	for name, lose := range map[string]func(*fakeRelay){"away": func(r *fakeRelay) { r.err = errors.New("away") }, "hanging": func(r *fakeRelay) { r.hang = true }} {
		r, p, stop := drive(t)
		p.do = wait
		r.set("a", "setting-up")
		until(t, "it starts", func() bool { return p.did() == "a setup" })
		begun := time.Now()
		r.mu.Lock()
		lose(r)
		r.mu.Unlock()
		until(t, name+": it stops", p.idle)
		if took := time.Since(begun); took < 100*time.Millisecond || took > 2*time.Second {
			t.Fatalf("%s: stopped after %s", name, took)
		}
		until(t, "it's reported", func() bool { return strings.HasPrefix(r.said(), "a failed") })
		r.mu.Lock()
		r.hang = false
		r.mu.Unlock()
		r.set("a", "setting-up")
		time.Sleep(50 * time.Millisecond)
		stop()
		if p.did() != "a setup" {
			t.Fatalf("%s: it started again: %q", name, p.did())
		}
	}
}

func TestAShortRelayProblemDoesNotStopWork(t *testing.T) {
	r, p, _ := drive(t)
	release := make(chan struct{})
	p.do = func(ctx context.Context, _ string) error {
		select {
		case <-release:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	r.set("a", "setting-up")
	until(t, "it starts", func() bool { return p.did() == "a setup" })
	r.mu.Lock()
	r.err = errors.New("away")
	r.mu.Unlock()
	time.Sleep(40 * time.Millisecond)
	r.set("a", "setting-up")
	time.Sleep(200 * time.Millisecond)
	close(release)
	until(t, "it finishes", func() bool { return r.said() == "a set-up" })
}

func TestReportsAreTriedAgainUnlessTheRelayRefuses(t *testing.T) {
	r, _, _ := drive(t)
	r.fails = 2
	r.set("a", "setting-up")
	until(t, "the report arrives", func() bool { return r.said() == "a set-up" })
	r, _, _ = drive(t)
	r.refuse = true
	r.set("a", "setting-up")
	time.Sleep(60 * time.Millisecond)
	if r.said() != "refused" {
		t.Fatal(r.said())
	}
}

func TestStoppingTheAgentWaitsForTheWorkToStop(t *testing.T) {
	r, p, stop := drive(t)
	p.do = func(ctx context.Context, _ string) error {
		<-ctx.Done()
		time.Sleep(50 * time.Millisecond)
		return nil
	}
	r.set("a", "setting-up")
	until(t, "it starts", func() bool { return p.did() == "a setup" })
	stop()
	if !p.idle() || r.said() != "" {
		t.Fatalf("still running, or reported %q", r.said())
	}
}

func TestStopOnThisMacEndsTheRunEvenWithoutTheRelay(t *testing.T) {
	dir := t.TempDir()
	var mu sync.Mutex
	var shown []string
	r, p, _ := drive(t, func(d *Driver) {
		d.Stopped = StoppedHere(dir)
		d.Show = func(s SetupStatus) {
			mu.Lock()
			defer mu.Unlock()
			shown = append(shown, s.Run+" "+s.State)
			if err := SaveStatus(dir, s); err != nil {
				t.Error(err)
			}
		}
	})
	p.do = wait
	run := "0123456789abcdef"
	r.set(run, "looking")
	until(t, "looking started", func() bool { return ReadStatus(dir).State == "looking" && p.idle() == false })
	r.mu.Lock()
	r.hang = true // the relay can't be reached
	r.mu.Unlock()
	if got, err := StopRun(dir); err != nil || got != run {
		t.Fatal(got, err)
	}
	until(t, "the phase stopped", p.idle)
	until(t, "nothing shown as running", func() bool { return ReadStatus(dir).Run == "" })
	r.mu.Lock()
	r.hang = false
	r.mu.Unlock()
	until(t, "reported", func() bool { return strings.Contains(r.said(), run+" failed Setup was stopped on this Mac.") })
	// The relay still says it's looking, then setting up: neither starts again here.
	r.set(run, "setting-up")
	time.Sleep(60 * time.Millisecond)
	if strings.Count(p.did(), run) != 1 {
		t.Fatal(p.did())
	}
	mu.Lock()
	defer mu.Unlock()
	if strings.Join(shown, ",") != run+" looking, " {
		t.Fatal(shown)
	}
	// A new run, such as a retry, isn't stopped.
	r.set("fedcba9876543210", "looking")
	until(t, "the new run started", func() bool { return strings.Contains(p.did(), "fedcba9876543210 look") })
}

func TestStopNeedsSomethingRunningAndAnUnreadableFileStopsEverything(t *testing.T) {
	dir := t.TempDir()
	if _, err := StopRun(dir); err == nil {
		t.Fatal("stopped nothing")
	}
	if StoppedHere(dir)("0123456789abcdef") {
		t.Fatal("stopped without a Stop")
	}
	if err := os.Mkdir(StopPath(dir), 0o700); err != nil { // can't be read as a file
		t.Fatal(err)
	}
	if !StoppedHere(dir)("0123456789abcdef") {
		t.Fatal("an unreadable file must count as stopped")
	}
}

func TestARunCanBeStoppedHereWhileItWaitsForAnAdmin(t *testing.T) {
	dir := t.TempDir()
	r, p, _ := drive(t, func(d *Driver) {
		d.Stopped = StoppedHere(dir)
		d.Show = func(s SetupStatus) {
			if err := SaveStatus(dir, s); err != nil {
				t.Error(err)
			}
		}
	})
	run := "0123456789abcdef"
	r.set(run, "planned") // nothing runs here while the admin decides
	until(t, "shown as waiting", func() bool { return ReadStatus(dir).State == "planned" })
	if got, err := StopRun(dir); err != nil || got != run {
		t.Fatal(got, err)
	}
	until(t, "reported", func() bool { return strings.Contains(r.said(), run+" failed Setup was stopped on this Mac.") })
	until(t, "nothing shown", func() bool { return ReadStatus(dir).Run == "" })
	r.set(run, "setting-up") // approved anyway: it never starts here
	time.Sleep(60 * time.Millisecond)
	if p.did() != "" || strings.Count(r.said(), "failed") != 1 {
		t.Fatal(p.did(), r.said())
	}
}

// A follower only waits while the leader runs the final checks. Once the pair is ready the relay sends no task,
// and the Mac must stop saying it's in setup, or its agent never restarts for an update.
func TestARunThatEndsWhileThisMacWaitsIsNoLongerShown(t *testing.T) {
	dir := t.TempDir()
	r, p, _ := drive(t, func(d *Driver) {
		d.Show = func(s SetupStatus) {
			if err := SaveStatus(dir, s); err != nil {
				t.Error(err)
			}
		}
	})
	run := "0123456789abcdef"
	r.set(run, "planned")
	until(t, "shown as waiting", func() bool { return ReadStatus(dir).State == "planned" })
	r.set("", "") // ready: the relay has nothing for this Mac
	until(t, "nothing shown", func() bool { return ReadStatus(dir).Run == "" })
	if p.did() != "" {
		t.Fatal(p.did())
	}
}
