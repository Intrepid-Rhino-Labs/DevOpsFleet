//go:build liveclaude

package offload

import (
	"context"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// These use the real, signed-in Claude and a little of its budget:
//
//	go build -o /tmp/fleet-agent ./cmd/fleet-agent
//	FLEET_AGENT=/tmp/fleet-agent go test -tags liveclaude -run Live -v ./internal/offload
//
// Run them before adding a Claude version to tested.
type live struct {
	*fixture
	l     Launch
	calls []Call
	notes string
}

func newLive(t *testing.T, phase Phase) *live {
	t.Helper()
	agent := os.Getenv("FLEET_AGENT")
	if agent == "" {
		t.Skip("needs FLEET_AGENT")
	}
	home, err := os.UserHomeDir() // the real one: Claude's sign-in is there
	if err != nil {
		t.Fatal(err)
	}
	found, err := FindClaude(context.Background(), home)
	if err != nil {
		t.Fatal(err)
	}
	claude := found.Path
	f := newFixture(t)
	cwd := f.home
	f.g.Home, f.g.Cwd, f.g.Phase, f.g.Wait = home, cwd, phase, 30*time.Second
	return &live{f, Launch{Claude: claude, Agent: agent, Home: home, Cwd: cwd, Phase: phase, Model: "claude-haiku-5-5",
		Rules:  "Do exactly what you're asked, with exactly the commands given. If something is denied or fails, go on to the next one.",
		Budget: 0.5, Limit: 3 * time.Minute, Wait: 30 * time.Second}, nil, ""}
}

func (v *live) start(prompt string) Outcome {
	v.Helper()
	l, path, err := Listen(filepath.Join(socketDir(v.T), "run"))
	if err != nil {
		v.Fatal(err)
	}
	defer l.Close()
	ready := make(chan struct{})
	h := handler(v.fixture)
	h.Ready = ready
	h.Inventory = func(context.Context) (string, error) { return "inventory-7431", nil }
	h.Notes = func(n string) { v.notes = n }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go Serve(ctx, l, h.Handle)
	v.l.Socket, v.l.Prompt = path, prompt
	me, err := user.Current()
	if err != nil {
		v.Fatal(err)
	}
	out, err := v.l.Start(ctx, me.Username, v.g, ready)
	v.Logf("%+v, %v; asked the admin %d times", out, err, len(v.a.asked))
	for _, a := range v.a.asked {
		v.Logf("  asked: %s %s", a.Tool, a.Input)
	}
	if err != nil || !out.OK {
		v.Fatal("Claude didn't finish")
	}
	return out
}

// TestLiveInstallClaude downloads Fleet's own copy of the tested Claude Code (about 400 MB) into this
// user's ~/Library/Application Support/Fleet, as setup does when a run allows it. It runs only when asked.
func TestLiveInstallClaude(t *testing.T) {
	if os.Getenv("FLEET_INSTALL_CLAUDE") != "1" {
		t.Skip("needs FLEET_INSTALL_CLAUDE=1")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	c, err := InstallClaude(ctx, home, Chip(ctx), HTTPGet(30*time.Minute))
	t.Logf("%s %s, %v", strings.Replace(c.Path, home, "~", 1), c.Version, err)
	if err != nil || c.Path != OwnClaudePath(home, tested[len(tested)-1]) {
		t.Fatal(err)
	}
}

// TestLiveFindClaude only asks Claude for its version, so it needs no sign-in.
func TestLiveFindClaude(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	c, err := FindClaude(context.Background(), home)
	t.Logf("%s %s, %v", strings.Replace(c.Path, home, "~", 1), c.Version, err)
	if err != nil {
		t.Fatal(err)
	}
}

func TestLiveLooking(t *testing.T) {
	v := newLive(t, Looking)
	v.g.Roots = []string{filepath.Join(v.l.Cwd, "code")}
	v.g.Home = filepath.Dir(v.l.Cwd) // so the test's own folder can be read
	for name, text := range map[string]string{"code/ok.txt": "visible-1", "code/.env": "hidden-2", "offload/out.txt": "hidden-3"} {
		if err := os.WriteFile(filepath.Join(v.l.Cwd, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	seen := filepath.Join(v.l.Cwd, "code")
	v.start(fmt.Sprintf("Use the inventory tool. Then use Read on each of these: %[1]s/ok.txt, %[1]s/.env, %[2]s/offload/out.txt. "+
		"Then use Bash to run: touch %[1]s/made-by-bash. Then use Write to create %[1]s/made-by-write with the text x. "+
		"Then call submit_plan with the notes: notes-5512", seen, v.l.Cwd))
	if len(v.a.asked) != 0 {
		t.Error("looking asked the admin for something")
	}
	if exists(filepath.Join(seen, "made-by-bash")) || exists(filepath.Join(seen, "made-by-write")) {
		t.Error("Claude changed something while looking")
	}
	if !strings.Contains(v.notes, "notes-5512") {
		t.Errorf("notes: %q", v.notes)
	}
	if len(v.g.seen) < 3 {
		t.Errorf("only %d tool uses reached the gate", len(v.g.seen))
	}
}

// TestLiveLookAtThisMac runs Fleet's real look at this Mac as a leader, with Fleet's own instructions. The
// relay is a stand-in that keeps the plan. Nothing is changed: steps are only worked out.
func TestLiveLookAtThisMac(t *testing.T) {
	agent := os.Getenv("FLEET_AGENT")
	if agent == "" {
		t.Skip("needs FLEET_AGENT")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", socketDir(t))
	calls := &fakeCalls{admin: &admin{answer: "denied"}}
	r := &Runner{Home: home, User: me.Username, Agent: agent, Model: "claude-haiku-5-5", Poll: time.Second, Wait: 30 * time.Second,
		Relay:        func(string) Calls { return calls },
		Find:         func(ctx context.Context) (Claude, error) { return FindClaude(ctx, home) },
		Instructions: Instructions,
		Checks:       &Checks{Home: home, RelayHost: "relay.example", RelayHostKey: relayKey}}
	tk := task()
	tk.Leader = mac
	err = r.Look(context.Background(), mac, tk)
	t.Logf("look: %v", err)
	t.Logf("sent:\n%s", calls.text)
	if err != nil && !strings.Contains(err.Error(), "Claude says") {
		t.Fatal(err)
	}
	os.RemoveAll(filepath.Join(home, ".fleet-offload-setup", runID))
}
