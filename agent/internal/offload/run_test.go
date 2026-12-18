package offload

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A stand-in for Claude: this test program, started with FAKE in its prompt. It says how it started, then
// does what the prompt names.
func TestMain(m *testing.M) {
	if slices.Contains(os.Args, "-p") && slices.Contains(os.Args, "--permission-prompt-tool") { // started as Claude
		prompt, _ := io.ReadAll(os.Stdin)
		if strings.HasPrefix(string(prompt), "FAKE ") {
			fake(strings.Fields(string(prompt))[1:])
			os.Exit(0)
		}
	}
	// Writing a key line would start sshd: tests that aren't about that check use this stand-in.
	checkKeyLine = func(context.Context, string, string) (bool, error) { return true, nil }
	os.Exit(m.Run())
}

func goodInit(l Launch) map[string]any {
	_, all := l.tools()
	return map[string]any{"type": "system", "subtype": "init", "claude_code_version": tested[0], "permissionMode": "default",
		"sandbox_enabled": true, "tools": all, "mcp_servers": []any{map[string]any{"name": "fleet", "status": "connected"}}}
}

const goodEnd = `{"type":"result","subtype":"success","is_error":false,"total_cost_usd":0.25}`

func fake(do []string) {
	dir, what := do[0], do[1]
	say := func(v any) { b, _ := json.Marshal(v); fmt.Println(string(b)) }
	if fakePhase(what, say) {
		return
	}
	init := goodInit(Launch{Phase: Looking})
	if what == "badmode" {
		init["permissionMode"] = "bypassPermissions"
	}
	_ = os.WriteFile(filepath.Join(dir, "env"), []byte(strings.Join(os.Environ(), "\n")), 0o600)
	if what != "noinit" {
		say(init)
	}
	switch what {
	case "ok":
		fmt.Println(goodEnd)
	case "noinit", "silent":
		if what == "noinit" {
			fmt.Println(goodEnd)
		}
	case "fails":
		fmt.Println(goodEnd)
		os.Exit(3)
	case "hang", "badmode", "leaves":
		child := exec.Command("/bin/sh", "-c", `trap "" TERM; echo $$ > "$0/child"; while :; do sleep 0.1; done`, dir)
		_ = child.Start()
		for i := 0; i < 100; i++ {
			if b, _ := os.ReadFile(filepath.Join(dir, "child")); len(b) > 0 {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
		if what == "leaves" {
			fmt.Println(goodEnd)
			return
		}
		time.Sleep(time.Minute)
	}
}

func launch(f *fixture, what string) (Launch, string) {
	dir := f.at("offload")
	if err := os.MkdirAll(f.at("run"), 0o700); err != nil { // the gate's private folder, which holds the rules
		f.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		f.Fatal(err)
	}
	return Launch{Claude: exe, Agent: "/Applications/Fleet.app/Contents/MacOS/fleet-agent", Socket: f.at("run/gate.sock"),
		Home: f.home, Cwd: f.home, Phase: Looking, Model: "m", Rules: "r", Prompt: "FAKE " + dir + " " + what,
		Budget: 10, Limit: 20 * time.Second, Wait: 15 * time.Minute}, dir
}

func gone(t *testing.T, dir string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "child"))
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100; i++ {
		if syscall.Kill(pid, 0) == syscall.ESRCH { // this only asks whether it exists
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("the program Claude started (%d) is still running", pid)
}

func isClosed(c <-chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}

func TestClaudeStartsAndEnds(t *testing.T) {
	if err := CheckManaged(); err != nil {
		t.Skip(err)
	}
	old := grace
	grace = 300 * time.Millisecond
	defer func() { grace = old }()
	t.Setenv("ANTHROPIC_API_KEY", "leak")
	t.Setenv("CLAUDE_CONFIG_DIR", "leak")
	for what, want := range map[string]struct {
		ok, ready bool
		err       string
	}{
		"ok": {true, true, ""}, "leaves": {true, true, ""}, "fails": {false, true, "failed after"}, "silent": {false, true, "without a result"},
		"noinit": {false, false, "didn't say"}, "badmode": {false, false, "bypassPermissions"},
	} {
		f := newFixture(t)
		l, dir := launch(f, what)
		ready := make(chan struct{})
		begun := time.Now()
		out, err := l.Start(context.Background(), "me", f.g, ready)
		if out.OK != want.ok || isClosed(ready) != want.ready || (err == nil) != (want.err == "") || (err != nil && !strings.Contains(err.Error(), want.err)) {
			t.Errorf("%s: %+v, %v, ready %v", what, out, err, isClosed(ready))
		}
		if time.Since(begun) > 10*time.Second {
			t.Errorf("%s took %s", what, time.Since(begun))
		}
		// badmode is usually stopped before its program has even started.
		if what == "leaves" || exists(filepath.Join(dir, "child")) {
			gone(t, dir)
		}
		if env, err := os.ReadFile(filepath.Join(dir, "env")); err != nil || strings.Contains(string(env), "leak") ||
			!strings.Contains(string(env), "CLAUDE_CODE_DISABLE_AUTO_MEMORY=1") ||
			!strings.Contains(string(env), "DISABLE_AUTOUPDATER=1") {
			t.Errorf("%s: the environment is wrong (%v)", what, err)
		}
	}
}

func TestStoppingAndTheTimeLimitEndEverythingClaudeStarted(t *testing.T) {
	if err := CheckManaged(); err != nil {
		t.Skip(err)
	}
	old := grace
	grace = 300 * time.Millisecond
	defer func() { grace = old }()
	other := exec.Command("/bin/sleep", "60")
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = other.Process.Kill(); _ = other.Wait() }()

	f := newFixture(t)
	l, dir := launch(f, "hang")
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		for i := 0; i < 200 && !exists(filepath.Join(dir, "child")); i++ {
			time.Sleep(20 * time.Millisecond)
		}
		cancel()
	}()
	if _, err := l.Start(ctx, "me", f.g, make(chan struct{})); err == nil || err.Error() != "setup was stopped" {
		t.Fatal(err)
	}
	gone(t, dir)

	f = newFixture(t)
	l, dir = launch(f, "hang")
	l.Limit = 1500 * time.Millisecond
	if _, err := l.Start(context.Background(), "me", f.g, make(chan struct{})); err == nil || err.Error() != "setup took too long" {
		t.Fatal(err)
	}
	gone(t, dir)

	f = newFixture(t) // waiting for an admin doesn't count
	l, dir = launch(f, "hang")
	l.Limit = 1500 * time.Millisecond
	done := f.g.wait()
	begun := time.Now()
	time.AfterFunc(3*time.Second, done)
	if _, err := l.Start(context.Background(), "me", f.g, make(chan struct{})); err == nil || time.Since(begun) < 4*time.Second {
		t.Fatal(err, time.Since(begun))
	}
	gone(t, dir)
	if syscall.Kill(other.Process.Pid, 0) != nil {
		t.Fatal("another program was stopped")
	}
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func TestClaudeMustStartExactlyAsItShould(t *testing.T) {
	for _, phase := range []Phase{Looking} {
		l := Launch{Phase: phase}
		check := func(change func(map[string]any)) error {
			m := goodInit(l)
			change(m)
			b, _ := json.Marshal(m)
			var i Init
			if err := json.Unmarshal(b, &i); err != nil {
				return err
			}
			return l.check(i)
		}
		if err := check(func(map[string]any) {}); err != nil {
			t.Fatal(err)
		}
		set := func(k string, v any) func(map[string]any) { return func(m map[string]any) { m[k] = v } }
		server := func(n, s string) any { return map[string]any{"name": n, "status": s} }
		_, all := l.tools()
		for name, change := range map[string]func(map[string]any){
			"version": set("claude_code_version", "2.1.334"), "no version": set("claude_code_version", ""),
			"auto": set("permissionMode", "auto"), "accept": set("permissionMode", "acceptEdits"), "no mode": set("permissionMode", ""),
			"sandbox off": set("sandbox_enabled", false), "no sandbox": set("sandbox_enabled", nil),
			"no server": set("mcp_servers", []any{}), "failed": set("mcp_servers", []any{server("fleet", "failed")}),
			"another":    set("mcp_servers", []any{server("other", "connected")}),
			"two":        set("mcp_servers", []any{server("fleet", "connected"), server("x", "connected")}),
			"more tools": set("tools", append(slices.Clone(all), "WebFetch")), "fewer tools": set("tools", all[1:]), "no tools": set("tools", nil),
		} {
			if check(change) == nil {
				t.Errorf("phase %d: %s was accepted", phase, name)
			}
		}
	}
}

func TestHowClaudeIsStarted(t *testing.T) {
	f := newFixture(t)
	for _, phase := range []Phase{Looking} {
		l, _ := launch(f, "ok")
		l.Phase = phase
		args, err := l.args()
		if err != nil {
			t.Fatal(err)
		}
		after := func(flag string) string {
			i := slices.Index(args, flag)
			if i < 0 || i+1 >= len(args) {
				t.Fatalf("no %s", flag)
			}
			return args[i+1]
		}
		if after("--setting-sources") != "" || after("--permission-mode") != "manual" || after("--max-budget-usd") != "10.00" ||
			after("--permission-prompt-tool") != "mcp__fleet__approve" || !slices.Contains(args, "--strict-mcp-config") {
			t.Fatal(args)
		}
		builtin := strings.Split(after("--tools"), ",")
		if changes := slices.Contains(builtin, "Bash") || slices.Contains(builtin, "Write") || slices.Contains(builtin, "Edit"); changes {
			t.Fatalf("phase %d has %v", phase, builtin)
		}
		for _, a := range args {
			if strings.Contains(a, "allowedTools") || strings.Contains(a, "dangerously") || strings.Contains(a, `"allow":`) {
				t.Fatalf("%s", a)
			}
			if a == l.Prompt || a == l.Rules || strings.Contains(a, "FAKE") { // other programs can read a command line
				t.Fatalf("the prompt or rules are on the command line: %q", a)
			}
		}
		if after("--append-system-prompt-file") != filepath.Join(f.at("run"), "rules.md") {
			t.Fatal(args)
		}
		var peers struct {
			Inbound     string `json:"crossSessionInbound"`
			Permissions struct{ Deny []string }
		}
		if err := json.Unmarshal([]byte(after("--settings")), &peers); err != nil || peers.Inbound != "refuse" ||
			!slices.Contains(peers.Permissions.Deny, "SendMessage") || !slices.Contains(peers.Permissions.Deny, "ListAgents") {
			t.Fatalf("other sessions could message it: %+v %v", peers, err)
		}
		var s struct {
			Permissions struct{ Ask, Deny []string }
			Sandbox     struct {
				Enabled, FailIfUnavailable                         bool
				AutoAllowBashIfSandboxed, AllowUnsandboxedCommands *bool
				Filesystem                                         struct{ DenyWrite, DenyRead []string }
			}
		}
		if err := json.Unmarshal([]byte(after("--settings")), &s); err != nil {
			t.Fatal(err)
		}
		for _, tool := range append(builtin, "mcp__fleet__inventory", "mcp__fleet__submit_plan") {
			if !slices.Contains(s.Permissions.Ask, tool) {
				t.Errorf("%s isn't always asked about", tool)
			}
		}
		b := s.Sandbox
		if !b.Enabled || !b.FailIfUnavailable || b.AutoAllowBashIfSandboxed == nil || *b.AutoAllowBashIfSandboxed ||
			b.AllowUnsandboxedCommands == nil || *b.AllowUnsandboxedCommands {
			t.Errorf("%+v", b)
		}
		for _, p := range protected {
			if !slices.Contains(b.Filesystem.DenyWrite, f.at(p)) {
				t.Errorf("the sandbox can write to %s", p)
			}
		}
		for _, p := range []string{f.at("run"), l.Agent, l.Claude, filepath.Dir(l.Claude)} {
			if !slices.Contains(b.Filesystem.DenyWrite, p) {
				t.Errorf("the sandbox can write to %s", p)
			}
		}
		for _, p := range secret {
			if !slices.Contains(b.Filesystem.DenyRead, f.at(p)) || !slices.Contains(s.Permissions.Deny, "Read(/"+f.at(p)+"/**)") {
				t.Errorf("%s can be read", p)
			}
		}
	}
}

func TestNothingIsDecidedBeforeClaudeIsChecked(t *testing.T) {
	old := readyWait
	readyWait = 50 * time.Millisecond
	defer func() { readyWait = old }()
	f := newFixture(t)
	f.a.answer = "approved"
	ready := make(chan struct{})
	h := handler(f)
	h.Ready = ready
	ask := func(n int) Reply {
		return h.Handle(context.Background(), Call{"approve", json.RawMessage(fmt.Sprintf(`{"tool_name":"mcp__fleet__inventory","input":{},"tool_use_id":"u%d"}`, n))})
	}
	if r := ask(1); r.Error == "" || len(f.a.asked) != 0 {
		t.Fatalf("%+v", r)
	}
	close(ready)
	if r := ask(2); r.Error != "" || !strings.Contains(r.Text, `"allow"`) {
		t.Fatalf("%+v", r)
	}
}
