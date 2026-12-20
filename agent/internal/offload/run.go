package offload

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// tested are the Claude Code versions the gate's checks have been run against. Others aren't used, newer
// ones included: how Claude asks for permission can change between versions.
var tested = []string{"2.1.333"}

// managed are settings an organization can put on a Mac. They can't be turned off and could allow things,
// so setup doesn't run beside them.
var managed = []string{"/Library/Application Support/ClaudeCode", "/Library/Managed Preferences/com.anthropic.claudecode.plist"}

// Launch is how Claude is started for one phase of a run.
type Launch struct {
	Claude, Agent string // full paths of claude and fleet-agent
	Socket        string
	Home, Cwd     string
	Config        string // the settings folder of the account to use; "" is the one plain claude uses
	Phase         Phase
	Model         string
	Rules         string // Fleet's instructions for this phase, then this user's own CLAUDE.md
	Prompt        string
	Budget        float64       // dollars, by Claude's estimate: it can go slightly over
	Limit         time.Duration // not counting time spent waiting for an admin
	Wait          time.Duration // the longest wait for one approval
	Leftover      string        // where Claude is recorded while it runs, for the next agent if this one ends
}

func (l Launch) tools() (builtin, all []string) {
	for t := range tools[l.Phase] {
		all = append(all, t)
		if !strings.HasPrefix(t, "mcp__") {
			builtin = append(builtin, t)
		}
	}
	slices.Sort(builtin)
	slices.Sort(all)
	return builtin, all
}

// settings make Claude ask about every tool, and its sandbox refuse what it must never touch.
func (l Launch) settings() map[string]any {
	_, ask := l.tools()
	var deny, write, read []string
	for _, p := range secret {
		path := filepath.Join(l.Home, p)
		deny = append(deny, "Read(/"+path+")", "Read(/"+path+"/**)")
		read = append(read, path)
	}
	for _, p := range protected {
		write = append(write, filepath.Join(l.Home, p))
	}
	// Also the gate itself: its socket, the agent, and Claude, which enforces the rest of this. Claude's own
	// folder is included, so it can't be moved aside and replaced.
	write = append(write, filepath.Dir(l.Socket), l.Agent, l.Claude, filepath.Dir(l.Claude))
	if l.Config != "" {
		write = append(write, l.Config) // as ~/.claude is, in protected
	}
	return map[string]any{
		// Other Claude sessions on this Mac can still see this one, but their messages are dropped, and it
		// can't message or list them. Only bare mode would hide it, and that can't use this user's sign-in.
		"crossSessionInbound": "refuse",
		"permissions": map[string]any{"ask": ask, "deny": append(deny, "SendMessage", "ListAgents"),
			"disableBypassPermissionsMode": "disable"},
		// Everything Claude can't do in the sandbox needs approval, and is then run outside it. So
		// allowUnsandboxedCommands stays off until that has been tested.
		"sandbox": map[string]any{"enabled": true, "failIfUnavailable": true, "autoAllowBashIfSandboxed": false,
			"allowUnsandboxedCommands": false, "filesystem": map[string]any{"denyWrite": write, "denyRead": read}},
	}
}

func (l Launch) args() ([]string, error) {
	settings, err := json.Marshal(l.settings())
	if err != nil {
		return nil, err
	}
	mcp, err := json.Marshal(map[string]any{"mcpServers": map[string]any{"fleet": map[string]any{
		"command": l.Agent, "args": []string{"setup-gate", l.Socket, strconv.Itoa(int((l.Wait + time.Minute).Seconds()))}}}})
	if err != nil {
		return nil, err
	}
	builtin, _ := l.tools()
	// The prompt comes on stdin and the rules from a private file: on the command line, any program on this
	// Mac could read them, and the rules hold this user's own CLAUDE.md.
	return []string{"-p",
		"--setting-sources", "", "--settings", string(settings),
		"--strict-mcp-config", "--mcp-config", string(mcp),
		"--permission-prompt-tool", "mcp__fleet__approve", "--permission-mode", "manual",
		"--tools", strings.Join(builtin, ","),
		"--append-system-prompt-file", l.rulesFile(), "--model", l.Model,
		"--max-budget-usd", strconv.FormatFloat(l.Budget, 'f', 2, 64),
		"--no-session-persistence", "--output-format", "stream-json", "--verbose"}, nil
}

// rulesFile is beside the gate's socket, in a folder only this user can open.
func (l Launch) rulesFile() string { return filepath.Join(filepath.Dir(l.Socket), "rules.md") }

// env is all Claude gets. Nothing is passed on from the agent: a variable could change how Claude signs in,
// which settings it reads or where it sends things.
func (l Launch) env(user string) []string {
	env := []string{"HOME=" + l.Home, "USER=" + user, "LOGNAME=" + user, "LANG=en_US.UTF-8",
		"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "CLAUDE_CODE_DISABLE_AUTO_MEMORY=1",
		"DISABLE_AUTOUPDATER=1",
		"MCP_TOOL_TIMEOUT=" + strconv.FormatInt((l.Wait+2*time.Minute).Milliseconds(), 10)}
	if l.Config != "" { // never set for ~/.claude: Claude would look for that one's sign-in under another name
		env = append(env, "CLAUDE_CONFIG_DIR="+l.Config)
	}
	return env
}

// check refuses a Claude that didn't start exactly as it should.
func (l Launch) check(i Init) error {
	_, want := l.tools()
	got := slices.Clone(i.Tools)
	slices.Sort(got)
	switch {
	case !slices.Contains(tested, i.Version):
		return fmt.Errorf("Claude Code %s hasn't been tested with setup", i.Version)
	case i.Mode != "default":
		return fmt.Errorf("Claude started in %q mode", i.Mode)
	case i.Sandbox == nil || !*i.Sandbox:
		return errors.New("Claude's sandbox is off")
	case len(i.Servers) != 1 || i.Servers[0].Name != "fleet" || i.Servers[0].Status != "connected":
		return errors.New("Claude isn't connected to Fleet alone")
	case !slices.Equal(got, want):
		return fmt.Errorf("Claude has other tools than it should: %v", got)
	}
	return nil
}

// CheckManaged refuses to run beside an organization's settings.
func CheckManaged() error {
	for _, p := range managed {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%s exists, and it could allow things without approval", p)
		}
	}
	return nil
}

// grace is how long Claude has to stop before it's killed.
var grace = 10 * time.Second

// Start runs Claude for one phase, with gate deciding on everything, and waits for it. ready is closed once
// Claude has started as it should. Claude is stopped when ctx ends, at its time limit, or if it started any
// other way. Only the process group this starts is ever signalled.
func (l Launch) Start(ctx context.Context, user string, gate *Gate, ready chan<- struct{}) (Outcome, error) {
	if err := CheckManaged(); err != nil {
		return Outcome{}, err
	}
	args, err := l.args()
	if err != nil {
		return Outcome{}, err
	}
	cmd := exec.Command(l.Claude, args...)
	rules, err := os.OpenFile(l.rulesFile(), os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return Outcome{}, errors.New("Claude's rules can't be written")
	}
	defer os.Remove(l.rulesFile())
	if _, err := rules.WriteString(l.Rules); err != nil {
		rules.Close()
		return Outcome{}, errors.New("Claude's rules can't be written")
	}
	if err := rules.Close(); err != nil {
		return Outcome{}, errors.New("Claude's rules can't be written")
	}
	cmd.Dir, cmd.Env = l.Cwd, l.env(user)
	cmd.Stdin = strings.NewReader(l.Prompt)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	out, err := cmd.StdoutPipe() // stderr is dropped: it can hold account details
	if err != nil {
		return Outcome{}, err
	}
	if err := cmd.Start(); err != nil {
		return Outcome{}, errors.New("Claude couldn't be started")
	}
	if err := saveLeftover(l.Leftover, cmd.Process.Pid); err != nil {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) // not collected yet, so still ours
		_ = cmd.Wait()
		return Outcome{}, errors.New("Claude couldn't be recorded, so it was stopped")
	}
	defer func() {
		if l.Leftover != "" {
			os.Remove(l.Leftover)
		}
	}()

	// Until Wait collects Claude, its process id, which is also its group's, can't be given to another
	// process. So signals are only sent before that.
	var mu sync.Mutex
	collected := false
	signal := func(s syscall.Signal) {
		mu.Lock()
		defer mu.Unlock()
		if !collected {
			_ = syscall.Kill(-cmd.Process.Pid, s)
		}
	}
	var why error
	var once sync.Once
	stopped := make(chan struct{})
	stop := func(reason error) { once.Do(func() { why = reason; close(stopped) }) }

	ended := make(chan struct{})
	killed := make(chan struct{})
	go func() {
		defer close(killed)
		select {
		case <-ended:
		case <-stopped:
			signal(syscall.SIGTERM)
			select {
			case <-ended:
			case <-time.After(grace):
			}
		}
		signal(syscall.SIGKILL) // and anything Claude left running in its group
	}()
	go func() {
		begun := time.Now()
		tick := time.NewTicker(max(min(l.Limit/20, time.Second), time.Millisecond))
		defer tick.Stop()
		for {
			select {
			case <-ended:
				return
			case <-ctx.Done():
				stop(errors.New("setup was stopped"))
				return
			case <-tick.C:
				if time.Since(begun)-gate.Waited() > l.Limit {
					stop(errors.New("setup took too long"))
					return
				}
			}
		}
	}()

	outcome, err := Follow(out, func(i Init) error {
		if err := l.check(i); err != nil {
			return err
		}
		close(ready)
		return nil
	})
	if err != nil {
		stop(err)
		_, _ = io.Copy(io.Discard, out) // so Claude isn't left waiting to write
	}
	close(ended)
	<-killed
	mu.Lock()
	collected = true
	mu.Unlock()
	exit := cmd.Wait()
	select {
	case <-stopped:
		return Outcome{}, why
	default:
	}
	if outcome.OK && exit != nil && !wasKilled(exit) {
		return Outcome{}, errors.New("Claude failed after it finished")
	}
	return outcome, nil
}

// wasKilled says whether Claude was still closing when its group was ended, after its result had come.
func wasKilled(err error) bool {
	var e *exec.ExitError
	if !errors.As(err, &e) {
		return false
	}
	s, ok := e.Sys().(syscall.WaitStatus)
	return ok && s.Signaled() && s.Signal() == syscall.SIGKILL
}
