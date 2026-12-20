package offload

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Calls are one run's calls to the relay. Run is one.
type Calls interface {
	Asker
	Identify(ctx context.Context, key, login string) error
	SendPlan(ctx context.Context, text, digest string) (string, error)
	Report(ctx context.Context, what, text string) (string, error)
}

// Share is the most one phase can use. A run's limits are split between its phases instead of passing on
// what's left: Claude is often stopped while it looks, once both plans are in, and then its cost isn't known.
type Share struct {
	Budget float64 // dollars, approximately
	Limit  time.Duration
}

// Shares are what an admin is told about. Claude only looks.
var Shares = map[Phase]Share{Looking: {3, 15 * time.Minute}}

// Runner is Phases, with Claude doing the looking and setting up.
type Runner struct {
	Home, User string
	Agent      string // this program
	Model      string
	Relay      func(run string) Calls
	// Instructions are Fleet's own, from this build, for Claude's look at this Mac. The relay never sends
	// any: t and the plan only fill in details.
	Instructions func(machine string, t Task, plan Plan) (rules, prompt string, err error)
	Find         func(context.Context) (Claude, error)
	Install      func(context.Context) (Claude, error) // Fleet's pinned copy, used only if the run allows it
	HostKey      func(context.Context) (string, error) // this Mac's own
	Checks       *Checks                               // Fleet's final checks
	Bundle       string                                // Fleet.app's copy of offload, for Fleet's own steps
	Current      func(context.Context) (*Task, error)  // this Mac's task now, for the pair's key once it's approved
	Leftover     string                                // where a running Claude is recorded (LeftoverPath)
	Poll, Wait   time.Duration                         // for an admin's decision

	mu    sync.Mutex
	run   string
	plans map[string]string // what this Mac sent in run, by digest
}

var (
	runName        = regexp.MustCompile(`\A[0-9a-f]{16}\z`)
	errNoChecks    = errors.New("Fleet's final checks aren't set up, so setup can't finish")
	errUnknownKind = errors.New("Fleet doesn't know this kind of run: update Fleet on this Mac first")
)

// noReview is a Task's Review when Claude isn't started: only Fleet's own steps are sent.
const noReview = "none"

// Join has the follower tell the relay its SSH host key and login name. The leader has nothing to give.
func (r *Runner) Join(ctx context.Context, machine string, t Task) error {
	if err := checkTask(machine, t); err != nil {
		return err
	}
	if t.Kind != "setup" || t.Role != "follower" {
		return nil
	}
	key, err := r.HostKey(ctx)
	if err != nil {
		return fmt.Errorf("this Mac's SSH host key can't be read: %w", err)
	}
	return r.Relay(t.Run).Identify(ctx, key, r.User)
}

// Look works out this Mac's steps, has Claude look and explain, then sends both as this Mac's plan. If
// Fleet found a problem, nothing is sent: the run fails with the problem and Claude's notes.
func (r *Runner) Look(ctx context.Context, machine string, t Task) error {
	if err := checkTask(machine, t); err != nil {
		return err
	}
	if t.Kind == "remove" {
		return r.sendRemoval(ctx, machine, t)
	}
	if t.Kind == "update" {
		// Fleet's own steps alone: Claude isn't started, and nothing new is allowed.
		plan := UpdatePlan(r.Home, t)
		if t.Primary != nil {
			plan = PrimaryPlan(t)
		}
		if len(plan.Problems) > 0 {
			return fmt.Errorf("Fleet can't update offload on this Mac: %s", strings.Join(plan.Problems, "; "))
		}
		return r.sendPlan(ctx, machine, t, sentPlan{Steps: plan.Steps})
	}
	if t.Kind == "forward" {
		// A port the leader asked for: only the pair's ports change, and the relay approves nothing else.
		plan := ForwardPlan(r.Home, t)
		if len(plan.Problems) > 0 {
			return fmt.Errorf("Fleet can't open the port on this Mac: %s", strings.Join(plan.Problems, "; "))
		}
		return r.sendPlan(ctx, machine, t, sentPlan{Steps: plan.Steps})
	}
	if t.Kind != "setup" {
		return errUnknownKind
	}
	if r.Checks == nil {
		return errNoChecks
	}
	plan := PlanFor(r.Home, r.Bundle, t, r.Checks.RelayHost, r.Checks.RelayHostKey)
	if t.Role == "follower" {
		// A follower doesn't run Claude, so it needs no signed-in Claude: the leader's Claude reviews its
		// steps and facts.
		if len(plan.Problems) > 0 {
			return fmt.Errorf("Fleet can't set up this Mac: %s", strings.Join(plan.Problems, "; "))
		}
		inv := Take(ctx, r.Home, t.Folders)
		return r.sendPlan(ctx, machine, t, sentPlan{Steps: plan.Steps, Facts: &inv})
	}
	switch t.Review {
	case "":
	case noReview:
		if len(plan.Problems) > 0 {
			return fmt.Errorf("Fleet can't set up this Mac: %s", strings.Join(plan.Problems, "; "))
		}
		return r.sendPlan(ctx, machine, t, sentPlan{Steps: plan.Steps})
	default:
		if !accountName.MatchString(t.Review) {
			return errors.New("Fleet doesn't know this choice of review: update Fleet on this Mac first")
		}
		if _, err := accountFolder(r.Home, t.Review); err != nil {
			return err // before waiting for the follower
		}
	}
	t, err := r.withFollowerPlan(ctx, t)
	if err != nil {
		return err
	}
	var mu sync.Mutex
	notes := ""
	_, out, err := r.claude(ctx, machine, t, plan, func(n string) { mu.Lock(); notes = n; mu.Unlock() })
	mu.Lock()
	defer mu.Unlock()
	switch {
	case err != nil:
		return err
	case !out.OK:
		return stoppedEarly(out)
	case notes == "":
		return errors.New("Claude finished without sending its notes")
	case len(plan.Problems) > 0:
		return fmt.Errorf("Fleet can't set up this Mac: %s. Claude says: %s", strings.Join(plan.Problems, "; "), notes)
	}
	return r.sendPlan(ctx, machine, t, sentPlan{Steps: plan.Steps, ClaudeSays: notes})
}

// sendRemoval sends this Mac's cleanup as its plan. Claude isn't started for a removal.
func (r *Runner) sendRemoval(ctx context.Context, machine string, t Task) error {
	plan := RemovalPlan(r.Home, t, t.PairKey)
	if len(plan.Problems) > 0 {
		return fmt.Errorf("Fleet can't clean up this Mac: %s", strings.Join(plan.Problems, "; "))
	}
	return r.sendPlan(ctx, machine, t, sentPlan{Steps: plan.Steps})
}

func (r *Runner) sendPlan(ctx context.Context, machine string, t Task, sent sentPlan) error {
	if sent.Steps == nil {
		sent.Steps = []Step{} // nothing to change is an empty list: the relay refuses null
	}
	text, err := plain(sent)
	if err != nil {
		return err
	}
	digest := Digest("plan", t.Run, machine, "", text)
	r.keep(t.Run, text, digest)
	// If only the answer was lost, the relay may have the plan, and this Mac can still carry it out.
	var refused *Refused
	if _, err := r.Relay(t.Run).SendPlan(ctx, text, digest); errors.As(err, &refused) {
		return err
	}
	return nil
}

// SetUp carries out this Mac's approved steps. Claude isn't started.
func (r *Runner) SetUp(ctx context.Context, machine string, t Task) error {
	d, steps, err := r.doer(machine, t)
	if err != nil {
		return err
	}
	return d.run(ctx, steps, false)
}

// doer is for carrying out this Mac's approved plan, exactly as this Mac sent it.
func (r *Runner) doer(machine string, t Task) (*doer, []Step, error) {
	if err := checkTask(machine, t); err != nil {
		return nil, nil, err
	}
	if t.Kind != "setup" && t.Kind != "remove" && t.Kind != "update" && t.Kind != "forward" {
		return nil, nil, errUnknownKind
	}
	text, _, err := r.approved(t)
	if err != nil {
		return nil, nil, err
	}
	var p sentPlan
	if err := strict([]byte(text), &p); err != nil {
		return nil, nil, errors.New("the approved plan can't be read")
	}
	calls := r.Relay(t.Run)
	g := &Gate{Run: t.Run, Machine: machine, Home: r.Home, Asker: calls, Poll: r.Poll, Wait: r.Wait}
	return &doer{r: r, t: t, gate: g, calls: calls}, p.Steps, nil
}

// Check runs Fleet's own final checks. Claude saying setup worked must never be enough. The follower's
// host key is read again first, in case it changed since it joined.
func (r *Runner) Check(ctx context.Context, machine string, t Task) error {
	if err := r.Join(ctx, machine, t); err != nil {
		return err
	}
	switch {
	case t.Kind == "remove" && t.Role == "follower":
		return FollowerRemoved(r.Home, t.PairKey)
	case t.Kind == "remove" && t.Role == "leader":
		return LeaderRemoved(ctx, r.Checks, r.Home, t.Follower, t.PairKey)
	case t.Kind != "setup" && t.Kind != "update" && t.Kind != "forward":
		return errUnknownKind
	case r.Checks == nil:
		return errNoChecks
	case t.Role == "follower":
		key, err := r.HostKey(ctx)
		if err != nil || t.FollowerHost == nil || keyOf(key) != keyOf(t.FollowerHost.Key) {
			return errors.New("this Mac's SSH host key changed during setup")
		}
		return r.Checks.Follower(t)
	case t.Role == "leader":
		d, steps, err := r.doer(machine, t)
		if err != nil {
			return err
		}
		if err := d.run(ctx, steps, true); err != nil {
			return err
		}
		return r.Checks.Leader(ctx, t)
	}
	return fmt.Errorf("unknown role %q", t.Role)
}

// findClaude finds a tested Claude Code. Without one, it downloads Fleet's pinned copy, but only if an admin
// allowed that for this run. A copy of Fleet's that changed is never replaced.
func (r *Runner) findClaude(ctx context.Context, t Task) (Claude, error) {
	found, err := r.Find(ctx)
	if err == nil || !t.InstallClaude || r.Install == nil || errors.Is(err, errChanged) {
		return found, err
	}
	return r.Install(ctx)
}

// keep remembers a plan before it's sent, in case the relay gets it but its answer is lost. The relay
// gives back only the approved plan's digest, so the text can't come from anywhere else.
func (r *Runner) keep(run, text, digest string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.run != run {
		r.run, r.plans = run, map[string]string{}
	}
	r.plans[digest] = text
}

func (r *Runner) approved(t Task) (text, digest string, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if t.Plan == nil || t.Plan.Status != "approved" {
		return "", "", errors.New("this Mac's plan isn't approved")
	}
	text, ok := r.plans[t.Plan.Digest]
	if r.run != t.Run || !ok {
		return "", "", errors.New("the approved plan isn't one this Mac sent")
	}
	return text, t.Plan.Digest, nil
}

// checkTask refuses a task that isn't clearly for this Mac. The relay checks all this too.
func checkTask(machine string, t Task) error {
	mine := map[string]string{"leader": t.Leader, "follower": t.Follower}[t.Role]
	switch {
	case !runName.MatchString(t.Run):
		return errors.New("the run's id isn't valid")
	case machine == "" || mine != machine || t.Leader == t.Follower:
		return errors.New("the task isn't for this Mac")
	case !safeName.MatchString(t.Leader) || !safeName.MatchString(t.Follower):
		return errors.New("the Macs' names aren't valid")
	case t.FollowerPort < 1 || t.FollowerPort > 65535:
		return errors.New("the follower's port isn't valid")
	case len(t.Folders) == 0 || len(t.Folders) > 10:
		return errors.New("the folders aren't valid")
	}
	for _, f := range t.Folders {
		if !folderName.MatchString(f) {
			return errors.New("the folders aren't valid")
		}
	}
	return nil
}

// claude runs Claude for one phase, with a new gate and a new private socket.
func (r *Runner) claude(ctx context.Context, machine string, t Task, plan Plan, notes func(string)) (*Gate, Outcome, error) {
	fail := func(err error) (*Gate, Outcome, error) { return nil, Outcome{}, err }
	if err := checkTask(machine, t); err != nil {
		return fail(err)
	}
	config := ""
	if t.Review != "" {
		var err error
		if config, err = accountFolder(r.Home, t.Review); err != nil {
			return fail(err)
		}
	}
	found, err := r.findClaude(ctx, t)
	if err != nil {
		return fail(err)
	}
	calls := r.Relay(t.Run)
	inv := Take(ctx, r.Home, t.Folders)
	facts, err := json.Marshal(inv)
	if err != nil {
		return fail(errors.New("the facts about this Mac can't be read"))
	}
	cwd, err := workFolder(r.Home, t.Run)
	if err != nil {
		return fail(err)
	}
	g := &Gate{Run: t.Run, Machine: machine, Home: r.Home, Cwd: cwd, Roots: readable(r.Home, cwd, inv.Projects),
		Phase: Looking, Asker: calls, Poll: r.Poll, Wait: r.Wait}
	rules, prompt, err := r.Instructions(machine, t, plan)
	if err != nil {
		return fail(err)
	}
	own, err := ownRules(r.Home)
	if err != nil {
		return fail(err)
	}
	// The sandbox's rules need the real places: on macOS, the temporary folder's usual path has a link in it.
	agent, err := filepath.EvalSymlinks(r.Agent)
	if err != nil {
		return fail(errors.New("Fleet's agent can't be found"))
	}
	private, err := os.MkdirTemp("", "fo")
	if err != nil {
		return fail(errors.New("the gate's folder can't be made"))
	}
	defer os.RemoveAll(private)
	if private, err = filepath.EvalSymlinks(private); err != nil {
		return fail(errors.New("the gate's folder can't be found"))
	}
	listener, socket, err := Listen(filepath.Join(private, "run"))
	if err != nil {
		return fail(errors.New("the gate's socket can't be made"))
	}

	// The leader's Claude also gets the follower's facts, as the follower's agent reported them.
	if peer, err := parseFollowerPlan(t.FollowerPlan); t.FollowerPlan != "" && err == nil && peer.Facts != nil {
		both, err := json.Marshal(map[string]any{"this_mac": json.RawMessage(facts),
			"follower": map[string]any{"name": t.Follower, "facts": peer.Facts}})
		if err != nil {
			return fail(errors.New("the facts about the follower can't be read"))
		}
		facts = both
	}
	ready := make(chan struct{})
	h := &Handler{Gate: g, Ready: ready, Notes: notes,
		Inventory: func(context.Context) (string, error) { return string(facts), nil }}
	serveCtx, stop := context.WithCancel(ctx)
	defer stop()
	defer listener.Close()
	go Serve(serveCtx, listener, h.Handle)

	out, err := Launch{Claude: found.Path, Agent: agent, Socket: socket, Home: r.Home, Cwd: cwd, Config: config, Phase: Looking,
		Model: r.Model, Rules: rules + own, Prompt: prompt, Budget: Shares[Looking].Budget,
		Limit: Shares[Looking].Limit, Wait: r.Wait, Leftover: r.Leftover}.Start(ctx, r.User, g, ready)
	return g, out, err
}

// withFollowerPlan waits for the follower's plan, which the leader's Claude reviews with its own, and gives
// back the task carrying it.
func (r *Runner) withFollowerPlan(ctx context.Context, t Task) (Task, error) {
	if t.FollowerPlan == "" && r.Current == nil {
		return t, errors.New("the follower's plan can't be fetched")
	}
	ctx, cancel := context.WithTimeout(ctx, r.Wait)
	defer cancel()
	for t.FollowerPlan == "" {
		select {
		case <-ctx.Done():
			return t, errors.New("the follower didn't send its plan in time")
		case <-time.After(keyPoll):
		}
		now, err := r.Current(ctx)
		switch {
		case err != nil:
			continue
		case now == nil || now.Run != t.Run || now.State != "looking":
			return t, errors.New("the run moved on before the follower sent its plan")
		}
		t.FollowerPlan = now.FollowerPlan
	}
	if _, err := parseFollowerPlan(t.FollowerPlan); err != nil {
		return t, err
	}
	return t, nil
}

// pairKey waits for the relay to give the key an admin approved for this run's relay access.
func (r *Runner) pairKey(ctx context.Context, run string) (string, error) {
	if r.Current == nil {
		return "", errors.New("the link's key can't be fetched")
	}
	ctx, cancel := context.WithTimeout(ctx, r.Wait)
	defer cancel()
	for {
		t, err := r.Current(ctx)
		switch {
		case err == nil && (t == nil || t.Run != run || t.State != "setting-up"):
			return "", errors.New("the run moved on before the link's key was approved")
		case err == nil && t.PairKey != "":
			return t.PairKey, nil
		}
		select {
		case <-ctx.Done():
			return "", errors.New("the leader's relay access wasn't approved in time")
		case <-time.After(keyPoll):
		}
	}
}

var keyPoll = 5 * time.Second

// readable is what Claude may read: its own folder, this user's CLAUDE.md, which it already has and may
// need to change, and the files inventory named. Never a whole project or chosen folder: those could hold
// secrets, or a repo that's never part of offloading. Not settings.json either, which can hold secrets.
func readable(home, cwd string, projects []Project) []string {
	files := []string{cwd, filepath.Join(home, ".claude/CLAUDE.md")}
	for _, p := range projects {
		for _, f := range p.Files {
			files = append(files, filepath.Join(home, p.Folder, f))
		}
	}
	return files
}

// workFolder is where Claude runs. It's the same for a whole run, because planned steps name it, and its
// own, because the sandbox lets commands write there.
func workFolder(home, run string) (string, error) {
	dir := filepath.Join(home, ".fleet-offload-setup", run)
	if _, err := Real(dir); err != nil {
		return "", fmt.Errorf("setup's folder can't be used: %w", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", errors.New("setup's folder can't be made")
	}
	for _, d := range []string{filepath.Dir(dir), dir} {
		if err := os.Chmod(d, 0o700); err != nil {
			return "", errors.New("setup's folder can't be made private")
		}
	}
	return dir, nil
}

const maxRules = 128 << 10

// ownRules is this user's CLAUDE.md, which Claude doesn't load by itself during setup. If there is one, it
// must be used, so a problem reading it stops setup.
func ownRules(home string) (string, error) {
	path := filepath.Join(home, ".claude/CLAUDE.md")
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	bad := errors.New("this user's CLAUDE.md can't be read, or is a link or too long")
	if _, err := Real(path); err != nil {
		return "", bad
	}
	f, err := os.Open(path)
	if err != nil {
		return "", bad
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxRules+1))
	if err != nil || len(raw) > maxRules || strings.ContainsRune(string(raw), 0) {
		return "", bad
	}
	return "\n\n# This user's own instructions\n\n" + string(raw), nil
}

// stoppedEarly says why Claude's look ended badly, in Claude's own words when it gave any. Claude Code not
// being signed in on this Mac is the usual one on a Mac new to offload, so it says what to do.
func stoppedEarly(out Outcome) error {
	if out.Said == "" {
		return fmt.Errorf("Claude stopped early (%s). You can start again with another Claude account, or without Claude's review", out.Why)
	}
	if l := strings.ToLower(out.Said); strings.Contains(l, "not logged in") || strings.Contains(l, "/login") {
		return fmt.Errorf("Claude Code isn't signed in on this Mac (%s). Run claude there, sign in with /login, then start again, or start again with another account or without Claude's review", out.Said)
	}
	return fmt.Errorf("Claude stopped early: %s. You can start again with another Claude account, or without Claude's review", strings.TrimRight(out.Said, "."))
}
