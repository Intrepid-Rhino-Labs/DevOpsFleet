package offload

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

// Fleet's own code makes every change setup needs. Claude only looks, and explains what it finds to the
// admin. Each Mac's steps follow from the pair alone, so Fleet works them out; the admin approves them as
// this Mac's plan. Steps that change ~/.ssh or relay access ask the admin again when they run.

// Step is one change. Input is exactly what it will use, for the admin to read.
type Step struct {
	Name  string            `json:"step"`
	Input map[string]string `json:"input"`
	Why   string            `json:"why"`
	Asks  bool              `json:"asks_again,omitempty"`
	Later bool              `json:"after_both_macs_are_set_up,omitempty"`
}

// Plan is this Mac's steps. If there are problems, it isn't sent: the admin must fix them first.
type Plan struct {
	Steps    []Step   `json:"steps"`
	Problems []string `json:"problems,omitempty"`
}

// sentPlan is what the admin approves: Fleet's steps, and Claude's notes about this Mac.
type sentPlan struct {
	Steps      []Step `json:"steps"`
	ClaudeSays string `json:"claude_says"`
	// Facts is what a follower sends instead of running Claude: the leader's Claude reviews them.
	Facts *Inventory `json:"facts,omitempty"`
}

// followerPlan is the follower's plan as the leader's Claude reviews it. Facts is nil from a follower whose
// agent ran its own Claude (before 0.2.13); the leader then reviews only itself.
type followerPlan struct {
	Steps []Step          `json:"steps"`
	Facts json.RawMessage `json:"facts"`
}

const maxFollowerPlan = 256 << 10

func parseFollowerPlan(text string) (*followerPlan, error) {
	var p followerPlan
	if len(text) > maxFollowerPlan || json.Unmarshal([]byte(text), &p) != nil || len(p.Steps) > 100 {
		return nil, errors.New("the follower's plan isn't one Fleet can read")
	}
	if len(p.Facts) == 0 || string(p.Facts) == "null" {
		p.Facts = nil
	} else if p.Facts[0] != '{' {
		return nil, errors.New("the follower's facts aren't valid")
	}
	return &p, nil
}

// hostKeyText is a host key as a known-hosts file has it: its type and its base64, and nothing else.
var hostKeyText = regexp.MustCompile(`\A[a-z0-9-]+ [A-Za-z0-9+/=]+\z`)

const settingsDir = ".config/offload"

// Each follower has its own known-hosts file and machine list, beside offload's config.
func knownHomeFor(follower string) string {
	return "~/" + settingsDir + "/" + follower + ".known_hosts"
}
func hostsHomeFor(follower string) string { return "~/" + settingsDir + "/" + follower + ".hosts" }

// adminKeys are the key files that control the whole relay.
var adminKeys = []string{"tunnelkit-admin", "tunnelkit-admin.pem"}

// PlanFor works out this Mac's steps, and anything that stops them. It only reads.
func PlanFor(home, bundle string, t Task, relayHost, relayHostKey string) Plan {
	var p Plan
	problem := func(f string, a ...any) { p.Problems = append(p.Problems, fmt.Sprintf(f, a...)) }
	if !plainPath.MatchString(home) {
		problem("this user's home folder has characters offload's settings can't hold")
	}
	if t.Role == "follower" {
		// The pair's key can run anything as this user (a known trade-off of a pair), so this user
		// mustn't hold a key that controls the whole relay.
		for _, admin := range adminKeys {
			if _, err := os.Lstat(filepath.Join(home, ".ssh", admin)); err == nil {
				problem("this Mac holds Fleet's admin key (~/.ssh/%s). The leader could use it, so it can't be a follower", admin)
			}
		}
		home := linkHome(home)
		entry := filepath.Join(home, "offload", "entry.py")
		if data, err := os.ReadFile(entry); err == nil {
			if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != EntrySHA {
				problem("~/offload/entry.py is already there and isn't Fleet's, so it won't be replaced")
			}
		}
		p.Steps = []Step{
			{Name: "install_entry", Input: map[string]string{"path": "~/offload/entry.py", "sha256": EntrySHA},
				Why: "The only command the link's key will be able to run on this Mac."},
			{Name: "allow_pair_key", Asks: true, Input: map[string]string{"path": "~/.ssh/authorized_keys",
				"line": AuthorizedLine(home, "<the key an admin approves for the leader's relay access>", t.Forwards)},
				Why: "Lets the leader's link key reach offload's entry script here. " + runsAs()},
		}
		if t.Primary != nil { // a relay from before a follower could have several leaders doesn't say
			if err := checkPrimary(t); err != nil {
				problem("%v", err)
			} else {
				p.Steps = slices.Insert(p.Steps, 1, primaryStep(*t.Primary)) // before the leader can connect
			}
		}
		return p
	}

	for _, link := range []string{".local/bin/offload", ".local/share/fleet-offload/current"} {
		if st, err := os.Lstat(filepath.Join(home, link)); err == nil && st.Mode()&fs.ModeSymlink == 0 {
			problem("~/%s isn't a link, so it won't be replaced", link)
		}
	}
	if !safeName.MatchString(relayHost) || !hostKeyText.MatchString(keyOf(relayHostKey)) {
		problem("this agent's relay settings aren't usable")
	}
	if !safeName.MatchString(t.Follower) {
		problem("the follower's name can't be part of a file name")
		return p
	}
	if t.FollowerHost == nil || !hostKeyText.MatchString(keyOf(t.FollowerHost.Key)) || !safeName.MatchString(t.FollowerHost.Login) {
		problem("the follower hasn't given its host key and login")
		return p
	}
	keyHome := keyHomeFor(t.Follower)
	if _, err := os.Lstat(expand(home, keyHome)); err == nil {
		if _, err := ownFile(expand(home, keyHome), true); err != nil {
			problem("%s is already there and can't be used: %v", keyHome, err)
		}
	}
	p.Steps = []Step{
		withSkill(home, Step{Name: "install_offload", Input: map[string]string{"command": "~/.local/bin/offload", "tree": OffloadTree},
			Why: "Fleet's own copy of offload, checked against this tree."}),
		{Name: "make_pair_key", Asks: true, Input: map[string]string{"path": keyHome},
			Why: "The link's SSH key. If it's already there from an earlier run, it's used again. The private key never leaves this Mac."},
		{Name: "request_relay_access", Asks: true, Input: map[string]string{"key": "<the link key's public half>",
			"port": strconv.Itoa(t.FollowerPort)}, Why: "Lets the link key reach only the follower's SSH port on the relay."},
	}
	files := []struct{ home, content string }{
		{knownHomeFor(t.Follower), fmt.Sprintf("%s %s\n[localhost]:%d %s\n", relayHost, keyOf(relayHostKey), t.FollowerPort, keyOf(t.FollowerHost.Key))},
		{hostsHomeFor(t.Follower), fmt.Sprintf("%s %s %s %d\n", t.Follower, relayHost, t.FollowerHost.Login, t.FollowerPort)},
	}
	config, err := mergedConfig(home, t)
	if err != nil {
		problem("~/%s/config.json: %v", settingsDir, err)
	} else {
		files = append(files, struct{ home, content string }{"~/" + settingsDir + "/config.json", config})
	}
	for _, f := range files {
		s, err := writeStep(home, f.home, f.content, t.Run)
		if err != nil {
			problem("%s: %v", f.home, err)
			continue
		}
		p.Steps = append(p.Steps, s)
	}
	p.Steps = append(p.Steps, offloadSteps()...)
	return p
}

// withSkill has an install_offload step install offload's skill too, and says so to whoever approves it.
func withSkill(home string, s Step) Step {
	switch linked, free := skillState(home); {
	case linked:
	case free:
		s.Input["skill"] = skillHome
		s.Why += " Its skill tells this user's Claude sessions to work in parallel and send heavy commands to followers."
	default:
		s.Why += " Its skill isn't installed: " + skillHome + " is already there and isn't Fleet's."
	}
	return s
}

// offloadSteps run once both Macs are set up: offload's own setup of the follower, over the pair's connection.
func offloadSteps() []Step {
	return []Step{
		{Name: "offload", Later: true, Input: map[string]string{"command": "offload setup"},
			Why: "Installs offload's pinned tools on the follower, over the link's connection."},
		{Name: "offload", Later: true, Input: map[string]string{"command": "offload sync-instructions"},
			Why: "Copies this user's Claude instructions to the follower, as every offload job does."},
	}
}

// UpdatePlan is a set-up pair's update to the offload this Fleet bundles: on the leader, offload itself if
// it's from an earlier Fleet, then offload's setup of the follower again for any new pinned tools; on the
// follower, the entry script if it's from an earlier Fleet. Nothing else changes: no key, access or settings.
func UpdatePlan(home string, t Task) Plan {
	var p Plan
	problem := func(f string, a ...any) { p.Problems = append(p.Problems, fmt.Sprintf(f, a...)) }
	if t.Role == "follower" {
		home := linkHome(home)
		data, err := os.ReadFile(filepath.Join(home, "offload", "entry.py"))
		switch sum := sha256.Sum256(data); {
		case errors.Is(err, fs.ErrNotExist):
			p.Steps = append(p.Steps, Step{Name: "install_entry", Input: map[string]string{"path": "~/offload/entry.py", "sha256": EntrySHA},
				Why: "The only command the link's key can run on this Mac. It's missing, so it's put back."})
		case err != nil:
			problem("~/offload/entry.py can't be read: %v", err)
		case hex.EncodeToString(sum[:]) == EntrySHA:
		case pastEntry(data):
			p.Steps = append(p.Steps, Step{Name: "update_entry", Input: map[string]string{"path": "~/offload/entry.py",
				"replaces_sha256": hex.EncodeToString(sum[:]), "sha256": EntrySHA},
				Why: "Replaces the entry script an earlier Fleet installed with this Fleet's. It's still the only command the link's key can run here."})
		default:
			problem("~/offload/entry.py isn't one Fleet installed, so it won't be replaced")
		}
		switch s, err := keyLineStep(home, t); {
		case err != nil:
			problem("%v", err)
		case s != nil:
			p.Steps = append(p.Steps, *s)
		}
		return p
	}
	for _, link := range []string{".local/bin/offload", ".local/share/fleet-offload/current"} {
		if st, err := os.Lstat(filepath.Join(home, link)); err == nil && st.Mode()&fs.ModeSymlink == 0 {
			problem("~/%s isn't a link, so it won't be replaced", link)
		}
	}
	if !safeName.MatchString(t.Follower) {
		problem("the follower's name can't be part of a file name")
		return p
	}
	// The relay's own update never adds the skill: a person approves that.
	skill := func(s Step) Step {
		if t.Auto {
			return s
		}
		return withSkill(home, s)
	}
	switch tree := installedTree(home); {
	case tree == OffloadTree:
		if _, free := skillState(home); free && !t.Auto {
			p.Steps = append(p.Steps, skill(Step{Name: "install_offload", Input: map[string]string{"command": "~/.local/bin/offload",
				"tree": OffloadTree}, Why: "This Fleet's copy of offload is already installed, without its skill."}))
		}
	case tree == "" || fleets(home, tree):
		p.Steps = append(p.Steps, skill(Step{Name: "install_offload", Input: map[string]string{"command": "~/.local/bin/offload",
			"tree": OffloadTree, "replaces": orNone(tree)}, Why: "This Fleet's copy of offload, checked against this tree, in place of the one installed before."}))
	case t.Auto:
		// Left as it is: it isn't Fleet's, and may be newer. Only a person can ask for it to be replaced.
	default:
		p.Steps = append(p.Steps, skill(Step{Name: "install_offload", Input: map[string]string{"command": "~/.local/bin/offload",
			"tree": OffloadTree, "replaces": tree, "not_fleets": "yes"},
			Why: "This Fleet's copy of offload in place of one Fleet didn't install, which may be newer. Deny this if that copy should stay."}))
	}
	p.Steps = append(p.Steps, offloadSteps()...)
	switch s, err := allowForwardStep(home, t); {
	case err != nil:
		problem("%v", err)
	case s != nil:
		p.Steps = append(p.Steps, *s)
	}
	return p
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

// mergedConfig is offload's config with this pair's follower added, keeping every other follower and
// setting there. A config from before a leader could have several followers is moved to the new layout.
func mergedConfig(home string, t Task) (string, error) {
	cfg, err := readConfig(home)
	if err != nil {
		return "", err
	}
	followers, err := followersOf(cfg)
	if err != nil {
		return "", err
	}
	followers[t.Follower] = map[string]any{"key": keyHomeFor(t.Follower), "relay_user": RelayLogin, "entry": true,
		"known_hosts": knownHomeFor(t.Follower), "hosts": hostsHomeFor(t.Follower)}
	names, _ := cfg["names"].(map[string]any)
	if names == nil {
		names = map[string]any{}
	}
	// offload names each follower itself, as it sends it a job.
	names["leader"], names["leader_full"] = t.Leader, t.Leader
	// The pair's folders are added to the ones offload already copies from, never put in their place:
	// narrowing them would refuse other sessions' jobs from folders the user allowed before.
	tops := []any{}
	seen := map[string]bool{}
	if old, ok := cfg["tops"]; ok {
		list, ok := old.([]any)
		if !ok {
			return "", errors.New("its tops isn't a list of folder names")
		}
		for _, v := range list {
			name, ok := v.(string)
			if !ok || !safeName.MatchString(name) {
				return "", fmt.Errorf("its tops has %v, which isn't a folder name", v)
			}
			if !seen[name] {
				seen[name] = true
				tops = append(tops, name)
			}
		}
	}
	for _, name := range t.Folders {
		if !seen[name] {
			seen[name] = true
			tops = append(tops, name)
		}
	}
	cfg["followers"], cfg["names"], cfg["tops"] = followers, names, tops
	delete(cfg, "connection")
	delete(cfg, "machine")
	out, err := json.MarshalIndent(cfg, "", "  ")
	return string(out) + "\n", err
}

// readConfig is offload's config, or an empty one if there's none.
func readConfig(home string) (map[string]any, error) {
	cfg := map[string]any{}
	path := expand(home, "~/"+settingsDir+"/config.json")
	if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
		return cfg, nil
	}
	data, err := ownFile(path, false)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, &cfg); err != nil || cfg == nil {
		return nil, errors.New("it isn't valid JSON")
	}
	return cfg, nil
}

// followersOf is the config's followers by name, with the one pair of the old layout among them.
func followersOf(cfg map[string]any) (map[string]any, error) {
	out := map[string]any{}
	if v, ok := cfg["followers"]; ok {
		list, ok := v.(map[string]any)
		if !ok {
			return nil, errors.New("its followers isn't a list of Macs")
		}
		for name, conn := range list {
			if _, ok := conn.(map[string]any); !ok || !safeName.MatchString(name) {
				return nil, fmt.Errorf("its followers has %q, which isn't a Mac's settings", name)
			}
			out[name] = conn
		}
	}
	if legacyConnection(cfg) {
		machine, _ := cfg["machine"].(string)
		if !safeName.MatchString(machine) {
			return nil, errors.New("its machine isn't a Mac's name")
		}
		if _, there := out[machine]; !there {
			out[machine] = cfg["connection"]
		}
	}
	return out, nil
}

// writeStep writes one of offload's settings files. If one is there, it's backed up, and it must still be
// exactly what it was when the plan was made.
func writeStep(home, at, content, run string) (Step, error) {
	s := Step{Name: "write_file", Input: map[string]string{"path": at, "content": content},
		Why: "Offload's settings for this link."}
	path := expand(home, at)
	if _, err := os.Lstat(path); err == nil {
		data, err := ownFile(path, false)
		if err != nil {
			return s, err
		}
		if string(data) == content {
			s.Why += " It's already like this."
		}
		sum := sha256.Sum256(data)
		s.Input["replaces_sha256"] = hex.EncodeToString(sum[:])
		// Each run's backup has a name of its own, so a later run never replaces the user's original.
		s.Input["backup"] = at + ".before-fleet-" + run
		if _, err := os.Lstat(expand(home, s.Input["backup"])); err == nil {
			return s, errors.New("its backup is already there")
		}
	}
	return s, nil
}

// doer carries out approved steps for one run.
type doer struct {
	r     *Runner
	t     Task
	gate  *Gate // only for asking the admin
	calls Calls
}

func (d *doer) run(ctx context.Context, steps []Step, later bool) error {
	for i, s := range steps {
		if s.Later != later {
			continue
		}
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("stopped before step %d", i+1)
		}
		text, err := d.do(ctx, s)
		if err != nil {
			return fmt.Errorf("step %d (%s): %w", i+1, s.Name, err)
		}
		_, _ = d.calls.Report(ctx, "result", fmt.Sprintf("Step %d (%s): %s", i+1, s.Name, text))
	}
	return nil
}

func (d *doer) ask(ctx context.Context, s Step, input map[string]string) error {
	body, err := json.Marshal(input)
	if err != nil {
		return err
	}
	text, err := plain(Action{"fleet:" + s.Name, body, d.r.Home, s.Why})
	if err != nil {
		return err
	}
	return decision(ctx, d.calls, d.gate, "action", text)
}

func (d *doer) do(ctx context.Context, s Step) (string, error) {
	home := d.r.Home
	if d.t.Role == "follower" {
		home = linkHome(home)
	}
	switch s.Name {
	case "install_offload":
		text, err := InstallOffload(home, d.r.Bundle)
		if err != nil || s.Input["skill"] == "" {
			return text, err
		}
		skill, err := InstallSkill(home)
		if err != nil {
			return "", err
		}
		return text + " " + skill, nil
	case "install_entry":
		return InstallEntry(home, d.r.Bundle)
	case "update_entry":
		if d.t.Kind != "update" {
			return "", errors.New("that's only for an update")
		}
		return UpdateEntry(home, d.r.Bundle)
	case "set_primary":
		// Only on the follower, and only the leader the relay names for this run.
		if d.t.Role != "follower" || checkPrimary(d.t) != nil || s.Input["primary"] != *d.t.Primary {
			return "", errors.New("the plan's primary leader isn't this run's")
		}
		return SetPrimary(home, *d.t.Primary)
	case "update_pair_key":
		// Only in an update, only the key the relay holds for this pair, and only the ports the relay gives now.
		key := d.t.PairKey
		if (d.t.Kind != "update" && d.t.Kind != "forward") || !ed25519Key.MatchString(key) {
			return "", errors.New("that's only for an update")
		}
		if s.Input["line"] != AuthorizedLine(home, key, d.t.Forwards) {
			return "", errors.New("the plan's line isn't this link's key with its ports")
		}
		if err := d.ask(ctx, s, s.Input); err != nil {
			return "", err
		}
		return ReplacePairKey(home, key, d.t.Forwards, s.Input["backup"])
	case "allow_forward":
		return AllowForward(home, d.t, s.Input["adds"])
	case "make_pair_key":
		path := PairKeyPath(home, d.t.Follower)
		if _, err := os.Lstat(path); err == nil {
			if _, err := ownFile(path, true); err != nil {
				return "", fmt.Errorf("the link key there can't be used: %v", err)
			}
			if err := d.ask(ctx, s, map[string]string{"path": keyHomeFor(d.t.Follower), "uses": "the key already there"}); err != nil {
				return "", err
			}
			return "The link key already there is used.", nil
		}
		if err := d.ask(ctx, s, s.Input); err != nil {
			return "", err
		}
		key, err := MakePairKey(ctx, home, d.t.Follower)
		if err != nil {
			return "", err
		}
		return "Made the link key " + key, nil
	case "request_relay_access":
		key, err := pairPublicKey(ctx, d.r.Checks, PairKeyPath(home, d.t.Follower))
		if err != nil {
			return "", err
		}
		text, err := plain(map[string]any{"key": key, "port": d.t.FollowerPort})
		if err != nil {
			return "", err
		}
		if err := decision(ctx, d.calls, d.gate, "relay-access", text); err != nil {
			return "", err
		}
		return "The relay now lets the link key reach the follower.", nil
	case "allow_pair_key":
		done := d.gate.wait()
		key, err := d.r.pairKey(ctx, d.t.Run)
		done()
		if err != nil {
			return "", err
		}
		if !ed25519Key.MatchString(key) {
			return "", errors.New("the relay's key for this link isn't a bare ed25519 key")
		}
		if err := d.ask(ctx, s, map[string]string{"path": s.Input["path"], "line": AuthorizedLine(home, key, d.t.Forwards)}); err != nil {
			return "", err
		}
		if err := ctx.Err(); err != nil {
			return "", errors.New("stopped")
		}
		return AllowPairKey(home, key, d.t.Forwards)
	case "write_file":
		return writeFile(home, s.Input)
	case "remove_pair_key", "delete_pair_key":
		// Only for a removal, and only the key the relay holds for this pair, never one from the plan alone.
		key := d.t.PairKey
		if d.t.Kind != "remove" || !ed25519Key.MatchString(key) {
			return "", errors.New("that's only for removing a link")
		}
		if s.Name == "remove_pair_key" {
			if _, ok := fleetPorts(home, key, s.Input["line"]); !ok {
				return "", errors.New("the plan's key isn't this link's")
			}
			if err := d.ask(ctx, s, s.Input); err != nil {
				return "", err
			}
			return RemovePairKey(home, key, s.Input["backup"])
		}
		if s.Input["key"] != key {
			return "", errors.New("the plan's key isn't this link's")
		}
		if err := d.ask(ctx, s, s.Input); err != nil {
			return "", err
		}
		return DeletePairKey(ctx, d.r.Checks, home, d.t.Follower, key)
	case "offload":
		args := map[string][]string{"offload setup": {"setup"}, "offload sync-instructions": {"sync-instructions"}}[s.Input["command"]]
		if args == nil || d.r.Checks == nil || d.r.Checks.Exec == nil {
			return "", errors.New("Fleet can't run that")
		}
		// Only this pair's follower, never the leader's others.
		args = append(append([]string{}, args...), "--on", d.t.Follower)
		out, errOut, code := d.r.Checks.Exec(ctx, filepath.Join(home, ".local", "bin", "offload"), args...)
		if code != 0 {
			// Waiting for a person isn't a failure. The checks at the end ask again, and report what's left.
			if _, ok := needsYou(out, code, d.t.Follower); !ok || args[0] != "setup" {
				return "", fmt.Errorf("it failed (%d): %s", code, tail(errOut+out))
			}
		}
		return tail(out), nil
	}
	return "", fmt.Errorf("Fleet doesn't know the step %q", s.Name)
}

// pairPublicKey is the pair key's public half, read from the private key itself.
func pairPublicKey(ctx context.Context, c *Checks, path string) (string, error) {
	if c == nil || c.Exec == nil {
		return "", errors.New("the link key can't be read")
	}
	out, _, code := c.Exec(ctx, "/usr/bin/ssh-keygen", "-y", "-P", "", "-f", path)
	key := keyOf(out)
	if code != 0 || !ed25519Key.MatchString(key) {
		return "", errors.New("the link key can't be read")
	}
	return key, nil
}

func writeFile(home string, in map[string]string) (string, error) {
	at, content := in["path"], in["content"]
	path := expand(home, at)
	if !strings.HasPrefix(at, "~/"+settingsDir+"/") || filepath.Dir(path) != filepath.Join(home, settingsDir) {
		return "", errors.New("Fleet writes only offload's own settings")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	if err := ownFolder(filepath.Dir(path)); err != nil {
		return "", fmt.Errorf("~/%s: %w", settingsDir, err)
	}
	old, err := ownFile(path, false)
	_, missing := os.Lstat(path)
	switch {
	case in["replaces_sha256"] == "" && missing == nil:
		return "", errors.New("it appeared after the plan was made, so it wasn't replaced")
	case in["replaces_sha256"] != "" && err != nil:
		return "", errors.New("it changed after the plan was made, so it wasn't replaced")
	case in["replaces_sha256"] != "":
		if sum := sha256.Sum256(old); hex.EncodeToString(sum[:]) != in["replaces_sha256"] {
			return "", errors.New("it changed after the plan was made, so it wasn't replaced")
		}
		if bytes.Equal(old, []byte(content)) {
			return "It was already like this.", nil
		}
		backup := expand(home, in["backup"])
		if filepath.Dir(backup) != filepath.Dir(path) {
			return "", errors.New("the backup isn't beside it")
		}
		// Never replaces a file, and never writes through a link.
		f, err := os.OpenFile(backup, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
		if err != nil {
			return "", fmt.Errorf("the backup can't be made: %w", err)
		}
		if _, err := f.Write(old); err != nil {
			f.Close()
			return "", err
		}
		if err := f.Close(); err != nil {
			return "", err
		}
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".fleet.")
	if err != nil {
		return "", err
	}
	defer os.Remove(f.Name())
	if _, err := f.WriteString(content); err != nil {
		f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return "", err
	}
	return "Wrote " + at + ".", nil
}

// tail is the end of a program's output, short enough for a report.
func tail(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 2000 {
		s = "…" + s[len(s)-2000:]
	}
	return s
}
