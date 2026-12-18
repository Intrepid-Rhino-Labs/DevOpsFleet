package offload

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Phase is what Claude is doing. Claude only ever looks: Fleet's own code makes every change.
type Phase int

const Looking Phase = 0

// Asker gets an admin's decision. Ask sends a request, and Take returns its state: "pending",
// "approved" (given out once), or anything else, which means no.
type Asker interface {
	Ask(ctx context.Context, request, kind, text, digest string) (string, error)
	Take(ctx context.Context, request, digest string) (string, error)
}

// Gate decides on everything Claude wants to do in one run. Anything it can't be sure about is denied.
type Gate struct {
	Run, Machine, Home, Cwd string
	Roots                   []string // what Claude may read
	Phase                   Phase
	Asker                   Asker
	Poll                    time.Duration // between checks for a decision
	Wait                    time.Duration // how long to wait for one

	mu   sync.Mutex
	seen map[string]bool // tool uses already decided

	clock  sync.Mutex
	asking int           // decisions an admin is being waited for
	since  time.Time     // when the first of those began
	waited time.Duration // all the earlier waits
}

// Waited is how long this run has spent waiting for an admin, which doesn't count toward its time limit.
func (g *Gate) Waited() time.Duration {
	g.clock.Lock()
	defer g.clock.Unlock()
	if g.asking > 0 {
		return g.waited + time.Since(g.since)
	}
	return g.waited
}

func (g *Gate) wait() (done func()) {
	g.clock.Lock()
	defer g.clock.Unlock()
	if g.asking++; g.asking == 1 {
		g.since = time.Now()
	}
	return func() {
		g.clock.Lock()
		defer g.clock.Unlock()
		if g.asking--; g.asking == 0 {
			g.waited += time.Since(g.since)
		}
	}
}

// tools is every tool Claude may use in each phase. Any other is denied without asking.
var tools = map[Phase]map[string]bool{
	Looking: {"Read": true, "Glob": true, "Grep": true, "mcp__fleet__inventory": true,
		"mcp__fleet__submit_plan": true},
}

// toolUse is how Claude names one tool use.
var toolUse = regexp.MustCompile(`\A[A-Za-z0-9_-]{1,100}\z`)

func strict(raw []byte, into any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	return d.Decode(into)
}

// Decide returns nil if Claude may use tool with exactly this input, once. Otherwise it returns why not.
// use is Claude's id for the tool use, which is also how its result is matched.
func (g *Gate) Decide(ctx context.Context, use, tool string, raw []byte) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = errors.New("the gate failed, so this was denied")
		}
	}()
	// One at a time: two at once could both be taken for the same step.
	g.mu.Lock()
	defer g.mu.Unlock()
	if !toolUse.MatchString(use) || g.seen[use] {
		return errors.New("this tool use has no id, or was already decided")
	}
	if g.seen == nil {
		g.seen = map[string]bool{}
	}
	g.seen[use] = true
	if !tools[g.Phase][tool] {
		return fmt.Errorf("%s can't be used in this phase", tool)
	}
	input, err := Canonical(raw)
	if err != nil {
		return fmt.Errorf("the input %w", err)
	}
	if strings.ContainsRune(input, 0) || strings.Contains(input, `\u0000`) {
		return errors.New("the input has a zero byte")
	}
	path, change, err := g.target(tool, input)
	if err != nil {
		return err
	}
	if change {
		return errors.New("Claude can't change anything during setup")
	}
	if !strings.HasPrefix(tool, "mcp__fleet__") && !Readable(g.Home, g.Roots, path) {
		return errors.New("that can't be read during setup")
	}
	return nil
}

// target is the place tool would read or change, with no links in it, and whether it's a change.
func (g *Gate) target(tool, input string) (path string, change bool, err error) {
	var in struct {
		FilePath *string `json:"file_path"`
		Path     *string `json:"path"`
		Pattern  *string `json:"pattern"`
		Glob     *string `json:"glob"`
		Command  *string `json:"command"`
		Outside  any     `json:"dangerouslyDisableSandbox"`
		Detached any     `json:"run_in_background"`
	}
	if err := json.Unmarshal([]byte(input), &in); err != nil {
		return "", false, errors.New("the input isn't in the form this tool uses")
	}
	if err := exactNames(input); err != nil {
		return "", false, err
	}
	switch tool {
	case "mcp__fleet__inventory":
		if input != "{}" {
			return "", false, errors.New("inventory takes no input")
		}
		return "", false, nil
	case "mcp__fleet__submit_plan":
		return "", false, nil // the admin decides on what it sends
	case "Edit", "Write", "Read":
		if in.FilePath == nil {
			return "", false, errors.New("there's no file path")
		}
		path, err = Real(*in.FilePath)
		return path, tool != "Read", err
	}
	// Glob and Grep: always in a named folder, with patterns that can't lead out of it.
	if in.Path == nil {
		return "", false, errors.New("searches must name a folder")
	}
	patterns := []*string{in.Glob}
	if tool == "Glob" {
		patterns = append(patterns, in.Pattern)
	}
	for _, p := range patterns {
		if p != nil && (strings.HasPrefix(*p, "/") || strings.HasPrefix(*p, "~") || strings.Contains(*p, "..")) {
			return "", false, errors.New("a search can't leave its folder")
		}
	}
	path, err = Real(*in.Path)
	return path, false, err
}

// exactNames refuses names that differ from the ones target reads only by case. Go's decoder would
// accept them, but Claude's tools might not read them the same way.
func exactNames(input string) error {
	var all map[string]json.RawMessage
	if err := json.Unmarshal([]byte(input), &all); err != nil {
		return err
	}
	for name := range all {
		for _, known := range []string{"file_path", "path", "pattern", "glob", "command",
			"dangerouslyDisableSandbox", "run_in_background"} {
			if name != known && strings.EqualFold(name, known) {
				return fmt.Errorf("%q isn't a name this tool uses", name)
			}
		}
	}
	return nil
}

// decision asks an admin about exactly text, and returns nil only for an approval given out in time.
func decision(ctx context.Context, asker Asker, g *Gate, kind, text string) error {
	defer g.wait()()
	ctx, cancel := context.WithTimeout(ctx, g.Wait)
	defer cancel()
	var id [8]byte
	if _, err := rand.Read(id[:]); err != nil {
		return errors.New("couldn't ask for approval")
	}
	request := hex.EncodeToString(id[:])
	digest := Digest(kind, g.Run, g.Machine, request, text)
	status, err := asker.Ask(ctx, request, kind, text, digest)
	for {
		if err != nil {
			return errors.New("no answer from the relay, so this was denied")
		}
		if status != "pending" {
			break
		}
		select {
		case <-ctx.Done():
			return errors.New("nobody approved this in time")
		case <-time.After(g.Poll):
		}
		status, err = asker.Take(ctx, request, digest)
		if err == nil && status == "approved" {
			if ctx.Err() != nil {
				return errors.New("nobody approved this in time")
			}
			return nil
		}
	}
	return errors.New("the admin didn't approve this") // including "approved" from Ask, which only Take gives out
}

// publicKey is what the relay accepts: nothing before the key type, and nothing after the key.
var publicKey = regexp.MustCompile(`\Assh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}\z`)
