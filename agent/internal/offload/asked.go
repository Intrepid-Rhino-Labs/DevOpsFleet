package offload

import (
	"context"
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
	"time"
)

// A port the leader asks for itself (offload run --forward), when the pair's "Allow port forwarding" is on.
// The relay starts a "forward" run and approves its plans itself, but only if they hold nothing but these
// steps: the follower's key line with the new ports (update_pair_key), and the leader's own list of ports it
// shares (allow_forward). The relay fails the run otherwise.

// AsksDir is where the leader's offload leaves its asks, one file each: {"follower", "port"}. The agent
// writes the relay's answer into the same file: {"state", "why"}, state being pending, allowed, busy,
// refused, failed or none. While the relay can't answer, trouble says why, so offload can tell the user
// rather than guess that Fleet isn't running.
const AsksDir = ".cache/offload/forward-asks"

const (
	maxAsks    = 8
	maxAskFile = 4096
)

var askName = regexp.MustCompile(`^[a-z0-9-]{1,32}-[0-9]{4,5}\.json$`)

// Ask is one file in AsksDir.
type Ask struct {
	Follower string `json:"follower"`
	Port     int    `json:"port"`
	Asked    bool   `json:"asked,omitempty"` // the agent sent it to the relay once already
	State    string `json:"state,omitempty"`
	Why      string `json:"why,omitempty"`
	Trouble  string `json:"trouble,omitempty"` // why the relay gave no answer on the last pass
}

// AskRelay is what WatchAsks needs from the relay.
type AskRelay interface {
	AskForward(ctx context.Context, follower string, port int) (state, why string, err error)
	ForwardStatus(ctx context.Context, follower string, port int) (state, why string, err error)
}

// AskForward asks the relay to open port to follower, for this Mac as its leader.
func (c *Client) AskForward(ctx context.Context, follower string, port int) (string, string, error) {
	return c.forwardCall(ctx, "ask-forward", follower, port)
}

// ForwardStatus is where an ask stands.
func (c *Client) ForwardStatus(ctx context.Context, follower string, port int) (string, string, error) {
	return c.forwardCall(ctx, "forward-status", follower, port)
}

func (c *Client) forwardCall(ctx context.Context, op, follower string, port int) (string, string, error) {
	var out struct {
		State string `json:"state"`
		Why   string `json:"why"`
	}
	if err := c.call(ctx, op, map[string]any{"follower": follower, "port": port}, &out); err != nil {
		return "", "", err
	}
	if !slices.Contains([]string{"pending", "allowed", "busy", "refused", "failed", "none"}, out.State) {
		return "", "", errors.New("the relay's reply isn't valid")
	}
	return out.State, cut(out.Why, 300), nil
}

// WatchAsks passes the leader's asks to the relay, and their answers back, until ctx ends.
func WatchAsks(ctx context.Context, home string, relay AskRelay, every time.Duration, logf func(string, ...any)) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		AnswerAsks(ctx, home, relay, logf)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// AnswerAsks does one pass: an ask not yet sent is sent; one sent and still pending, or busy, is asked about
// again; an answered one is left for offload to read and remove.
func AnswerAsks(ctx context.Context, home string, relay AskRelay, logf func(string, ...any)) {
	dir := filepath.Join(home, AsksDir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	if err := ownFolder(dir); err != nil {
		logf("offload: %s isn't this user's own folder, so its asks are ignored", "~/"+AsksDir)
		return
	}
	n := 0
	for _, e := range entries {
		if !askName.MatchString(e.Name()) || n >= maxAsks {
			continue
		}
		n++
		path := filepath.Join(dir, e.Name())
		a, ok := readAsk(path, e.Name())
		if !ok || a.State == "allowed" || a.State == "refused" || a.State == "failed" {
			continue
		}
		var state, why string
		wasAsked := a.Asked
		if !a.Asked || a.State == "busy" || a.State == "none" {
			state, why, err = relay.AskForward(ctx, a.Follower, a.Port)
			a.Asked = true
		} else {
			state, why, err = relay.ForwardStatus(ctx, a.Follower, a.Port)
		}
		var no *Refused
		switch {
		case errors.As(err, &no) && no.Code < 500 && no.Code != 429:
			state, why = "refused", cut(no.Why, 300)
		case err != nil:
			// Asked again on the next pass. Offload is told why it's waiting.
			a.Asked, a.Trouble = wasAsked, cut(err.Error(), 300)
			data, _ := json.Marshal(a)
			if err := replaceFile(path, data); err != nil {
				logf("offload: answering an ask for port %d: %v", a.Port, err)
			}
			continue
		}
		a.State, a.Why, a.Trouble = state, why, ""
		data, _ := json.Marshal(a)
		if err := replaceFile(path, data); err != nil {
			logf("offload: answering an ask for port %d: %v", a.Port, err)
		}
	}
}

func readAsk(path, name string) (Ask, bool) {
	var a Ask
	data, err := ownFile(path, false)
	if err != nil || len(data) > maxAskFile || strict(data, &a) != nil {
		return a, false
	}
	// The name says which follower and port: the file can't ask for anything else.
	if name != fmt.Sprintf("%s-%d.json", a.Follower, a.Port) || !safeName.MatchString(a.Follower) || CheckForwards([]int{a.Port}) != nil {
		return a, false
	}
	return a, true
}

// ForwardPlan is a Mac's whole plan in a forward run.
func ForwardPlan(home string, t Task) Plan {
	var p Plan
	if t.Role == "follower" {
		switch s, err := keyLineStep(linkHome(home), t); {
		case err != nil:
			p.Problems = append(p.Problems, err.Error())
		case s != nil:
			p.Steps = append(p.Steps, *s)
		}
		return p
	}
	s, err := allowForwardStep(home, t)
	if err != nil {
		p.Problems = append(p.Problems, err.Error())
	} else if s != nil {
		p.Steps = append(p.Steps, *s)
	}
	return p
}

// allowForwardStep adds the pair's ports this Mac doesn't share yet to forwards in its offload config, or is
// nil when it shares them all. A pair's ports are set in one place: the relay gives them to both Macs.
func allowForwardStep(home string, t Task) (*Step, error) {
	have, err := sharedPorts(home)
	if err != nil {
		return nil, fmt.Errorf("offload's config can't be read: %v", err)
	}
	var add []string
	for _, port := range t.Forwards {
		if !slices.Contains(have, port) {
			add = append(add, strconv.Itoa(port))
		}
	}
	if len(add) == 0 {
		return nil, nil
	}
	return &Step{Name: "allow_forward", Input: map[string]string{
		"path": "~/" + settingsDir + "/config.json", "adds": strings.Join(add, ",")},
		Why: "Adds the link's new ports to the ports this Mac shares with its jobs (forwards)."}, nil
}

// sharedPorts is forwards in the leader's offload config.
func sharedPorts(home string) ([]int, error) {
	cfg, err := readConfig(home)
	if err != nil {
		return nil, err
	}
	return portsIn(cfg)
}

func portsIn(cfg map[string]any) ([]int, error) {
	v, ok := cfg["forwards"]
	if !ok {
		return nil, nil
	}
	list, ok := v.([]any)
	if !ok {
		return nil, errors.New("its forwards isn't a list of ports")
	}
	var out []int
	for _, x := range list {
		f, ok := x.(float64)
		if !ok || f != float64(int(f)) || CheckForwards([]int{int(f)}) != nil {
			return nil, errors.New("its forwards isn't a list of ports")
		}
		out = append(out, int(f))
	}
	return out, nil
}

// AllowForward adds the run's ports to forwards in the leader's offload config, and never takes one away:
// a port the pair no longer has is refused on the follower anyway. Only the ports in adds, which must all be
// the run's.
func AllowForward(home string, t Task, adds string) (string, error) {
	if (t.Kind != "forward" && t.Kind != "update") || t.Role != "leader" {
		return "", errors.New("that's only for the link's ports")
	}
	var want []int
	for _, s := range strings.Split(adds, ",") {
		p, err := strconv.Atoi(s)
		if err != nil || !slices.Contains(t.Forwards, p) {
			return "", errors.New("the plan's ports aren't the ones the relay gave")
		}
		want = append(want, p)
	}
	path := expand(home, "~/"+settingsDir+"/config.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	if err := ownFolder(filepath.Dir(path)); err != nil {
		return "", fmt.Errorf("~/%s: %w", settingsDir, err)
	}
	cfg, err := readConfig(home)
	if err != nil {
		return "", fmt.Errorf("offload's config can't be read: %v", err)
	}
	have, err := portsIn(cfg)
	if err != nil {
		return "", err
	}
	added := []string{}
	for _, p := range want {
		if !slices.Contains(have, p) {
			have = append(have, p)
			added = append(added, strconv.Itoa(p))
		}
	}
	if len(added) == 0 {
		return "This Mac already shares those ports.", nil
	}
	slices.Sort(have)
	cfg["forwards"] = have
	out, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return "", err
	}
	if _, err := os.Lstat(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	if err := replaceFile(path, append(out, '\n')); err != nil {
		return "", err
	}
	return "This Mac now shares port " + strings.Join(added, ", ") + " with its jobs.", nil
}
