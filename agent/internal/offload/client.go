package offload

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/term"
)

// Task is what the relay says this Mac should be doing.
type Task struct {
	Run          string   `json:"run"`
	Kind         string   `json:"kind"`
	State        string   `json:"state"`
	Role         string   `json:"role"`
	Leader       string   `json:"leader"`
	Follower     string   `json:"follower"`
	Folders      []string `json:"folders"`
	Docker       bool     `json:"docker"`
	FollowerPort int      `json:"follower_port"`
	// Forwards are the follower's loopback ports the pair's key may listen on (forward.go).
	Forwards []int `json:"forwards"`
	// Auto: the relay started this update and approves its plans itself, so it may only do what an update
	// from an earlier Fleet's offload needs.
	Auto         bool `json:"auto"`
	FollowerHost *struct {
		Key   string `json:"key"`
		Login string `json:"login"`
	} `json:"follower_host"` // what the follower's agent gave the relay
	PairKey       string `json:"pair_key"`       // the leader's key, once an admin has approved its relay access
	InstallClaude bool   `json:"install_claude"` // an admin allowed Fleet to download its pinned Claude Code
	// Review is noReview when a person chose to set up without Claude's review of the plans, or the id of the Account
	// they chose for it.
	Review string `json:"review"`
	// Primary is the leader whose instruction files the follower keeps in ~/.claude after this run, "" for none.
	// nil: this run doesn't change it. An update that has it does only that.
	Primary *string `json:"primary"`
	// FollowerPlan is the follower's plan text, given to the leader while looking once the follower sent it:
	// the leader's Claude writes the notes for both Macs.
	FollowerPlan string `json:"follower_plan"`
	Plan         *struct {
		Status string `json:"status"`
		Digest string `json:"digest"`
	} `json:"plan"`
}

// Client talks to the relay with this Mac's agent key. Boot is new each time the agent starts: the relay
// ends a run whose agent restarted, so nothing is done twice.
type Client struct {
	url, key, boot string
	http           *http.Client
	// Limits, when set, keeps the limits this Mac's owner set on its jobs, which come with each task call.
	Limits *Limits
}

// NewClient makes a client for the relay's dashboard address, which must be https.
func NewClient(dashboard, key string) (*Client, error) {
	if !strings.HasPrefix(dashboard, "https://") || key == "" {
		return nil, errors.New("offload needs an https relay address and an agent key")
	}
	return newClient(dashboard, key, &http.Client{})
}

func newClient(dashboard, key string, base *http.Client) (*Client, error) {
	var boot [16]byte
	if _, err := rand.Read(boot[:]); err != nil {
		return nil, err
	}
	h := *base
	h.Timeout = 90 * time.Second // the relay can take a minute to open access
	// A redirect is the sign-in page or a mistake: never an answer, and never somewhere to send the key.
	h.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &Client{url: strings.TrimRight(dashboard, "/") + "/api/agent/offload", key: key, boot: hex.EncodeToString(boot[:]), http: &h}, nil
}

const maxReply = 1 << 20

func (c *Client) call(ctx context.Context, op string, body map[string]any, out any) error {
	all := map[string]any{"op": op, "boot": c.boot}
	for k, v := range body {
		all[k] = v
	}
	// Go's usual escapes are fine here: the relay reads the same text back, and digests cover that text.
	raw, err := json.Marshal(all)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(term.AgentKeyHeader, c.key)
	res, err := c.http.Do(req)
	if err != nil {
		return errors.New("the relay can't be reached") // the full error could hold the address
	}
	defer res.Body.Close()
	reply, err := io.ReadAll(io.LimitReader(res.Body, maxReply+1))
	if err != nil || len(reply) > maxReply {
		return errors.New("the relay's reply was cut off or too long")
	}
	if res.StatusCode != http.StatusOK {
		var e struct{ Error string }
		if json.Unmarshal(reply, &e) != nil || e.Error == "" {
			e.Error = "no reason given"
		}
		return &Refused{res.StatusCode, e.Error}
	}
	if err := json.Unmarshal(reply, out); err != nil {
		return errors.New("the relay's reply isn't valid")
	}
	return nil
}

// Refused is the relay saying no.
type Refused struct {
	Code int
	Why  string
}

func (r *Refused) Error() string { return fmt.Sprintf("the relay refused (%d): %s", r.Code, r.Why) }

// Task is nil when there's nothing to do.
func (c *Client) Task(ctx context.Context) (machine string, task *Task, err error) {
	var out struct {
		Machine string          `json:"machine"`
		Task    *Task           `json:"task"`
		Limits  json.RawMessage `json:"limits"`
	}
	var say map[string]any
	if c.Limits != nil {
		say = c.Limits.say()
	}
	if err := c.call(ctx, "task", say, &out); err != nil {
		return "", nil, err
	}
	if out.Machine == "" || (out.Task != nil && out.Task.Run == "") {
		return "", nil, errors.New("the relay's reply isn't valid")
	}
	if c.Limits != nil {
		c.Limits.take(out.Limits)
	}
	return out.Machine, out.Task, nil
}

// Run is one run's calls.
type Run struct {
	*Client
	ID string
}

func (r Run) status(ctx context.Context, op string, body map[string]any) (string, error) {
	body["run"] = r.ID
	var out struct{ Status, State string }
	if err := r.call(ctx, op, body, &out); err != nil {
		return "", err
	}
	if op == "report" || op == "identify" {
		return out.State, nil
	}
	if out.Status == "" {
		return "", errors.New("the relay's reply isn't valid")
	}
	return out.Status, nil
}

func (r Run) Ask(ctx context.Context, request, kind, text, digest string) (string, error) {
	return r.status(ctx, "request", map[string]any{"request": request, "kind": kind, "text": text, "digest": digest})
}

func (r Run) Take(ctx context.Context, request, digest string) (string, error) {
	return r.status(ctx, "take", map[string]any{"request": request, "digest": digest})
}

// Identify gives the relay this follower's SSH host key and login name. The relay ends the run if they've
// changed, so anything but a run that's still going is an error.
func (r Run) Identify(ctx context.Context, key, login string) error {
	state, err := r.status(ctx, "identify", map[string]any{"key": key, "login": login})
	if err == nil && !slices.Contains([]string{"waiting", "looking", "planned", "setting-up", "checking"}, state) {
		err = errors.New("the relay ended the run")
	}
	return err
}

// SendPlan sends this Mac's plan for approval.
func (r Run) SendPlan(ctx context.Context, text, digest string) (string, error) {
	return r.status(ctx, "plan", map[string]any{"text": text, "digest": digest})
}

// Report says how this Mac is getting on: "note", "result", "set-up", "checked" or "failed".
func (r Run) Report(ctx context.Context, what, text string) (string, error) {
	return r.status(ctx, "report", map[string]any{"what": what, "text": text})
}
