package offload

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// The seam between the relay and the agent: the real relay (the Go relay, in seam_gorelay_test.go) and
// this agent's real client, driver and phases for both Macs of a pair, through a port the leader asks
// for. Each side's own tests pass with fakes of the other; this is where they meet. Only Fleet's final checks
// are replaced, since they need offload installed and an SSH server: the test checks the files instead.

type harness struct {
	URL   string            `json:"url"`
	Pair  string            `json:"pair"`
	Admin map[string]string `json:"admin"`
	Keys  map[string]string `json:"keys"`
}

func (h harness) admin(t *testing.T, method, path string, body any, out any) {
	t.Helper()
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequest(method, h.URL+path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range h.Admin {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		var e bytes.Buffer
		e.ReadFrom(res.Body)
		t.Fatalf("%s %s: %d %s", method, path, res.StatusCode, e.String())
	}
	if out != nil {
		if err := json.NewDecoder(res.Body).Decode(out); err != nil {
			t.Fatal(err)
		}
	}
}

// checkedFiles is the real phases with Fleet's final checks replaced by a look at what the run changed.
type checkedFiles struct {
	*Runner
	t *testing.T
}

func (c checkedFiles) Check(ctx context.Context, machine string, t Task) error {
	if t.Role == "follower" {
		data, err := os.ReadFile(filepath.Join(c.Home, ".ssh", "authorized_keys"))
		if err != nil || !strings.Contains(string(data), AuthorizedLine(c.Home, t.PairKey, t.Forwards)) {
			c.t.Errorf("the follower's key line isn't the link's, with ports %v:\n%s", t.Forwards, data)
		}
		return err
	}
	ports, err := sharedPorts(c.Home)
	for _, p := range t.Forwards {
		if !slices.Contains(ports, p) {
			c.t.Errorf("the leader doesn't share %d: %v %v", p, ports, err)
		}
	}
	return err
}

func seamMac(t *testing.T, h harness, name, home string) (*Client, *Driver) {
	t.Helper()
	client, err := newClient(h.URL, h.Keys[name], &http.Client{})
	if err != nil {
		t.Fatal(err)
	}
	r := &Runner{Home: home, User: "me", Poll: 20 * time.Millisecond, Wait: 30 * time.Second,
		Relay: func(run string) Calls { return Run{Client: client, ID: run} }}
	logf := func(f string, a ...any) { t.Logf(name+": "+f, a...) }
	return client, &Driver{Relay: client, Phases: checkedFiles{r, t}, Poll: 50 * time.Millisecond, Lost: 10 * time.Second, Log: logf}
}

// seamAskForward is the seam itself: the leader asks for a port with the
// pair's switch off, then on, and both Macs' agents carry the forward run to ready.
func seamAskForward(t *testing.T, h harness) {
	const port = 54329
	lead, follow := home(t), home(t)
	if _, err := AllowPairKey(follow, pairKey, nil); err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(lead, settingsDir, "config.json"), `{"forwards":[],"remote":{"battery_min":25}}`, 0o600)

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	leadClient, leadDriver := seamMac(t, h, "lead", lead)
	_, followDriver := seamMac(t, h, "follow", follow)
	go leadDriver.Run(ctx)
	go followDriver.Run(ctx)
	go WatchAsks(ctx, lead, leadClient, 50*time.Millisecond, t.Logf)

	if state, why, err := leadClient.ForwardStatus(ctx, "follow", port); err != nil {
		t.Fatalf("the leader's agent can't reach the relay: %v (%s %s)", err, state, why)
	}
	ask := filepath.Join(lead, AsksDir, "follow-54329.json")
	put(t, ask, `{"follower":"follow","port":54329}`, 0o600)
	if a := waitAsk(ctx, t, ask); a.State != "refused" || !strings.Contains(a.Why, "forwarding") {
		t.Fatalf("asked with the switch off: %+v", a)
	}

	h.admin(t, "POST", "/api/offload/pairs/"+h.Pair+"/forwarding", map[string]any{"on": true}, nil)
	put(t, ask, `{"follower":"follow","port":54329}`, 0o600)
	if a := waitAsk(ctx, t, ask); a.State != "allowed" {
		t.Fatalf("the ask ended %+v", a)
	}

	var view struct {
		Pairs []struct {
			ID       string `json:"id"`
			Forwards []int  `json:"forwards"`
			Run      struct {
				Kind, State string
			} `json:"run"`
		} `json:"pairs"`
	}
	h.admin(t, "GET", "/api/offload", nil, &view)
	if len(view.Pairs) != 1 || !slices.Equal(view.Pairs[0].Forwards, []int{port}) ||
		view.Pairs[0].Run.Kind != "forward" || view.Pairs[0].Run.State != "ready" {
		t.Fatalf("%+v", view)
	}
	data, _ := os.ReadFile(filepath.Join(follow, ".ssh", "authorized_keys"))
	if !strings.Contains(string(data), `permitlisten="127.0.0.1:54329"`) || strings.Contains(string(data), `permitopen="none"`) {
		t.Fatalf("%s", data)
	}
	if ports, _ := sharedPorts(lead); !slices.Equal(ports, []int{port}) {
		t.Fatal(ports)
	}
}

// waitAsk waits for the agent to write the relay's final answer into the ask.
func waitAsk(ctx context.Context, t *testing.T, path string) Ask {
	t.Helper()
	var a Ask
	for ctx.Err() == nil {
		if data, err := os.ReadFile(path); err == nil && json.Unmarshal(data, &a) == nil &&
			a.State != "" && a.State != "pending" && a.State != "busy" {
			return a
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("no answer in time: %+v", a)
	return a
}
