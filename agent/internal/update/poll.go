package update

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Request is an update an admin asked for on the dashboard.
type Request struct {
	ID      string `json:"id"`
	Version string `json:"version"`
}

// Relay is the agent's side of POST /api/agent/update.
type Relay interface {
	// Requested says this agent's version, so the relay can drop a request it already meets.
	Requested(ctx context.Context, current string) (*Request, error)
	Report(ctx context.Context, id string, ok bool, message string) error
}

// Poll asks the relay every so often whether an admin asked this Mac to update, installs it if so,
// and says how it went. The relay only asks; the install checks the release as it would from the menu,
// so an older or unsigned build is still refused.
type Poll struct {
	Relay   Relay
	Current string
	Install func(ctx context.Context, version string) (string, error)
	Log     func(format string, args ...any)

	mu    sync.Mutex
	tried map[string]bool // request ids, each tried once per agent
	last  string          // what the last install said
}

// Last is what the last dashboard-started install said, "" before any.
func (p *Poll) Last() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.last
}

// Tick handles at most one request.
func (p *Poll) Tick(ctx context.Context) {
	req, err := p.Relay.Requested(ctx, p.Current)
	if err != nil {
		p.Log("update: asking the relay: %v", err)
		return
	}
	if req == nil || req.ID == "" {
		return
	}
	p.mu.Lock()
	seen := p.tried[req.ID]
	if p.tried == nil {
		p.tried = map[string]bool{}
	}
	p.tried[req.ID] = true
	p.mu.Unlock()
	if seen {
		return
	}
	if req.Version == p.Current {
		return // already running it: the relay drops the request once it hears so
	}
	if newer, err := Newer(req.Version, p.Current); err != nil || !newer {
		p.report(ctx, req.ID, false, fmt.Sprintf("Fleet %s isn't newer than this one (%s)", req.Version, p.Current))
		return
	}
	p.Log("update: the dashboard asked for Fleet %s", req.Version)
	said, err := p.Install(ctx, req.Version)
	if err != nil {
		p.report(ctx, req.ID, false, err.Error())
		return
	}
	p.report(ctx, req.ID, true, said)
}

func (p *Poll) report(ctx context.Context, id string, ok bool, message string) {
	p.mu.Lock()
	p.last = message
	p.mu.Unlock()
	p.Log("update: %s", message)
	if err := p.Relay.Report(ctx, id, ok, message); err != nil {
		p.Log("update: telling the relay: %v", err)
	}
}

// Run ticks every interval until ctx ends.
func (p *Poll) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		p.Tick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// HTTPRelay calls the relay with this Mac's agent key.
type HTTPRelay struct {
	Dashboard, AgentKey, Header string
	Client                      *http.Client
}

func (r HTTPRelay) call(ctx context.Context, body any, out any) error {
	b, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(r.Dashboard, "/")+"/api/agent/update", bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(r.Header, r.AgentKey)
	res, err := r.Client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("relay answered %s", res.Status)
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(out)
}

func (r HTTPRelay) Requested(ctx context.Context, current string) (*Request, error) {
	var out struct {
		Request *Request `json:"request"`
	}
	if err := r.call(ctx, map[string]any{"op": "get", "version": current}, &out); err != nil {
		return nil, err
	}
	return out.Request, nil
}

func (r HTTPRelay) Report(ctx context.Context, id string, ok bool, message string) error {
	return r.call(ctx, map[string]any{"op": "result", "id": id, "ok": ok, "message": message}, nil)
}
