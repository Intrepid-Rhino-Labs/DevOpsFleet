package server

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/httpx"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/machines"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/store"
)

// Updates, as fleet-api.py had them. The dashboard shows each Mac's Fleet version beside the relay's release.
// An admin asks a Mac to update: the relay records the request, and the Mac's agent, polling with its agent
// key, installs it and says how it went. The relay never sends anything to install: the agent fetches
// release.json itself and installs only a newer build signed by Fleet's team and notarized by Apple.

const (
	updatePerMinute  = 10
	updateMessageMax = 500
)

var (
	versionRE      = regexp.MustCompile(`\A\d{1,6}\.\d{1,6}\.\d{1,6}\z`)
	updateBlockers = []string{"sessions", "leases", "setup"} // what keeps an installed update from starting
)

func versionKey(v string) ([3]int, bool) {
	var k [3]int
	if !versionRE.MatchString(v) {
		return k, false
	}
	for i, p := range strings.Split(v, ".") {
		k[i], _ = strconv.Atoi(p)
	}
	return k, true
}

// meets: have is at least want.
func meets(have, want string) bool {
	h, ok1 := versionKey(have)
	w, ok2 := versionKey(want)
	if !ok1 || !ok2 {
		return false
	}
	for i := range h {
		if h[i] != w[i] {
			return h[i] > w[i]
		}
	}
	return true
}

// UpdateRequest is one entry of updates.json, by machine id.
type UpdateRequest struct {
	ID      string        `json:"id"`
	Version string        `json:"version"`
	By      string        `json:"by"`
	At      int64         `json:"at"`
	Result  *UpdateResult `json:"result"`
}

type UpdateResult struct {
	OK      bool   `json:"ok"`
	Message string `json:"message"`
	At      int64  `json:"at"`
}

// Updates is updates.json, with each Mac's recent calls for the rate limit.
type Updates struct {
	Dir store.Dir

	mu    sync.Mutex
	calls map[string][]time.Time
}

func (u *Updates) path() string { return u.Dir.Path("updates.json") }

func (u *Updates) load() map[string]*UpdateRequest {
	m := map[string]*UpdateRequest{}
	if _, err := store.Load(u.path(), &m); err != nil || m == nil {
		return map[string]*UpdateRequest{} // a damaged file is no requests, as fleet-api.py read it
	}
	return m
}

func (u *Updates) save(m map[string]*UpdateRequest) error { return store.Save(u.path(), m, 0o600) }

// For is the update asked of a machine, dropped once its agent reports a version that meets it.
func (u *Updates) For(id, have string) (*UpdateRequest, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	m := u.load()
	r := m[id]
	if r != nil && meets(have, r.Version) {
		delete(m, id)
		return nil, u.save(m)
	}
	return r, nil
}

// Ask records an admin's request that a machine install version.
func (u *Updates) Ask(id, version, by string) (*UpdateRequest, error) {
	b := make([]byte, 8)
	rand.Read(b)
	r := &UpdateRequest{ID: hex.EncodeToString(b), Version: version, By: by, At: time.Now().Unix()}
	u.mu.Lock()
	defer u.mu.Unlock()
	m := u.load()
	m[id] = r
	return r, u.save(m)
}

// Record keeps how the agent's install of request rid went.
func (u *Updates) Record(id, rid string, ok bool, message string) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	m := u.load()
	r := m[id]
	if r == nil || r.ID != rid {
		return httpx.Fail(409, "no such update request")
	}
	if len([]rune(message)) > updateMessageMax {
		message = string([]rune(message)[:updateMessageMax])
	}
	r.Result = &UpdateResult{OK: ok, Message: message, At: time.Now().Unix()}
	return u.save(m)
}

// limited counts a call from a machine and says whether it is over the limit. A flood doesn't grow the list.
func (u *Updates) limited(id string, now time.Time) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.calls == nil {
		u.calls = map[string][]time.Time{}
	}
	recent := slices.DeleteFunc(u.calls[id], func(t time.Time) bool { return !t.After(now.Add(-time.Minute)) })
	if len(recent) >= updatePerMinute {
		u.calls[id] = recent
		return true
	}
	u.calls[id] = append(recent, now)
	return false
}

// releaseVersion is the version of the Fleet.app release this relay serves, from its release.json.
func (s *Server) releaseVersion() string {
	b, err := fs.ReadFile(s.releases(), "release.json")
	if err != nil && s.Static != nil {
		b, err = fs.ReadFile(s.Static, "release.json")
	}
	if err != nil {
		return ""
	}
	var r struct {
		Version string `json:"version"`
	}
	if json.Unmarshal(b, &r) != nil {
		return ""
	}
	if _, ok := versionKey(r.Version); !ok {
		return ""
	}
	return r.Version
}

// updateFields are the update parts of a machine's view.
func (s *Server) updateFields(m *machines.Machine, st map[string]any) map[string]any {
	str := func(v any) string { t, _ := v.(string); return t }
	have := str(st["version"])
	if _, ok := versionKey(have); !ok {
		have = ""
	}
	agent, _ := st["update"].(map[string]any)
	installed := str(agent["installed"])
	if _, ok := versionKey(installed); !ok {
		installed = ""
	}
	blocked := []string{}
	if installed != "" {
		list, _ := agent["blocked_by"].([]any)
		for _, b := range updateBlockers {
			if slices.Contains(list, any(b)) {
				blocked = append(blocked, b)
			}
		}
	}
	waiting := ""
	if w, ok := agent["waiting"].(string); ok {
		waiting = w
		if len([]rune(waiting)) > updateMessageMax {
			waiting = string([]rune(waiting)[:updateMessageMax])
		}
	}
	req, _ := s.Updates.For(m.ID, have)
	return map[string]any{
		"version": nilIfEmpty(have), "update_installed": nilIfEmpty(installed), "update_blocked_by": blocked,
		"update_waiting": waiting, "update_request": req, "latest": nilIfEmpty(s.releaseVersion()),
		// Its offload isn't the one its Fleet bundles: a pair it's in can be updated.
		"offload_stale": st["offload_stale"] == true,
		// Its offload isn't one Fleet installed, so Fleet leaves it alone. nil: its Fleet is too old to say.
		"offload_other": st["offload_other"],
	}
}

// askUpdate: an admin asks a Mac to install the relay's release.
func (s *Server) askUpdate(w http.ResponseWriter, r *http.Request) {
	by := s.admin(w, r)
	if by == nil {
		return
	}
	m, err := s.Registry.Get(r.PathValue("id"))
	if err != nil || m == nil || m.Status != "active" {
		httpx.Error(w, httpx.Fail(404, "unknown machine"))
		return
	}
	latest := s.releaseVersion()
	if latest == "" {
		httpx.Error(w, httpx.Fail(503, "the relay has no release to offer"))
		return
	}
	req, err := s.Updates.Ask(m.ID, latest, by.Name)
	if err != nil {
		httpx.Error(w, err)
		return
	}
	httpx.Reply(w, 200, map[string]any{"request": req})
}

// agentMachine is the active machine whose agent key r carries, or nil after replying 401.
func (s *Server) agentMachine(w http.ResponseWriter, r *http.Request) *machines.Machine {
	key := r.Header.Get(agentKeyHeader)
	if key != "" {
		if ms, err := s.Registry.Active(); err == nil {
			for _, m := range ms {
				if subtle.ConstantTimeCompare([]byte(m.AgentKey), []byte(key)) == 1 {
					return m
				}
			}
		}
	}
	httpx.Error(w, httpx.Fail(401, "an agent key is required"))
	return nil
}

// agentUpdate: a Mac's agent, with its agent key, reads the update asked of it and says how its install went.
func (s *Server) agentUpdate(w http.ResponseWriter, r *http.Request) {
	m := s.agentMachine(w, r)
	if m == nil {
		return
	}
	if s.Updates.limited(m.ID, time.Now()) {
		io.Copy(io.Discard, io.LimitReader(r.Body, 4096))
		httpx.Error(w, httpx.Fail(429, "too many calls"))
		return
	}
	var b struct {
		Op      string `json:"op"`
		Version string `json:"version"`
		ID      any    `json:"id"`
		OK      any    `json:"ok"`
		Message any    `json:"message"`
	}
	if err := httpx.ReadJSON(r, 4096, &b); err != nil {
		httpx.Error(w, err)
		return
	}
	switch b.Op {
	case "get":
		req, err := s.Updates.For(m.ID, b.Version)
		if err != nil {
			httpx.Error(w, err)
			return
		}
		if req == nil || req.Result != nil {
			httpx.Reply(w, 200, map[string]any{"request": nil})
			return
		}
		httpx.Reply(w, 200, map[string]any{"request": map[string]string{"id": req.ID, "version": req.Version}})
	case "result":
		rid, ok1 := b.ID.(string)
		ok, ok2 := b.OK.(bool)
		msg, ok3 := b.Message.(string)
		if !ok1 || !ok2 || !ok3 {
			httpx.Error(w, httpx.Fail(400, "id, ok and message are required"))
			return
		}
		if err := s.Updates.Record(m.ID, rid, ok, msg); err != nil {
			httpx.Error(w, err)
			return
		}
		httpx.Reply(w, 200, map[string]any{"recorded": true})
	default:
		httpx.Error(w, httpx.Fail(400, "op must be get or result"))
	}
}
