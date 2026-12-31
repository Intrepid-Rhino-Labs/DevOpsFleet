package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/auth"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/httpx"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/machines"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/offloadrules"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/store"
)

// Offload pairs, as fleet-api.py kept them (the rules are in package offloadrules). Each change is written to
// the audit log, then saved. If the log can't be written, nothing is saved. A state file that can't be read
// stops everything here instead of starting empty, and the offload login then opens nothing.

const (
	offloadMaxBody   = 1024 * 1024 // a plan's text can double in size inside JSON
	offloadPerMinute = 120
	offloadKeepAudit = 90 * 24 * time.Hour
	auditRead        = 8 * 1024 * 1024 // bytes read from the end of each audit file
	auditLimit       = 500
	jobsMaxBytes     = 1024 * 1024 // 200 jobs, each with a command and a note
	offloadJobsMax   = 8
	recentJobsMax    = 200
	hidden           = "(hidden: it may hold a secret)"
)

var (
	auditFile  = regexp.MustCompile(`^offload-audit-\d{4}-\d{2}\.jsonl$`)
	jobID      = regexp.MustCompile(`^[0-9a-f]{12}$`)
	jobStates  = []string{"passed", "failed", "timed-out", "cancelled", "refused", "unknown"}
	errOffload = &offloadrules.Problem{Code: 503, Text: "the saved offload links can't be read"}
)

// Offload is offload.json and the audit log, changed under one lock.
type Offload struct {
	Dir store.Dir
	Now func() time.Time // nil means the clock

	mu    sync.Mutex
	calls map[string][]time.Time
}

func (o *Offload) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

func (o *Offload) path() string { return o.Dir.Path("offload.json") }

// load reads the state. A missing file is no pairs; one that can't be read is an error, never an empty start.
func (o *Offload) load() (*offloadrules.State, error) {
	b, err := os.ReadFile(o.path())
	if errors.Is(err, os.ErrNotExist) {
		return offloadrules.Empty(), nil
	}
	if err != nil {
		return nil, errOffload
	}
	var raw map[string]json.RawMessage
	if json.Unmarshal(b, &raw) != nil || !isInt(raw["keys_gen"]) || !isInt(raw["applied_gen"]) {
		return nil, errOffload
	}
	s := &offloadrules.State{}
	if json.Unmarshal(b, s) != nil || !s.Valid() {
		return nil, errOffload
	}
	return s, nil
}

func isInt(m json.RawMessage) bool {
	var n json.Number
	if json.Unmarshal(m, &n) != nil {
		return false
	}
	_, err := n.Int64()
	return err == nil
}

// leaderOf is a pair's leader, or "" if there's no such pair.
func (o *Offload) leaderOf(pair string) string {
	o.mu.Lock()
	defer o.mu.Unlock()
	if st, err := o.load(); err == nil && st.Pairs[pair] != nil {
		return st.Pairs[pair].Leader
	}
	return ""
}

// writeAudit adds to this month's file, which is never rewritten. Files whose newest entry is too old are
// deleted.
func (o *Offload) writeAudit(events []map[string]any, now time.Time) error {
	if len(events) == 0 {
		return nil
	}
	if err := os.MkdirAll(string(o.Dir), 0o700); err != nil {
		return err
	}
	path := o.Dir.Path(now.UTC().Format("offload-audit-2006-01.jsonl"))
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	// The first newline ends any line a crash cut off, which would otherwise spoil the next entry too.
	var b bytes.Buffer
	b.WriteByte('\n')
	for _, e := range events {
		line, _ := json.Marshal(e)
		b.Write(line)
		b.WriteByte('\n')
	}
	_, err = f.Write(b.Bytes())
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	entries, _ := os.ReadDir(string(o.Dir))
	for _, e := range entries {
		if info, err := e.Info(); err == nil && auditFile.MatchString(e.Name()) && info.ModTime().Before(now.Add(-offloadKeepAudit)) {
			os.Remove(o.Dir.Path(e.Name()))
		}
	}
	return nil
}

// readAudit is the newest entries, newest first. Blank lines, and lines cut off by a crash, are skipped.
func (o *Offload) readAudit() []any {
	out := []any{}
	entries, _ := os.ReadDir(string(o.Dir))
	var names []string
	for _, e := range entries {
		if auditFile.MatchString(e.Name()) {
			names = append(names, e.Name())
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	for _, name := range names {
		f, err := os.Open(o.Dir.Path(name))
		if err != nil {
			continue
		}
		// Only the end of a file is read, so a large one can't use up memory.
		if size, err := f.Seek(0, io.SeekEnd); err == nil {
			f.Seek(max(0, size-auditRead), io.SeekStart)
		}
		b, _ := io.ReadAll(io.LimitReader(f, auditRead))
		f.Close()
		lines := strings.Split(strings.ToValidUTF8(string(b), "\uFFFD"), "\n")
		for i := len(lines) - 1; i >= 0; i-- {
			var v any
			if json.Unmarshal([]byte(lines[i]), &v) != nil {
				continue
			}
			out = append(out, v)
			if len(out) == auditLimit {
				return out
			}
		}
	}
	return out
}

// limited counts a call from a Mac and says whether it is over the limit. A flood doesn't grow the list.
func (o *Offload) limited(id string, now time.Time) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.calls == nil {
		o.calls = map[string][]time.Time{}
	}
	recent := slices.DeleteFunc(o.calls[id], func(t time.Time) bool { return !t.After(now.Add(-time.Minute)) })
	if len(recent) >= offloadPerMinute {
		o.calls[id] = recent
		return true
	}
	o.calls[id] = append(recent, now)
	return false
}

// offloadPort is the relay port of an active Mac's SSH, or 0 if it has none.
func (s *Server) offloadPort(ms []*machines.Machine) func(string) int {
	return func(id string) int {
		for _, m := range ms {
			if m.ID == id && machines.WholeMac(m.ModeOf()) {
				return m.Ports().SSH
			}
		}
		return 0
	}
}

// offloadTunnel is an active Mac's tunnel key, which changes when the Mac is replaced, or "".
func offloadTunnel(ms []*machines.Machine) func(string) string {
	return func(id string) string {
		for _, m := range ms {
			if m.ID == id {
				return strings.Join(strings.Fields(m.Pubkey)[:min(2, len(strings.Fields(m.Pubkey)))], " ")
			}
		}
		return ""
	}
}

// opens is the offload access that should be open now; nil when the state can't be read.
func (s *Server) opens() []offloadrules.Open {
	ms, err := s.Registry.Active()
	if err != nil {
		return nil
	}
	s.Offload.mu.Lock()
	st, err := s.Offload.load()
	s.Offload.mu.Unlock()
	if err != nil {
		return nil
	}
	// Only while the follower's owner lets the leader's owner send it jobs.
	o, all, allowed := s.owners(), s.allLimits(), map[string]bool{}
	for id, p := range st.Pairs {
		allowed[id] = pairAllowed(o, ms, p.Leader, p.Follower) && s.heldFor(all, o, ms, p) == ""
	}
	return slices.DeleteFunc(offloadrules.Opens(st, s.offloadPort(ms), offloadTunnel(ms)),
		func(x offloadrules.Open) bool { return !allowed[x.Pair] })
}

// pairAllowed says whether the leader's owner may send jobs to the follower.
func pairAllowed(o *machines.Owners, ms []*machines.Machine, leader, follower string) bool {
	l, f := machineIn(ms, leader), machineIn(ms, follower)
	return o.May(o.Owner(l), f, machines.Offload)
}

func machineIn(ms []*machines.Machine, id string) *machines.Machine {
	if i := slices.IndexFunc(ms, func(m *machines.Machine) bool { return m.ID == id }); i >= 0 {
		return ms[i]
	}
	return nil
}

// pairRights is what one person may do with a pair. The leader's owner sends the jobs, so they set it up and change
// it, while the follower's owner lets them. Each Mac's own owner approves what changes on it, and opening the way to
// the follower is the follower's owner's to approve. Either ends it, and so may an admin.
type pairRights struct {
	leads, follows, admin bool
	allowed               bool // the follower's owner lets the leader's send jobs
}

func (s *Server) pairRights(by *auth.Person, o *machines.Owners, ms []*machines.Machine, leader, follower string) pairRights {
	return pairRights{o.Owns(by.ID, machineIn(ms, leader)), o.Owns(by.ID, machineIn(ms, follower)), by.IsAdmin(),
		pairAllowed(o, ms, leader, follower)}
}

func (r pairRights) any() bool { return r.leads || r.follows }

// can lists the actions the person may take, as the dashboard shows them.
func (r pairRights) can() []string {
	out := []string{}
	if r.leads && r.allowed {
		out = append(out, "update", "forwarding", "auto-update")
	}
	if r.follows && r.allowed {
		out = append(out, "primary")
	}
	if r.any() {
		out = append(out, "cancel", "retry")
	}
	if r.any() || r.admin {
		out = append(out, "remove", "delete")
	}
	return out
}

// decides says whether the person may approve something that changes the machine id, or opens relay access.
func (r pairRights) decides(p *offloadrules.Pair, machine, kind string) bool {
	if kind == "relay-access" || machine == p.Follower {
		return r.follows
	}
	return machine == p.Leader && r.leads
}

func refuse(code int, text string) { panic(&offloadrules.Problem{Code: code, Text: text}) }

// updateOffload runs change on the state, then logs and saves what it did. A refusal saves nothing. When who
// may connect changed, every login is rechecked before the answer goes out, so access the reply speaks of is
// already open, or closed.
func updateOffload[T any](s *Server, change func(st *offloadrules.Setup) T) (T, error) {
	var zero T
	ms, err := s.Registry.Active()
	if err != nil {
		return zero, err
	}
	port, tunnel := s.offloadPort(ms), offloadTunnel(ms)
	s.Offload.mu.Lock()
	st, err := s.Offload.load()
	if err != nil {
		s.Offload.mu.Unlock()
		return zero, err
	}
	before := offloadrules.Opens(st, port, tunnel)
	saved, _ := json.Marshal(st)
	now := s.Offload.now()
	setup := offloadrules.New(st, now.Unix(), port)
	out, err := offloadrules.Do(func() T { return change(setup) })
	if err != nil {
		s.Offload.mu.Unlock()
		return zero, err
	}
	after := offloadrules.Opens(st, port, tunnel)
	changed := !slices.Equal(before, after)
	if changed {
		st.KeysGen++
	}
	st.AppliedGen = st.KeysGen // the gateway applies it below, before anyone is answered
	werr := s.Offload.writeAudit(setup.Events, now)
	if werr == nil {
		if b, _ := json.Marshal(st); !bytes.Equal(b, saved) {
			werr = store.Save(s.Offload.path(), st, 0o600)
		}
	}
	s.Offload.mu.Unlock()
	if werr != nil {
		s.logf("offload: saving the links: %v", werr)
		return zero, &offloadrules.Problem{Code: 503, Text: "the change couldn't be saved, so it wasn't made"}
	}
	if changed {
		s.Gateway.Recheck()
	}
	return out, nil
}

// endOffload: a Mac was removed from Fleet or replaced. This must never stop that, so problems are only logged:
// the offload login opens nothing for a Mac that isn't active, or from a file it can't read.
func (s *Server) endOffload(id string) {
	if _, err := updateOffload(s, func(st *offloadrules.Setup) []string { return st.MachineGone(id) }); err != nil {
		s.logf("offload: ending the link of %s: %v", id, err)
	}
}

// refreshOffload expires old requests and ends pairs whose Macs left or were replaced unseen.
func (s *Server) refreshOffload() {
	ms, err := s.Registry.Active()
	if err != nil {
		return
	}
	tunnel := offloadTunnel(ms)
	if _, err := updateOffload(s, func(st *offloadrules.Setup) []string { return st.Reconcile(tunnel) }); err != nil {
		s.logf("offload: refresh: %v", err)
	}
	s.autoUpdateFleet(ms)
	s.autoUpdateOffload(ms)
}

// autoUpdateOffload starts an update, with nobody asking, of each pair that allows it and has a Mac whose offload
// is from an earlier Fleet. Both Macs must say what their offload is: a Fleet too old to tell one it installed
// from one it didn't is left to a person.
func (s *Server) autoUpdateOffload(ms []*machines.Machine) {
	type pair struct{ id, leader, follower string }
	o := s.owners()
	pairs, err := updateOffload(s, func(st *offloadrules.Setup) []pair {
		var out []pair
		for _, p := range st.AutoCandidates() {
			if !pairAllowed(o, ms, p.Leader, p.Follower) {
				continue // the leader can't reach it now
			}
			out = append(out, pair{p.ID, p.Leader, p.Follower})
		}
		return out
	})
	if err != nil || len(pairs) == 0 {
		return
	}
	byID := map[string]*machines.Machine{}
	for _, m := range ms {
		byID[m.ID] = m
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	status := map[string]map[string]any{}
	read := func(id string) map[string]any {
		if st, done := status[id]; done {
			return st
		}
		var st map[string]any
		if m := byID[id]; m != nil && s.Gateway.Online(m.Ports().Web) {
			st = s.agentGet(ctx, m, "status")
		}
		status[id] = st
		return st
	}
	for _, p := range pairs {
		versions := autoVersions(read(p.leader), read(p.follower))
		if versions == "" {
			continue
		}
		started, err := updateOffload(s, func(st *offloadrules.Setup) bool { return st.AutoStart(p.id, versions) })
		if err != nil {
			s.logf("offload: auto update of %s: %v", p.id, err)
		} else if started {
			s.logf("offload: started an update of %s by itself (Fleet %s)", p.id, versions)
		}
	}
}

// autoVersions is the two Macs' Fleet versions, as "leader/follower", when their statuses call for an update the
// relay may start by itself: one has an earlier Fleet's offload, and both say whether theirs is Fleet's at all.
// "" otherwise.
func autoVersions(leader, follower map[string]any) string {
	_, lKnows := leader["offload_other"].(bool)
	_, fKnows := follower["offload_other"].(bool)
	lv, _ := leader["version"].(string)
	fv, _ := follower["version"].(string)
	_, lOK := versionKey(lv)
	_, fOK := versionKey(fv)
	if !lKnows || !fKnows || !lOK || !fOK || (leader["offload_stale"] != true && follower["offload_stale"] != true) {
		return ""
	}
	return lv + "/" + fv
}

// offloadReply answers what act returned, or why it was refused.
func offloadReply(w http.ResponseWriter, out any, err error) {
	var p *offloadrules.Problem
	if errors.As(err, &p) {
		httpx.Reply(w, p.Code, map[string]string{"error": p.Text})
		return
	}
	if err != nil {
		httpx.Error(w, err)
		return
	}
	httpx.Reply(w, 200, out)
}

// offloadView is a pair for the dashboard, and what the person may do with it. Requests that have been decided keep
// their text in the audit log only. An admin who owns neither Mac sees that the pair is there and how it's going, not
// what its Macs say.
func offloadView(st *offloadrules.State, p *offloadrules.Pair, rights pairRights) map[string]any {
	run := p.Run
	macs, why, needs := map[string]any{}, run.Why, run.Needs
	if !rights.any() {
		why, needs = "", ""
	}
	for id, m := range run.Macs {
		if !rights.any() {
			macs[id] = map[string]any{"role": m.Role, "done": m.Done, "note": "", "plan": nil, "joined": m.Boot != nil, "decides": false}
			continue
		}
		macs[id] = map[string]any{"role": m.Role, "done": m.Done, "note": m.Note, "plan": m.Plan, "joined": m.Boot != nil,
			"decides": rights.decides(p, id, "")}
	}
	requests := []map[string]any{}
	for _, id := range run.RequestIDs() {
		if !rights.any() {
			break
		}
		r := run.Requests[id]
		var text any
		if r.Status == "pending" {
			text = r.Text
		}
		requests = append(requests, map[string]any{"id": id, "machine": r.Machine, "kind": r.Kind, "digest": r.Digest,
			"status": r.Status, "sent": r.Sent, "expires": r.Expires, "text": text,
			"decides": rights.decides(p, r.Machine, r.Kind)})
	}
	allow := map[string]any{"on": false, "only": []int{}}
	if p.AllowForwards != nil {
		allow["on"], allow["only"] = p.AllowForwards.On, p.AllowForwards.Only
		if p.AllowForwards.Only == nil {
			allow["only"] = []int{}
		}
	}
	forwards, origins := []int{}, map[string]*offloadrules.Origin{}
	if p.Forwards != nil {
		forwards = *p.Forwards
	}
	if p.ForwardOrigins != nil {
		origins = p.ForwardOrigins
	}
	return map[string]any{"id": p.ID, "leader": p.Leader, "follower": p.Follower, "folders": p.Folders, "docker": p.Docker,
		"by": p.By, "created": p.Created, "removed": p.Removed, "forwards": forwards, "connected": p.Access != nil,
		"allow_forwards": allow, "forward_origins": origins, "auto_update": st.AutoOn(p.Leader), "shared": p.Shared,
		"can": rights.can(), "allowed": rights.allowed,
		"run": map[string]any{"id": run.ID, "kind": run.Kind, "state": run.State, "started": run.Started, "ended": run.Ended,
			"why": why, "host": run.Host, "forwards": run.Forwards, "by": run.By, "asked": run.Asked, "auto": run.Auto, "primary": run.Primary,
			"review": run.Review, "needs": needs,
			"macs": macs, "requests": requests}}
}

func (s *Server) offloadList(w http.ResponseWriter, r *http.Request) {
	ms, err := s.Registry.Active()
	if err != nil {
		httpx.Error(w, err)
		return
	}
	by, o, all := s.person(r), s.owners(), s.allLimits()
	out, err := updateOffload(s, func(st *offloadrules.Setup) map[string]any {
		pairs := []map[string]any{}
		for _, p := range sortedPairs(st.S) {
			if rights := s.pairRights(by, o, ms, p.Leader, p.Follower); rights.any() || rights.admin {
				pairs = append(pairs, s.pairLimits(offloadView(st.S, p, rights), all, o, ms, p, rights))
			}
		}
		return map[string]any{"pairs": pairs}
	})
	offloadReply(w, out, err)
}

func sortedPairs(s *offloadrules.State) []*offloadrules.Pair {
	out := make([]*offloadrules.Pair, 0, len(s.Pairs))
	for _, p := range s.Pairs {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Created != out[j].Created {
			return out[i].Created < out[j].Created
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func (s *Server) offloadAudit(w http.ResponseWriter, r *http.Request) {
	if s.admin(w, r) == nil {
		return
	}
	httpx.Reply(w, 200, map[string]any{"entries": s.Offload.readAudit()})
}

// offloadMachines is the active Macs as the pairs' rules need them, each asked whether its Fleet and offload can
// be in a follower's pairs with several leaders. One that's offline, or from before that, can't.
func (s *Server) offloadMachines(ctx context.Context, ms []*machines.Machine) map[string]offloadrules.Machine {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	shares, unreviewed := make([]bool, len(ms)), make([]bool, len(ms))
	var wg sync.WaitGroup
	for i, m := range ms {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st := s.macStatus(ctx, m)
			shares[i], unreviewed[i] = st["offload_shared"] == true, st["offload_no_review"] == true
		}()
	}
	wg.Wait()
	tunnel, known := offloadTunnel(ms), map[string]offloadrules.Machine{}
	for i, m := range ms {
		known[m.ID] = offloadrules.Machine{Mode: string(m.ModeOf()), TunnelKey: tunnel(m.ID), Shares: shares[i],
			Unreviewed: unreviewed[i]}
	}
	return known
}

// offloadAdmin: someone makes a pair, or acts on one, as their Macs let them (pairRights).
func (s *Server) offloadAdmin(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		by := s.person(r)
		body, err := offloadBody(r, httpx.MaxBody)
		if err != nil {
			httpx.Error(w, err)
			return
		}
		ms, err := s.Registry.Active()
		if err != nil {
			httpx.Error(w, err)
			return
		}
		user, id, get := by.Name, r.PathValue("id"), func(k string) any { return body[k] }
		installClaude, given := body["install_claude"]
		if !given {
			installClaude = false // left out is no; null is refused, as fleet-api refused it
		}
		review, given := body["review"]
		if !given {
			review = "" // Claude reviews it
		}
		act := action
		if act == "" {
			act = r.PathValue("action")
		}
		// What each Mac says of itself is asked before the pairs are locked.
		known := map[string]offloadrules.Machine{}
		if act == "create" || act == "primary" || act == "retry" && review != "" {
			known = s.offloadMachines(r.Context(), ms)
		}
		o, all := s.owners(), s.allLimits()
		// An account is asked for only of a leader the person owns, and before the pairs are locked too.
		account, _ := review.(string)
		byAccount, hasAccount := offloadrules.AccountID.MatchString(account), map[string]bool{}
		if byAccount && (act == "create" || act == "retry") {
			leader, _ := get("leader").(string)
			if act == "retry" {
				leader = s.Offload.leaderOf(id)
			}
			if m := machineIn(ms, leader); m != nil && o.Owns(by.ID, m) {
				list, _ := s.claudeAccounts(r.Context(), m)
				hasAccount[m.ID] = slices.ContainsFunc(list, func(a ClaudeAccount) bool { return a.ID == account })
			}
		}
		chooseReview := func(st *offloadrules.Setup, p *offloadrules.Pair) {
			can := known[p.Leader].Unreviewed
			if byAccount {
				if !o.Owns(by.ID, machineIn(ms, p.Leader)) {
					refuse(403, "only the leader's owner can choose its Claude account")
				}
				can = hasAccount[p.Leader]
			}
			st.ChooseReview(p, review, can)
		}
		out, err := updateOffload(s, func(st *offloadrules.Setup) map[string]any {
			var p *offloadrules.Pair
			if act == "create" {
				leader, _ := get("leader").(string)
				follower, _ := get("follower").(string)
				rights := s.pairRights(by, o, ms, leader, follower)
				if machineIn(ms, leader) != nil && !rights.leads {
					refuse(403, "only the leader's owner can set up a link")
				}
				if machineIn(ms, leader) != nil && machineIn(ms, follower) != nil && !rights.allowed {
					refuse(403, "the follower's owner doesn't let you offload to it")
				}
			} else if q := st.S.Pairs[id]; q != nil {
				s.checkPair(s.pairRights(by, o, ms, q.Leader, q.Follower), q, act, get)
			} else if !by.IsAdmin() {
				refuse(404, "no such link")
			}
			switch act {
			case "create":
				p = st.Create(known, get("leader"), get("follower"), get("folders"), get("docker"), user, installClaude)
				chooseReview(st, p)
			case "retry":
				p = st.Retry(id, user, installClaude)
				chooseReview(st, p)
			case "update":
				p = st.Update(id, user, get("forwards"))
			case "primary":
				p = st.MakePrimary(known, id, user)
			case "forwarding":
				p = st.SetForwarding(id, user, get("on"), get("only"))
			case "auto-update":
				p = st.SetAutoUpdate(id, user, get("on"))
			case "plan":
				p = st.DecidePlan(id, get("run"), get("machine"), get("digest"), get("approve"), user)
			case "decide":
				p = st.Decide(id, get("run"), get("request"), get("digest"), get("approve"), user)
			case "cancel":
				p = st.Cancel(id, user)
			case "remove":
				p = st.Remove(id, user)
			case "delete":
				p = st.Delete(id, user)
			default:
				panic(&offloadrules.Problem{Code: 404, Text: "not found"})
			}
			rights := s.pairRights(by, o, ms, p.Leader, p.Follower)
			view := s.pairLimits(offloadView(st.S, p, rights), all, o, ms, p, rights)
			view["applied"] = true // the gateway applies access changes before this answer goes out
			return view
		})
		offloadReply(w, out, err)
	}
}

// checkPair refuses what the person may not do with a pair.
func (s *Server) checkPair(rights pairRights, p *offloadrules.Pair, act string, get func(string) any) {
	ok := false
	switch act {
	case "plan":
		machine, _ := get("machine").(string)
		if ok = rights.decides(p, machine, ""); machine != p.Leader && machine != p.Follower {
			ok = rights.any() // the rules say it isn't in this pair
		}
	case "decide":
		if id, _ := get("request").(string); p.Run.Requests[id] != nil {
			ok = rights.decides(p, p.Run.Requests[id].Machine, p.Run.Requests[id].Kind)
		} else {
			ok = rights.any() // the rules say it isn't waiting
		}
	default:
		ok = slices.Contains(rights.can(), act)
	}
	switch {
	case ok:
	case !rights.any() && !rights.admin:
		refuse(404, "no such link")
	case act == "plan" || act == "decide":
		refuse(403, "only the owner of the Mac it changes can decide that")
	case !rights.allowed && rights.any():
		refuse(403, "the follower's owner doesn't let the leader's owner offload to it")
	default:
		refuse(403, "only the Mac's owner can do that")
	}
}

// offloadAgent: a Mac's agent, with its agent key. It can only reach its own side of its own pair.
func (s *Server) offloadAgent(w http.ResponseWriter, r *http.Request) {
	m := s.agentMachine(w, r)
	if m == nil {
		return
	}
	if !machines.WholeMac(m.ModeOf()) {
		httpx.Error(w, httpx.Fail(403, "a Mac that only runs containers, or only shares its terminals, can't be linked for offloading"))
		return
	}
	if s.Offload.limited(m.ID, time.Now()) {
		io.Copy(io.Discard, io.LimitReader(r.Body, offloadMaxBody))
		httpx.Error(w, httpx.Fail(429, "too many calls"))
		return
	}
	body, err := offloadBody(r, offloadMaxBody)
	if err != nil {
		httpx.Error(w, err)
		return
	}
	mid, get := m.ID, func(k string) any { return body[k] }
	run, boot := get("run"), get("boot")
	var out any
	switch get("op") {
	case "task":
		var t *offloadrules.Task
		t, err = updateOffload(s, func(st *offloadrules.Setup) *offloadrules.Task { return st.Task(mid, boot) })
		out = map[string]any{"machine": mid, "task": t, "limits": s.takeLimits(m, get("limits"), get("heeds_limits"))}
	// The leader's offload asks to open a port to one of its followers, then waits for the answer.
	case "ask-forward":
		out, err = updateOffload(s, func(st *offloadrules.Setup) offloadrules.Answer {
			return st.AskForward(mid, get("follower"), get("port"))
		})
	case "forward-status":
		out, err = updateOffload(s, func(st *offloadrules.Setup) offloadrules.Answer {
			return st.ForwardStatus(mid, get("follower"), get("port"))
		})
	case "identify":
		out, err = wrap("state", func() (string, error) {
			return updateOffload(s, func(st *offloadrules.Setup) string {
				return st.Identify(mid, run, boot, get("key"), get("login"))
			})
		})
	case "plan":
		out, err = wrap("status", func() (string, error) {
			return updateOffload(s, func(st *offloadrules.Setup) string {
				return st.SubmitPlan(mid, run, boot, get("text"), get("digest"))
			})
		})
	case "request":
		out, err = wrap("status", func() (string, error) {
			return updateOffload(s, func(st *offloadrules.Setup) string {
				return st.Request(mid, run, boot, get("request"), get("kind"), get("text"), get("digest"))
			})
		})
	case "take":
		// fleet-api.py held back an approved relay access until fleet-helper had applied it. Here every change
		// to access is applied before its answer goes out, so an approval is already open when taken.
		out, err = wrap("status", func() (string, error) {
			return updateOffload(s, func(st *offloadrules.Setup) string {
				return st.Take(mid, run, boot, get("request"), get("digest"))
			})
		})
	case "report":
		out, err = wrap("state", func() (string, error) {
			return updateOffload(s, func(st *offloadrules.Setup) string {
				return st.Report(mid, run, boot, get("what"), get("text"))
			})
		})
	default:
		err = &offloadrules.Problem{Code: 400, Text: "unknown op"}
	}
	offloadReply(w, out, err)
}

func wrap(key string, f func() (string, error)) (any, error) {
	v, err := f()
	return map[string]string{key: v}, err
}

// ---- jobs ----

func number(v any) any {
	if f, ok := v.(float64); ok && f >= 0 {
		return f
	}
	return nil
}

func cut(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n])
}

// offloadJobs is the offload jobs a Mac's agent says it runs for its leader, or ran, checked. A command or note
// that may hold a secret is shown only as that.
func offloadJobs(st map[string]any, key string, most int) []map[string]any {
	jobs, _ := st[key].([]any)
	out := []map[string]any{}
	for i, x := range jobs {
		if i == most {
			break
		}
		j, ok := x.(map[string]any)
		id, _ := j["id"].(string)
		if !ok || !jobID.MatchString(id) {
			continue
		}
		command, _ := j["command"].(string)
		if offloadrules.HasSecret(command) {
			command = hidden
		}
		repo, _ := j["repo"].(string)
		job := map[string]any{"id": id, "repo": cut(repo, 200), "command": cut(command, 200), "agent": j["agent"] == true,
			"started": number(j["started"]), "timeout": number(j["timeout"])}
		// Which of the follower's leaders sent it, by its Fleet name. A job from before they said has none.
		if leader, _ := j["leader"].(string); machines.MachineID.MatchString(leader) {
			job["leader"] = leader
		}
		if key == "recent" {
			note, _ := j["note"].(string)
			state, _ := j["state"].(string)
			if !slices.Contains(jobStates, state) {
				state = "unknown"
			}
			var exit any
			if f, ok := j["exit"].(float64); ok && f == float64(int(f)) {
				exit = int(f)
			}
			if offloadrules.HasSecret(note) {
				note = hidden
			} else {
				note = cut(note, 300)
			}
			job["state"], job["exit"], job["ended"], job["note"] = state, exit, number(j["ended"]), note
		}
		out = append(out, job)
	}
	return out
}

// machineJobs is a Mac's offload jobs, running and ended, from its agent. available is false when it doesn't
// say: it's offline, or its Fleet is from before job history.
func (s *Server) machineJobs(w http.ResponseWriter, r *http.Request) {
	m := s.activeMachine(w, r.PathValue("id"))
	if m == nil {
		return
	}
	if len(s.owners().Allowed(s.person(r).ID, m)) == 0 {
		httpx.Error(w, httpx.Fail(403, "you aren't allowed to use this Mac"))
		return
	}
	var got map[string]any
	if s.JobsOf != nil {
		got = s.JobsOf(m)
	} else if s.Gateway.Online(m.Ports().Web) {
		got = s.agentGetMax(r.Context(), m, "jobs", jobsMaxBytes, statusTimeout)
	}
	_, ok1 := got["running"].([]any)
	_, ok2 := got["recent"].([]any)
	if !ok1 || !ok2 {
		httpx.Reply(w, 200, map[string]any{"running": []any{}, "recent": []any{}, "available": false})
		return
	}
	httpx.Reply(w, 200, map[string]any{"running": offloadJobs(got, "running", offloadJobsMax),
		"recent": offloadJobs(got, "recent", recentJobsMax), "available": true})
}

// ClaudeAccount is one a Mac's agent found signed in there.
type ClaudeAccount struct {
	ID    string `json:"id"` // "" is the one its plain claude uses
	Email string `json:"email"`
	Plan  string `json:"plan"`
}

const (
	accountsMax  = 8
	accountsWait = 8 * time.Second // its agent starts Claude Code once for each
)

// claudeAccounts asks a Mac's agent which Claude accounts are signed in there. known is false when it doesn't say: it's
// offline, or its Fleet is from before this. Only for the Mac's owner, and never logged.
func (s *Server) claudeAccounts(ctx context.Context, m *machines.Machine) (list []ClaudeAccount, known bool) {
	var got map[string]any
	if s.AccountsOf != nil {
		got = s.AccountsOf(m)
	} else if s.Gateway.Online(m.Ports().Web) {
		got = s.agentGetMax(ctx, m, "claude-accounts", 16<<10, accountsWait)
	}
	all, ok := got["accounts"].([]any)
	list = []ClaudeAccount{}
	for _, v := range all {
		a, _ := v.(map[string]any)
		id, isID := a["id"].(string)
		email, _ := a["email"].(string)
		plan, _ := a["plan"].(string)
		if !isID || id != "" && !offloadrules.AccountID.MatchString(id) || email == "" || len(email) > 200 || len(plan) > 40 || len(list) == accountsMax {
			continue
		}
		list = append(list, ClaudeAccount{id, email, plan})
	}
	return list, ok
}

// machineAccounts tells a Mac's owner the Claude accounts signed in on it, for choosing one to review a setup.
func (s *Server) machineAccounts(w http.ResponseWriter, r *http.Request) {
	m, _ := s.ownMachine(w, r)
	if m == nil {
		return
	}
	if !machines.WholeMac(m.ModeOf()) {
		httpx.Reply(w, 200, map[string]any{"accounts": []ClaudeAccount{}, "available": false})
		return
	}
	list, known := s.claudeAccounts(r.Context(), m)
	httpx.Reply(w, 200, map[string]any{"accounts": list, "available": known})
}

// offloadBody is a request's JSON object, its numbers read as offloadrules.Decode reads them.
func offloadBody(r *http.Request, limit int64) (map[string]any, error) {
	var raw json.RawMessage
	if err := httpx.ReadJSON(r, limit, &raw); err != nil {
		return nil, err
	}
	v, err := offloadrules.Decode(raw)
	m, ok := v.(map[string]any)
	if err != nil || !ok {
		return nil, httpx.Fail(400, "expected a JSON object")
	}
	return m, nil
}
