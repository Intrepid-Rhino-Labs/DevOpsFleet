// Package offloadrules holds the rules for setting up offload pairs: runs, plans, approvals and relay access.
// It is offload_setup.py ported, rule for rule.
//
// There's no network or file access here. The relay loads the state, calls one method of Setup under its
// lock, writes the audit entries, then saves the state. A method that returns a Problem must leave nothing
// saved.
//
// What an admin approves is text the Mac's agent sent, shown in full. Its digest also covers the run, the Mac
// and the request, so a decision can't be used for anything else. Every approval works once. If the reply to
// the agent is lost, the approval is spent and the action doesn't run.
package offloadrules

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	Expires        = 15 * 60
	MaxPlan        = 256 * 1024
	MaxAction      = 64 * 1024
	MaxSteps       = 100
	MaxPending     = 5
	MaxRequests    = 300
	MaxRequestText = 1024 * 1024 // all of a run's request texts together, so the saved state stays small
	MaxNote        = 500
	MaxClaudeSays  = 16 * 1024
	MaxFacts       = 64 * 1024 // the follower's facts, which the leader's Claude reviews in place of its own Claude
	MaxForwards    = 8
	KeepEnded      = 20
)

// Steps are the changes Fleet's own code can make. Claude only looks: these are the only steps a plan can have.
var Steps = []string{"install_offload", "make_pair_key", "request_relay_access", "write_file", "offload", "install_entry",
	"allow_pair_key", "remove_pair_key", "delete_pair_key", "update_entry", "update_pair_key", "allow_forward",
	"set_primary"}

// forwardSteps: a run the leader asked for to open one port (kind "forward") is approved by the relay itself, so
// its plans may hold only these: the follower's key line with the new ports, and the leader's own list of ports
// it shares.
var forwardSteps = map[string][]string{"follower": {"update_pair_key"}, "leader": {"allow_forward"}}

// autoSteps: an update the relay started by itself (Run.Auto) is approved by the relay too, so its plans may hold
// only what replacing an earlier Fleet's offload needs: the leader's offload and its setup of the follower, and
// the follower's entry script. A step that would replace an offload Fleet didn't install is never among them.
var autoSteps = map[string][]string{"follower": {"update_entry", "install_entry"}, "leader": {"install_offload", "offload"}}

// AutoBy is who an update the relay started is by, in the log and on the dashboard.
const AutoBy = "relay (auto update)"

// relaySteps are the steps the relay approves by itself in this run, for a Mac in this role, and on whose
// behalf. nil: a person approves this run.
func relaySteps(p *Pair, role string) ([]string, string) {
	switch run := p.Run; {
	case run.Kind == "forward":
		return forwardSteps[role], "relay (port asked for by " + p.Leader + ")"
	case run.Kind == "update" && run.Auto:
		return autoSteps[role], AutoBy
	}
	return nil, ""
}

var (
	idRE     = regexp.MustCompile(`\A[0-9a-f]{16}\z`)
	bootRE   = regexp.MustCompile(`\A[0-9a-f]{32}\z`)
	digestRE = regexp.MustCompile(`\A[0-9a-f]{64}\z`)
	folderRE = regexp.MustCompile(`\A[A-Za-z0-9_][A-Za-z0-9_-]*\z`)
	loginRE  = regexp.MustCompile(`\A[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}\z`)
	Ed25519  = regexp.MustCompile(`\Assh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}\z`)
)

// A run goes through these in order. Both Macs must finish a phase before the next one starts.
var (
	working = []string{"looking", "planned", "setting-up", "checking"}
	active  = append([]string{"waiting"}, working...)
	ended   = []string{"ready", "failed", "cancelled"}
	// What each Mac reports when it finishes a phase. A plan being approved finishes "planned".
	doneOf = map[string]string{"setting-up": "set-up", "checking": "checked"}
)

func isActive(state string) bool { return slices.Contains(active, state) }

// Problem is a refusal, with the HTTP status to answer.
type Problem struct {
	Code int
	Text string
}

func (p *Problem) Error() string { return p.Text }

func need(ok bool, code int, text string) {
	if !ok {
		panic(&Problem{code, text})
	}
}

// catch turns a Problem raised by need into an error; anything else keeps panicking.
func catch(err *error) {
	if r := recover(); r != nil {
		p, ok := r.(*Problem)
		if !ok {
			panic(r)
		}
		*err = p
	}
}

// ---- the state ----

type State struct {
	Version    int              `json:"version"`
	Pairs      map[string]*Pair `json:"pairs"`
	KeysGen    int              `json:"keys_gen"`
	AppliedGen int              `json:"applied_gen"`
	// order is the pairs' ids in the order they were made, which is their order in the file, as the Python dict
	// kept them. Rules that let the first of two pairs win (a key two pairs share) go by it.
	order []string
}

type stateFile struct {
	Version    int              `json:"version"`
	Pairs      map[string]*Pair `json:"pairs"`
	KeysGen    int              `json:"keys_gen"`
	AppliedGen int              `json:"applied_gen"`
}

// UnmarshalJSON reads the state and the order of its pairs in the file.
func (s *State) UnmarshalJSON(b []byte) error {
	var j stateFile
	if err := json.Unmarshal(b, &j); err != nil {
		return err
	}
	var raw struct {
		Pairs json.RawMessage `json:"pairs"`
	}
	json.Unmarshal(b, &raw)
	*s = State{Version: j.Version, Pairs: j.Pairs, KeysGen: j.KeysGen, AppliedGen: j.AppliedGen}
	d := json.NewDecoder(bytes.NewReader(raw.Pairs))
	if t, err := d.Token(); err == nil && t == json.Delim('{') {
		for d.More() {
			k, err := d.Token()
			if err != nil {
				break
			}
			if id, ok := k.(string); ok && !slices.Contains(s.order, id) {
				s.order = append(s.order, id)
			}
			var skip json.RawMessage
			if d.Decode(&skip) != nil {
				break
			}
		}
	}
	return nil
}

// MarshalJSON writes the pairs in the order they were made.
func (s *State) MarshalJSON() ([]byte, error) {
	var b bytes.Buffer
	fmt.Fprintf(&b, `{"version":%d,"pairs":`, s.Version)
	if s.Pairs == nil {
		b.WriteString("null")
	} else {
		b.WriteByte('{')
		for i, p := range s.sorted() {
			if i > 0 {
				b.WriteByte(',')
			}
			k, _ := json.Marshal(p.ID)
			v, err := json.Marshal(p)
			if err != nil {
				return nil, err
			}
			b.Write(k)
			b.WriteByte(':')
			b.Write(v)
		}
		b.WriteByte('}')
	}
	fmt.Fprintf(&b, `,"keys_gen":%d,"applied_gen":%d}`, s.KeysGen, s.AppliedGen)
	return b.Bytes(), nil
}

func Empty() *State { return &State{Version: 1, Pairs: map[string]*Pair{}} }

type Access struct {
	Key  string `json:"key"`
	Port int    `json:"port"`
	By   string `json:"by"`
	At   int64  `json:"at"`
}

type Origin struct {
	By    string `json:"by"`
	At    int64  `json:"at"`
	Asked bool   `json:"asked"`
}

type AllowForwards struct {
	On   bool   `json:"on"`
	Only []int  `json:"only"`
	By   string `json:"by"`
	At   int64  `json:"at"`
}

// AutoUpdate: whether the relay updates this pair's offload by itself when a Mac in it has one from an earlier
// Fleet. A leader has one offload for all its pairs, so this is one setting for the leader, kept on each of them:
// see State.AutoOn. Tried is the two Macs' Fleet versions at its last try: it tries once for each, so a failure doesn't
// repeat, and a person can still update the pair.
type AutoUpdate struct {
	On    bool   `json:"on"`
	By    string `json:"by,omitempty"`
	At    int64  `json:"at,omitempty"`
	Tried string `json:"tried,omitempty"`
}

type Pair struct {
	ID       string            `json:"id"`
	Leader   string            `json:"leader"`
	Follower string            `json:"follower"`
	Folders  []string          `json:"folders"`
	Docker   bool              `json:"docker"`
	By       string            `json:"by"`
	Created  int64             `json:"created"`
	Access   *Access           `json:"access"`
	Removed  *int64            `json:"removed"`
	Tunnels  map[string]string `json:"tunnels,omitempty"` // which Macs these are: a replaced Mac has a new tunnel key
	Run      *Run              `json:"run"`
	LastKey  *string           `json:"last_key,omitempty"`
	Gone     bool              `json:"gone,omitempty"`
	// The follower's loopback ports the pair's key may listen on, set once an update or a port the leader
	// asked for is ready.
	Forwards       *[]int             `json:"forwards,omitempty"`
	ForwardOrigins map[string]*Origin `json:"forward_origins,omitempty"`
	AllowForwards  *AllowForwards     `json:"allow_forwards,omitempty"`
	AutoUpdate     *AutoUpdate        `json:"auto_update,omitempty"` // nil is on
	// Shared: the follower has another leader that is its primary one, whose instruction files are in the
	// follower's ~/.claude. This leader's are kept in a folder of their own. A pair from before a follower could
	// have several leaders is primary.
	Shared bool `json:"shared,omitempty"`
}

// AutoOn says whether the relay may update offload by itself on the leader's pairs. Updating any of them changes
// the leader's one offload, so it's off for all of them if it's off on one, as it can be from when each pair had
// its own setting. Nobody having set it is on.
func (s *State) AutoOn(leader string) bool { return s.autoOff(leader) == nil }

// autoOff is the setting that turns the leader's updates off, or nil.
func (s *State) autoOff(leader string) *AutoUpdate {
	for _, p := range s.sorted() {
		if p.Leader == leader && !p.removed() && !p.Gone && p.AutoUpdate != nil && !p.AutoUpdate.On {
			return p.AutoUpdate
		}
	}
	return nil
}

// setAuto keeps the leader's setting on each of its pairs, with what each has tried.
func (s *State) setAuto(leader string, on bool, by string, at int64) {
	for _, p := range s.sorted() {
		if p.Leader != leader || p.removed() || p.Gone {
			continue
		}
		tried := ""
		if p.AutoUpdate != nil {
			tried = p.AutoUpdate.Tried
		}
		p.AutoUpdate = &AutoUpdate{On: on, By: by, At: at, Tried: tried}
	}
}

// keepAutoOff puts a leader's "off" on all its pairs, so it outlasts the one it was set on.
func (s *State) keepAutoOff(leader string) {
	if off := s.autoOff(leader); off != nil {
		s.setAuto(leader, false, off.By, off.At)
	}
}

func (p *Pair) forwards() []int {
	if p.Forwards == nil {
		return []int{}
	}
	return *p.Forwards
}

// Running says whether a run of this pair is going.
func (p *Pair) Running() bool { return p.Run != nil && isActive(p.Run.State) }

func (p *Pair) removed() bool { return p.Removed != nil && *p.Removed != 0 }

type Host struct {
	Key   string `json:"key"`
	Login string `json:"login"`
}

type Plan struct {
	Text   string `json:"text"`
	Digest string `json:"digest"`
	Status string `json:"status"`
	Sent   int64  `json:"sent"`
}

type Mac struct {
	Role string  `json:"role"`
	Boot *string `json:"boot"`
	Done *string `json:"done"`
	Plan *Plan   `json:"plan"`
	Note string  `json:"note"`
}

type Request struct {
	Machine string  `json:"machine"`
	Kind    string  `json:"kind"`
	Text    string  `json:"text"`
	Digest  string  `json:"digest"`
	Status  string  `json:"status"`
	Sent    int64   `json:"sent"`
	Expires int64   `json:"expires"`
	By      *string `json:"by,omitempty"`
	Decided *int64  `json:"decided,omitempty"`
}

type Run struct {
	ID            string `json:"id"`
	Kind          string `json:"kind"`
	State         string `json:"state"`
	Started       int64  `json:"started"`
	Ended         *int64 `json:"ended,omitempty"`
	Why           string `json:"why"`
	InstallClaude bool   `json:"install_claude"`
	// Review is NoReview when the leader's Claude doesn't review this setup, or the id of the leader's Claude account
	// that does. "": the one its plain claude uses.
	Review   string              `json:"review,omitempty"`
	Requests map[string]*Request `json:"requests"`
	Host     *Host               `json:"host"`
	Macs     map[string]*Mac     `json:"macs"`
	Forwards *[]int              `json:"forwards,omitempty"`
	By       *string             `json:"by,omitempty"`
	Asked    *int                `json:"asked,omitempty"`
	Auto     bool                `json:"auto,omitempty"` // an update the relay started and approves itself
	// Primary: this update only makes the pair's leader the follower's primary one, once it's ready.
	Primary bool `json:"primary,omitempty"`
	// Needs is what only a person at the follower can do, as the leader's checks found it: the names on one
	// line, then what to do for each. The run is still ready.
	Needs string `json:"needs,omitempty"`
}

// RequestIDs is the run's requests in the order they were sent.
func (r *Run) RequestIDs() []string {
	ids := make([]string, 0, len(r.Requests))
	for id := range r.Requests {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		a, b := r.Requests[ids[i]], r.Requests[ids[j]]
		if a.Sent != b.Sent {
			return a.Sent < b.Sent
		}
		return ids[i] < ids[j]
	})
	return ids
}

// Valid says whether a loaded state can be used. One that can't stops everything, and opens no access.
func (s *State) Valid() bool {
	if s == nil || s.Version != 1 || s.Pairs == nil {
		return false
	}
	for id, p := range s.Pairs {
		if p == nil || p.ID != id || p.Run == nil || p.Run.Macs == nil {
			return false
		}
		if p.Run.Requests == nil {
			p.Run.Requests = map[string]*Request{}
		}
		for _, m := range p.Run.Macs {
			if m == nil {
				return false
			}
		}
		for _, r := range p.Run.Requests {
			if r == nil {
				return false
			}
		}
	}
	return true
}

// sorted is the pairs in the order they were made, as the Python dict kept them. A pair put in the map some
// other way (never by these rules) comes last, by when it was made.
func (s *State) sorted() []*Pair {
	out := make([]*Pair, 0, len(s.Pairs))
	seen := map[string]bool{}
	for _, id := range s.order {
		if p := s.Pairs[id]; p != nil && p.ID == id && !seen[id] {
			out, seen[id] = append(out, p), true
		}
	}
	var rest []*Pair
	for id, p := range s.Pairs {
		if !seen[id] && p != nil {
			rest = append(rest, p)
		}
	}
	sort.Slice(rest, func(i, j int) bool {
		if rest[i].Created != rest[j].Created {
			return rest[i].Created < rest[j].Created
		}
		return rest[i].ID < rest[j].ID
	})
	return append(out, rest...)
}

// add puts a new pair last.
func (s *State) add(p *Pair) {
	s.Pairs[p.ID] = p
	s.order = append(s.order, p.ID)
}

// drop takes a pair out.
func (s *State) drop(id string) {
	delete(s.Pairs, id)
	s.order = slices.DeleteFunc(s.order, func(o string) bool { return o == id })
}

// Digest covers everything that says what's being approved. Each part's length comes first, so parts can't be
// shifted into each other. The agent works this out the same way.
func Digest(kind, run, machine, request, text string) string {
	h := sha256.New()
	for _, part := range []string{"fleet-offload-1", kind, run, machine, request, text} {
		fmt.Fprintf(h, "%d:", len(part))
		h.Write([]byte(part))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func newID() string {
	b := make([]byte, 8)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func matches(re *regexp.Regexp, v any) bool {
	s, ok := v.(string)
	return ok && re.MatchString(s)
}

func str(v any) string { s, _ := v.(string); return s }

// intOf is v as a JSON integer, as Python's int: no bools, and no 2224.0 (see Decode).
func intOf(v any) (int, bool) {
	n, ok := v.(int)
	return n, ok
}

// PortsOK: up to MaxForwards different ports from 1024 to 65535.
func PortsOK(v any) ([]int, bool) {
	list, ok := v.([]any)
	if ints, isInts := v.([]int); isInts {
		list, ok = make([]any, len(ints)), true
		for i, n := range ints {
			list[i] = n
		}
	}
	if !ok || len(list) > MaxForwards {
		return nil, false
	}
	out := []int{}
	for _, x := range list {
		n, ok := intOf(x)
		if !ok || n < 1024 || n > 65535 || slices.Contains(out, n) {
			return nil, false
		}
		out = append(out, n)
	}
	return out, true
}

// Note is at most MaxNote characters. A long one keeps its start, which says what failed, and its end, where a
// command's output says why.
func Note(v any) string {
	text, ok := v.(string)
	if !ok {
		return ""
	}
	r := []rune(text)
	if len(r) <= MaxNote {
		return text
	}
	const head = 160
	return string(r[:head]) + " … " + string(r[len(r)-(MaxNote-head-3):])
}

// ---- one change ----

// Setup is one change to the state. SSHPort gives a Mac's SSH port on the relay, or 0. Events are the audit
// entries.
type Setup struct {
	S       *State
	Now     int64
	SSHPort func(machine string) int
	Events  []map[string]any
}

// New starts a change, expiring requests past their time.
func New(s *State, now int64, sshPort func(string) int) *Setup {
	st := &Setup{S: s, Now: now, SSHPort: sshPort}
	for _, p := range s.Pairs {
		st.expire(p.Run)
	}
	return st
}

func (st *Setup) log(what string, p *Pair, more ...any) {
	e := map[string]any{"at": st.Now, "what": what, "pair": p.ID, "run": p.Run.ID}
	for i := 0; i+1 < len(more); i += 2 {
		e[more[i].(string)] = more[i+1]
	}
	st.Events = append(st.Events, e)
}

// Do runs one rule, turning its refusal into an error.
func Do[T any](f func() T) (out T, err error) {
	defer catch(&err)
	return f(), nil
}

// ---- finding things ----

func (st *Setup) pair(id any) *Pair {
	s, _ := id.(string)
	p := st.S.Pairs[s]
	need(p != nil, 404, "no such link")
	return p
}

// mine is the pair whose current run this is, if this Mac is in it and the run is still going.
func (st *Setup) mine(machine string, runID any) *Pair {
	rid, ok := runID.(string)
	for _, p := range st.S.sorted() {
		if _, in := p.Run.Macs[machine]; in && ok && p.Run.ID == rid {
			need(isActive(p.Run.State), 409, "that run has ended")
			return p
		}
	}
	panic(&Problem{404, "no such run"})
}

// live is the pairs that still count: not removed, or removed and still being cleaned up. Cancelling the
// cleanup frees a Mac that's offline.
func (st *Setup) live(otherThan *Pair) []*Pair {
	var out []*Pair
	for _, p := range st.S.sorted() {
		if p != otherThan && (!p.removed() || isActive(p.Run.State)) {
			out = append(out, p)
		}
	}
	return out
}

// following is the leaders this Mac follows. A follower may have any number.
func (st *Setup) following(machine string, otherThan *Pair) []string {
	var out []string
	for _, p := range st.live(otherThan) {
		if p.Follower == machine {
			out = append(out, p.Leader)
		}
	}
	return out
}

// primaryOf is the leader whose instruction files this follower keeps in ~/.claude, or "" if none is: the
// primary pair was removed, and nobody has chosen another.
func (st *Setup) primaryOf(follower string) string {
	for _, p := range st.S.sorted() {
		if p.Follower == follower && !p.Shared && !p.removed() && !p.Gone {
			return p.Leader
		}
	}
	return ""
}

// leading is the followers this Mac leads. A leader may have any number.
func (st *Setup) leading(machine string, otherThan *Pair) []string {
	var out []string
	for _, p := range st.live(otherThan) {
		if p.Leader == machine {
			out = append(out, p.Follower)
		}
	}
	return out
}

// running: in a run that's still going, in any pair. A Mac never has two runs at once.
func (st *Setup) running(machine string, otherThan *Pair) bool {
	for _, p := range st.S.Pairs {
		if _, in := p.Run.Macs[machine]; p != otherThan && in && isActive(p.Run.State) {
			return true
		}
	}
	return false
}

// checkRoles: a Mac never both leads and follows: a leader holds every one of its pairs' keys, so its own leader
// could reach them. The same two Macs are never in two pairs.
func (st *Setup) checkRoles(leader, follower string, otherThan *Pair) {
	need(!slices.Contains(st.following(follower, otherThan), leader), 409, fmt.Sprintf("%s already follows %s", follower, leader))
	need(len(st.leading(follower, otherThan)) == 0, 409, fmt.Sprintf("%s leads other Macs, so it can't follow one", follower))
	bosses := st.following(leader, otherThan)
	need(len(bosses) == 0, 409, fmt.Sprintf("%s follows %s, so it can't lead", leader, strings.Join(bosses, " and ")))
	for _, m := range []string{leader, follower} {
		need(!st.running(m, otherThan), 409, fmt.Sprintf("a run for %s is still going", m))
	}
}

// checkShares: every leader of a follower with several must say which Mac it is, and the follower must keep their
// instructions apart. A Mac with an earlier Fleet or offload would still write to ~/.claude whoever leads.
func checkShares(machines map[string]Machine, macs ...string) {
	for _, m := range macs {
		need(machines[m].Shares, 409, fmt.Sprintf(
			"%s must be online with the latest Fleet and offload before a follower can have several leaders: update it first", m))
	}
}

// ---- admins ----

// newRun: installClaude means an admin allowed Fleet to download its pinned Claude Code on Macs without a
// tested one. It belongs to this run alone, like every approval. An update keeps the follower's host key and
// login from the run before it: the leader's checks compare them, and an update doesn't ask the follower again.
func (st *Setup) newRun(p *Pair, kind string, installClaude any) {
	ic, ok := installClaude.(bool)
	need(ok, 400, "say whether Fleet may download Claude Code")
	old := p.Run
	run := &Run{ID: newID(), Kind: kind, State: "waiting", Started: st.Now, InstallClaude: ic && kind == "setup",
		Requests: map[string]*Request{}, Macs: map[string]*Mac{
			p.Leader:   {Role: "leader"},
			p.Follower: {Role: "follower"},
		}}
	if old != nil && (kind == "update" || kind == "forward") {
		run.Host = old.Host
		if old.Forwards != nil {
			f := slices.Clone(*old.Forwards) // a retried update sets the same ports
			run.Forwards = &f
			run.By, run.Asked = old.By, old.Asked
		}
	}
	p.Run = run
}

// Create makes a pair. machines is the active registry, by id: each Mac's mode and tunnel key.
func (st *Setup) Create(machines map[string]Machine, leader, follower, folders, docker any, user string, installClaude any) *Pair {
	for _, m := range []any{leader, follower} {
		s, ok := m.(string)
		_, known := machines[s]
		need(ok && known, 404, "unknown machine")
		need(machines[s].Mode != "container", 409, fmt.Sprintf("%s only runs containers, so it can't be linked", s))
		need(slices.Contains([]string{"", "native", "both"}, machines[s].Mode), 409, fmt.Sprintf("%s only shares its terminals, so it can't be linked", s))
	}
	l, f := leader.(string), follower.(string)
	need(l != f, 400, "the leader and follower must be different Macs")
	st.checkRoles(l, f, nil)
	others := st.following(f, nil)
	if len(others) > 0 {
		checkShares(machines, append([]string{l, f}, others...)...)
	}
	raw, ok := folders.([]any)
	var names []string
	ok = ok && len(raw) > 0 && len(raw) <= 10
	for _, x := range raw {
		s, isStr := x.(string)
		if !isStr || !folderRE.MatchString(s) || slices.Contains(names, s) ||
			strings.ToLower(s) == "library" || strings.ToLower(s) == "applications" {
			ok = false
		}
		names = append(names, s)
	}
	need(ok, 400, "choose which folders in the leader's home folder may be copied")
	d, ok := docker.(bool)
	need(ok, 400, "say whether jobs can use Docker")
	p := &Pair{ID: newID(), Leader: l, Follower: f, Folders: names, Docker: d, By: user, Created: st.Now, Shared: len(others) > 0,
		Tunnels: map[string]string{l: machines[l].TunnelKey, f: machines[f].TunnelKey}}
	st.newRun(p, "setup", installClaude)
	st.S.add(p)
	st.S.keepAutoOff(l)
	st.log("created", p, "by", user, "leader", l, "follower", f, "folders", names, "docker", d, "install_claude", p.Run.InstallClaude, "shared", p.Shared)
	return p
}

// Machine is what the rules need of an active Mac.
type Machine struct {
	Mode      string
	TunnelKey string // its tunnel key without a comment
	Shares    bool   // its Fleet and offload can be in a follower's pairs with several leaders
	// Unreviewed: its Fleet can set up a link without Claude's review.
	Unreviewed bool
}

func (st *Setup) Cancel(pairID any, user string) *Pair {
	p := st.pair(pairID)
	need(isActive(p.Run.State), 409, "nothing is running")
	st.end(p, "cancelled", "cancelled by "+user)
	return p
}

// Retry starts a new run from the start: nothing approved in the old one carries over.
func (st *Setup) Retry(pairID any, user string, installClaude any) *Pair {
	p := st.pair(pairID)
	need(p.Run.State == "failed" || p.Run.State == "cancelled", 409, "only a failed or cancelled run can be retried")
	need(p.Run.Kind != "forward", 409, "a port the leader asked for is asked for again by the leader")
	need(!p.removed() || p.Run.Kind == "remove", 409, "that link has been removed")
	need(!p.Gone, 409, "one of its Macs was removed from Fleet")
	st.checkRoles(p.Leader, p.Follower, p)
	primary := p.Run.Primary
	st.newRun(p, p.Run.Kind, installClaude)
	p.Run.Primary = primary
	st.log("retried", p, "by", user, "install_claude", p.Run.InstallClaude)
	return p
}

// NoReview is the choice to set up a link without Claude reviewing it. Claude only ever writes notes: Fleet works out
// each Mac's steps, and each Mac's owner still approves them.
const NoReview = "none"

// AccountID is how a leader's Fleet names one of its Claude accounts.
var AccountID = regexp.MustCompile(`\A[0-9a-f]{16}\z`)

// ChooseReview says whether the leader's Claude reviews the setup that was just started, and as which account. can: the
// leader's Fleet knows the choice, or has that account now. An earlier Fleet would leave the choice out and start Claude.
func (st *Setup) ChooseReview(p *Pair, review any, can bool) {
	choice, ok := review.(string)
	account := AccountID.MatchString(choice)
	need(ok && (choice == "" || choice == NoReview || account), 400, "choose whether Claude reviews the setup")
	if choice == "" {
		return
	}
	need(p.Run.Kind == "setup", 409, "Claude only reviews a setup")
	need(can || !account, 409, fmt.Sprintf("%s doesn't have that Claude account now: choose again", p.Leader))
	need(can, 409, fmt.Sprintf("%s must be online with the newest Fleet to set up without Claude's review", p.Leader))
	p.Run.Review = choice
	st.log("review-chosen", p, "review", choice)
}

// Update installs the offload this Fleet bundles, on a pair that's set up: the leader's offload and the
// follower's entry script, each Mac's plan approved as in setup. The pair's relay access stays open
// throughout, and after, whatever happens to the update.
//
// forwards: the follower's loopback ports the pair's key may listen on from now on, so a job there can reach
// the same port on the leader (offload run --forward). nil keeps the pair's. The follower's plan rewrites its
// key line to match, and the pair keeps the new ports only once the update is ready.
func (st *Setup) Update(pairID any, user string, forwards any) *Pair {
	p := st.pair(pairID)
	if forwards == nil {
		forwards = p.forwards()
	}
	ports, ok := PortsOK(forwards)
	need(ok, 400, "ports must be up to 8 different numbers from 1024 to 65535")
	need(!p.removed() && !p.Gone, 409, "that link has been removed")
	need(p.Access != nil && p.Run.Host != nil, 409, "only a link that's set up can be updated")
	need(!isActive(p.Run.State), 409, "a run for this link is still going")
	st.checkRoles(p.Leader, p.Follower, p)
	st.newRun(p, "update", false)
	slices.Sort(ports)
	p.Run.Forwards, p.Run.By = &ports, &user
	st.log("update-started", p, "by", user, "forwards", ports)
	return p
}

// MakePrimary starts an update that only makes this pair's leader its follower's primary one: the follower's plan
// changes whose instruction files go in its ~/.claude. The other leaders' pairs become shared once it's ready.
func (st *Setup) MakePrimary(machines map[string]Machine, pairID any, user string) *Pair {
	p := st.pair(pairID)
	others := st.following(p.Follower, p)
	need(len(others) > 0 || p.Shared, 409, fmt.Sprintf("%s is the only leader of %s", p.Leader, p.Follower))
	checkShares(machines, append([]string{p.Leader, p.Follower}, others...)...)
	st.Update(pairID, user, nil)
	p.Run.Primary = true
	st.log("primary-asked", p, "by", user, "leader", p.Leader, "follower", p.Follower)
	return p
}

// SetAutoUpdate sets whether the relay updates offload by itself on the pair's leader, and so on all its pairs.
func (st *Setup) SetAutoUpdate(pairID any, user string, on any) *Pair {
	p := st.pair(pairID)
	o, ok := on.(bool)
	need(ok, 400, "say whether Fleet may update offload by itself")
	need(!p.removed() && !p.Gone, 409, "that link has been removed")
	st.S.setAuto(p.Leader, o, user, st.Now)
	st.log("auto-update-set", p, "by", user, "on", o, "leader", p.Leader)
	return p
}

// AutoCandidates are the pairs the relay could update by itself now, if a Mac in one turns out to have an
// earlier Fleet's offload: set up, allowed, and with neither Mac in a run.
func (st *Setup) AutoCandidates() []*Pair {
	var out []*Pair
	for _, p := range st.S.Pairs {
		if st.autoReady(p) {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b *Pair) int { return strings.Compare(a.ID, b.ID) })
	return out
}

func (st *Setup) autoReady(p *Pair) bool {
	return st.S.AutoOn(p.Leader) && !p.removed() && !p.Gone && p.Access != nil && p.Run != nil && p.Run.Host != nil &&
		!isActive(p.Run.State) && !st.running(p.Leader, p) && !st.running(p.Follower, p)
}

// AutoStart starts the relay's own update of a pair whose Macs run these Fleet versions, unless it already
// tried for them. It says whether it started one.
func (st *Setup) AutoStart(pairID, versions string) bool {
	p := st.S.Pairs[pairID]
	if p == nil || !st.autoReady(p) || versions == "" || (p.AutoUpdate != nil && p.AutoUpdate.Tried == versions) {
		return false
	}
	if p.AutoUpdate == nil {
		p.AutoUpdate = &AutoUpdate{On: true}
	}
	p.AutoUpdate.Tried = versions // before it starts: a try that can't start isn't repeated either
	var err error
	func() {
		defer catch(&err)
		st.Update(pairID, AutoBy, nil)
	}()
	if err != nil {
		st.log("auto-update-not-started", p, "why", err.Error())
		return false
	}
	p.Run.Auto = true
	return true
}

// ---- ports the leader asks for ----

// SetForwarding sets whether the pair's leader may open a port on its own (offload run --forward), with no one
// approving it, and which ports: only, or any from 1024 to 65535 when only is empty. Turning it off takes away
// the ports the leader asked for, with an update whose plans are approved as usual.
func (st *Setup) SetForwarding(pairID any, user string, on, only any) *Pair {
	p := st.pair(pairID)
	o, ok := on.(bool)
	need(ok, 400, "say whether the leader may open ports itself")
	if only == nil {
		only = []any{}
	}
	ports, ok := PortsOK(only)
	need(ok, 400, "ports must be up to 8 different numbers from 1024 to 65535")
	need(!p.removed() && !p.Gone, 409, "that link has been removed")
	var asked []int
	for port, origin := range p.ForwardOrigins {
		if origin != nil && origin.Asked {
			n, _ := strconv.Atoi(port)
			asked = append(asked, n)
		}
	}
	run := p.Run
	var runForwards []int
	if run.Forwards != nil {
		runForwards = *run.Forwards
	}
	taking := isActive(run.State) && run.Kind == "update" && !anyIn(asked, runForwards)
	takeBack := !o && !taking && anyIn(p.forwards(), asked)
	if takeBack {
		need(!isActive(p.Run.State), 409, "a run for this link is still going; try once it ends")
	}
	slices.Sort(ports)
	p.AllowForwards = &AllowForwards{On: o, Only: ports, By: user, At: st.Now}
	st.log("forwarding-set", p, "by", user, "on", o, "only", ports)
	if takeBack {
		keep := []any{}
		for _, port := range p.forwards() {
			if !slices.Contains(asked, port) {
				keep = append(keep, port)
			}
		}
		st.Update(pairID, user, keep)
	}
	return p
}

func anyIn(a, b []int) bool {
	for _, x := range a {
		if slices.Contains(b, x) {
			return true
		}
	}
	return false
}

func (st *Setup) leaderPair(machine string, follower any) *Pair {
	f, ok := follower.(string)
	if ok {
		for _, p := range st.S.sorted() {
			if p.Leader == machine && p.Follower == f && !p.removed() && !p.Gone {
				return p
			}
		}
		panic(&Problem{404, fmt.Sprintf("this Mac doesn't send jobs to %s", f)})
	}
	panic(&Problem{404, "no follower"})
}

// Answer is the state of a port the leader asked for, and why.
type Answer struct {
	State string `json:"state"`
	Why   string `json:"why"`
}

// AskForward: the leader asks to open port to follower. With the pair's switch on and the port allowed, a run
// that changes only the pair's ports starts, and the relay approves it.
func (st *Setup) AskForward(machine string, follower, port any) Answer {
	ports, ok := PortsOK([]any{port})
	need(ok, 400, "a port is a number from 1024 to 65535")
	n := ports[0]
	p := st.leaderPair(machine, follower)
	now := st.forwardStatus(n, p)
	if now.State == "allowed" || now.State == "pending" {
		return now
	}
	allow := p.AllowForwards
	refuse := func(why string) Answer { return Answer{"refused", why} }
	if allow == nil || !allow.On {
		return refuse("Allow port forwarding is off for this link on Fleet's dashboard")
	}
	if len(allow.Only) > 0 && !slices.Contains(allow.Only, n) {
		names := make([]string, len(allow.Only))
		for i, x := range allow.Only {
			names[i] = strconv.Itoa(x)
		}
		return refuse("the link allows the leader to open only " + strings.Join(names, ", "))
	}
	all := slices.Clone(p.forwards())
	if !slices.Contains(all, n) {
		all = append(all, n)
	}
	slices.Sort(all)
	if len(all) > MaxForwards {
		return refuse(fmt.Sprintf("the link already has %d ports, the most it can have", MaxForwards))
	}
	if p.Access == nil || p.Run.Host == nil {
		return refuse("the link isn't set up")
	}
	for _, m := range []string{p.Leader, p.Follower} {
		if st.running(m, nil) {
			return Answer{"busy", fmt.Sprintf("a run for %s is still going", m)}
		}
	}
	st.newRun(p, "forward", false)
	p.Run.Forwards, p.Run.By, p.Run.Asked = &all, &machine, &n
	st.log("forward-asked", p, "by", machine, "port", n, "forwards", all)
	return Answer{"pending", ""}
}

func (st *Setup) ForwardStatus(machine string, follower, port any) Answer {
	ports, ok := PortsOK([]any{port})
	need(ok, 400, "a port is a number from 1024 to 65535")
	return st.forwardStatus(ports[0], st.leaderPair(machine, follower))
}

func (st *Setup) forwardStatus(port int, p *Pair) Answer {
	run := p.Run
	if slices.Contains(p.forwards(), port) {
		return Answer{"allowed", ""}
	}
	if run.Kind == "forward" && run.Asked != nil && *run.Asked == port {
		if isActive(run.State) {
			return Answer{"pending", ""}
		}
		if run.State != "ready" {
			return Answer{"failed", run.Why}
		}
	}
	return Answer{"none", ""}
}

// Remove: access ends now. The cleanup on each Mac is a run of its own.
func (st *Setup) Remove(pairID any, user string) *Pair {
	p := st.pair(pairID)
	need(!p.removed(), 409, "that link has been removed")
	if isActive(p.Run.State) {
		st.end(p, "cancelled", "the link was removed")
	}
	if p.Access != nil {
		k := p.Access.Key // pairs approved before last_key was kept
		p.LastKey = &k
	}
	st.S.keepAutoOff(p.Leader)
	now := st.Now
	p.Access, p.Removed = nil, &now
	st.newRun(p, "remove", false)
	st.log("removed", p, "by", user)
	// Access ended above, whatever else is going on. A leader with other pairs may be busy with one of them:
	// its cleanup here then waits for a retry, so a Mac still never has two runs.
	for _, m := range []string{p.Leader, p.Follower} {
		if st.running(m, p) {
			st.end(p, "failed", fmt.Sprintf("a run for %s is still going; retry the cleanup once it ends", m))
			break
		}
	}
	st.forgetOld()
	return p
}

// Delete forgets a removed pair, so it's no longer listed. Its access ended when it was removed. Whatever a cleanup
// that didn't finish left on the Macs stays there. The audit log keeps its history.
func (st *Setup) Delete(pairID any, user string) *Pair {
	p := st.pair(pairID)
	need(p.removed(), 409, "remove the link before deleting it")
	need(!isActive(p.Run.State), 409, "its cleanup is still going; cancel it or let it finish first")
	st.S.drop(p.ID)
	st.log("deleted", p, "by", user)
	return p
}

// Reconcile ends the pairs whose Macs left Fleet or were replaced, in case that wasn't seen when it happened.
// tunnel gives an active Mac's tunnel key, or "".
func (st *Setup) Reconcile(tunnel func(string) string) []string {
	var ended []string
	for _, p := range st.S.sorted() {
		for _, m := range []string{p.Leader, p.Follower} {
			if !p.Gone && !sameMac(p, m, tunnel) {
				ended = append(ended, st.MachineGone(m)...)
			}
		}
	}
	return ended
}

// MachineGone: a Mac was removed or replaced in Fleet. Its pair ends, and there's no Mac left to clean up with.
func (st *Setup) MachineGone(machine string) []string {
	var ended []string
	for _, p := range st.S.sorted() {
		if (machine == p.Leader || machine == p.Follower) && !p.Gone {
			if isActive(p.Run.State) {
				st.end(p, "failed", machine+" was removed from Fleet")
			}
			st.S.keepAutoOff(p.Leader)
			if !p.removed() {
				now := st.Now
				p.Removed = &now
			}
			p.Access, p.Gone = nil, true
			st.log("machine-gone", p, "machine", machine)
			ended = append(ended, p.ID)
		}
	}
	return ended
}

// forgetOld keeps the newest removed pairs for the dashboard. The audit log has the rest.
func (st *Setup) forgetOld() {
	var old []*Pair
	for _, p := range st.S.sorted() {
		if p.removed() && slices.Contains(ended, p.Run.State) {
			old = append(old, p)
		}
	}
	sort.SliceStable(old, func(i, j int) bool { return *old[i].Removed < *old[j].Removed })
	for _, p := range old[:max(0, len(old)-KeepEnded)] {
		st.S.drop(p.ID)
	}
}

// ---- moving a run along ----

func (st *Setup) end(p *Pair, state, why string) {
	run := p.Run
	now := st.Now
	run.State, run.Why, run.Ended = state, why, &now
	for _, r := range run.Requests {
		if r.Status == "pending" || r.Status == "approved" {
			r.Status = "denied"
		}
	}
	for _, m := range run.Macs {
		if m.Plan != nil && m.Plan.Status == "pending" {
			m.Plan.Status = "denied"
		}
	}
	if run.Kind == "setup" && state != "ready" {
		p.Access = nil // a pair that isn't set up can't connect
	}
	if (run.Kind == "update" || run.Kind == "forward") && state == "ready" && run.Forwards != nil {
		origins := map[string]*Origin{}
		by := ""
		if run.By != nil {
			by = *run.By
		}
		for _, port := range *run.Forwards {
			k := strconv.Itoa(port)
			if o := p.ForwardOrigins[k]; o != nil {
				origins[k] = o
			} else {
				origins[k] = &Origin{By: by, At: st.Now, Asked: run.Kind == "forward"}
			}
		}
		f := slices.Clone(*run.Forwards) // both Macs' checks passed with them
		p.ForwardOrigins, p.Forwards = origins, &f
	}
	if run.Kind == "update" && run.Primary && state == "ready" {
		for _, o := range st.S.Pairs {
			if o.Follower == p.Follower {
				o.Shared = o != p
			}
		}
	}
	st.log(state, p, "why", why)
}

func (st *Setup) expire(run *Run) {
	for _, r := range run.Requests {
		if (r.Status == "pending" || r.Status == "approved") && st.Now >= r.Expires {
			r.Status = "expired"
		}
	}
}

func (st *Setup) advance(p *Pair) {
	run := p.Run
	all := func(f func(m *Mac) bool) bool {
		for _, m := range run.Macs {
			if !f(m) {
				return false
			}
		}
		return true
	}
	switch {
	case run.State == "waiting" && all(func(m *Mac) bool { return m.Boot != nil }) && (run.Host != nil || run.Kind != "setup"):
		run.State = "looking"
	case run.State == "looking" && all(func(m *Mac) bool { return m.Plan != nil }):
		run.State = "planned"
	case run.State == "planned" && all(func(m *Mac) bool { return m.Plan.Status == "approved" }):
		run.State = "setting-up"
	case doneOf[run.State] != "" && all(func(m *Mac) bool { return m.Done != nil && *m.Done == doneOf[run.State] }):
		if run.State == "checking" {
			if run.Kind == "setup" && p.Access == nil {
				st.end(p, "failed", "the leader's relay access was never approved")
				return
			}
			st.end(p, "ready", "")
			return
		}
		run.State = "checking"
	default:
		return
	}
	st.log("phase", p, "state", run.State)
}

// ---- agents ----

// Task is what a Mac should be doing, as the agent reads it.
type Task struct {
	Run           string    `json:"run"`
	Kind          string    `json:"kind"`
	State         string    `json:"state"`
	Role          string    `json:"role"`
	Leader        string    `json:"leader"`
	Follower      string    `json:"follower"`
	Folders       []string  `json:"folders"`
	Docker        bool      `json:"docker"`
	FollowerPort  *int      `json:"follower_port"`
	Forwards      []int     `json:"forwards"`
	Auto          bool      `json:"auto"`
	FollowerHost  *Host     `json:"follower_host"`
	PairKey       *string   `json:"pair_key"`
	InstallClaude bool      `json:"install_claude"`
	Review        string    `json:"review,omitempty"`
	Plan          *TaskPlan `json:"plan"`
	FollowerPlan  *string   `json:"follower_plan"`
	// Primary is the leader whose instruction files the follower keeps in ~/.claude after this run, "" for none.
	// nil: this run doesn't say.
	Primary *string `json:"primary,omitempty"`
}

type TaskPlan struct {
	Status string `json:"status"`
	Digest string `json:"digest"`
}

// Task is what this Mac should be doing, or nil. boot changes each time its agent starts.
func (st *Setup) Task(machine string, boot any) *Task {
	need(matches(bootRE, boot), 400, "bad boot id")
	b := boot.(string)
	var mine []*Pair
	for _, p := range st.S.sorted() {
		if _, in := p.Run.Macs[machine]; in && isActive(p.Run.State) {
			mine = append(mine, p)
		}
	}
	if len(mine) > 1 {
		return nil // the rules never allow two runs at once; if it happens anyway, this Mac does nothing
	}
	for _, p := range mine {
		run := p.Run
		mac := run.Macs[machine]
		if mac.Boot == nil {
			mac.Boot = &b
			st.log("joined", p, "machine", machine)
			st.advance(p)
		} else if *mac.Boot != b {
			// It may have been partway through something, so nothing is tried again.
			st.end(p, "failed", "the agent on "+machine+" restarted")
			continue
		}
		t := &Task{Run: run.ID, Kind: run.Kind, State: run.State, Role: mac.Role, Leader: p.Leader, Follower: p.Follower,
			Folders: p.Folders, Docker: p.Docker, FollowerHost: run.Host, InstallClaude: run.InstallClaude, Review: run.Review, Auto: run.Auto}
		if port := st.SSHPort(p.Follower); port != 0 {
			t.FollowerPort = &port
		}
		// An update brings the ports it sets; any other run, the pair's own.
		if run.Forwards != nil {
			t.Forwards = *run.Forwards
		} else {
			t.Forwards = p.forwards()
		}
		// Whose instruction files the follower keeps in ~/.claude once this run is done. Only a run that sets it
		// says so: a setup, or an update that changes it.
		if run.Kind == "setup" || run.Primary {
			leader := st.primaryOf(p.Follower)
			if run.Primary {
				leader = p.Leader
			}
			t.Primary = &leader
		}
		// The leader's approved key, so both Macs' final checks can compare it with what was set up. A removal
		// gets the last key approved, so each Mac can take out exactly that key.
		if p.Access != nil {
			k := p.Access.Key
			t.PairKey = &k
		} else if run.Kind == "remove" {
			t.PairKey = p.LastKey
		}
		if mac.Plan != nil {
			t.Plan = &TaskPlan{mac.Plan.Status, mac.Plan.Digest}
		}
		// The leader's Claude writes the notes for both Macs, so it gets the follower's plan once sent.
		if fp := run.Macs[p.Follower].Plan; machine == p.Leader && run.Kind == "setup" && run.State == "looking" && fp != nil {
			text := fp.Text
			t.FollowerPlan = &text
		}
		return t
	}
	return nil
}

func (st *Setup) checkBoot(p *Pair, machine string, boot any) {
	b := p.Run.Macs[machine].Boot
	need(matches(bootRE, boot) && b != nil && *b == boot.(string), 409, "the agent restarted")
}

// Identify takes the follower's own SSH host key and login name, which the leader pins. Setup can't start
// without them, and they can't change during a run.
func (st *Setup) Identify(machine string, runID, boot, key, login any) string {
	p := st.mine(machine, runID)
	st.checkBoot(p, machine, boot)
	run := p.Run
	need(run.Kind == "setup" && machine == p.Follower, 403, "only the follower in a setup can do that")
	need(matches(Ed25519, key) && matches(loginRE, login), 400, "that needs an ed25519 host key and a login name")
	host := &Host{Key: key.(string), Login: login.(string)}
	if run.Host == nil {
		run.Host = host
		st.log("identified", p, "machine", machine, "key", host.Key, "login", host.Login)
		st.advance(p)
	} else if *run.Host != *host {
		st.end(p, "failed", "the SSH host key or login name of "+machine+" changed")
	}
	return run.State
}

func (st *Setup) SubmitPlan(machine string, runID, boot, text, sent any) string {
	p := st.mine(machine, runID)
	st.checkBoot(p, machine, boot)
	run := p.Run
	mac := run.Macs[machine]
	need(run.State == "looking" || run.State == "planned", 409, "it's too late to change the plan")
	need(str(sent) == Digest("plan", run.ID, machine, "", str(text)) && isString(sent), 400, "the digest doesn't match")
	if mac.Plan != nil && mac.Plan.Digest == sent {
		return mac.Plan.Status // sent again
	}
	// One plan per Mac per run: an admin approves the plan they read, and a Mac can't fill the audit log.
	need(mac.Plan == nil, 409, "this Mac has already sent its plan; a new run can send another")
	value := Parse(text, MaxPlan)
	keys := []string{"steps", "claude_says"}
	if machine == p.Follower {
		keys = append(keys, "facts")
	}
	steps, isList := value["steps"].([]any)
	_, hasSays := value["claude_says"]
	need(hasSays && isList && onlyKeys(value, keys) && len(steps) <= MaxSteps, 400,
		fmt.Sprintf("a plan needs up to %d steps, and Claude's notes", MaxSteps))
	if facts, ok := value["facts"]; ok {
		m, isMap := facts.(map[string]any)
		need(isMap && len(PyDumps(m)) <= MaxFacts, 400, "the follower's facts aren't valid")
	}
	says, ok := value["claude_says"].(string)
	need(ok && utf8.RuneCountInString(says) <= MaxClaudeSays, 400, "Claude's notes aren't valid")
	for _, s := range steps {
		checkStep(s)
	}
	mac.Plan = &Plan{Text: text.(string), Digest: sent.(string), Status: "pending", Sent: st.Now}
	st.log("plan-sent", p, "machine", machine, "digest", sent, "text", text)
	if allowed, by := relaySteps(p, mac.Role); allowed != nil {
		// No one approves a port the leader asked for, or an update the relay started: the relay does, and only
		// for a plan that does nothing but that.
		ok := says == ""
		for _, s := range steps {
			step := s.(map[string]any)
			_, notFleets := step["input"].(map[string]any)["not_fleets"]
			_, skill := step["input"].(map[string]any)["skill"] // new guidance for Claude is a person's to approve
			if !slices.Contains(allowed, step["step"].(string)) || notFleets || skill {
				ok = false
			}
		}
		if !ok {
			why := fmt.Sprintf("a port the leader asks for may only change the link's ports, and %s's plan does more", machine)
			if run.Kind == "update" {
				why = fmt.Sprintf("Fleet updates offload by itself only when nothing else changes, and %s's plan does more: use Update offload to read and approve it", machine)
			}
			st.end(p, "failed", why)
			return "denied"
		}
		mac.Plan.Status = "approved"
		st.log("plan-approved", p, "machine", machine, "digest", sent, "by", by)
		st.advance(p) // to planned once both plans are in, then on, as both are approved already
	}
	st.advance(p)
	return mac.Plan.Status
}

func isString(v any) bool { _, ok := v.(string); return ok }

func onlyKeys(m map[string]any, allowed []string) bool {
	for k := range m {
		if !slices.Contains(allowed, k) {
			return false
		}
	}
	return true
}

func checkStep(v any) {
	s, ok := v.(map[string]any)
	_, hasStep := s["step"]
	_, hasInput := s["input"]
	_, hasWhy := s["why"]
	need(ok && hasStep && hasInput && hasWhy && onlyKeys(s, []string{"step", "input", "why", "asks_again", "after_both_macs_are_set_up"}),
		400, "a step needs a name, input and why")
	name, okName := s["step"].(string)
	_, okWhy := s["why"].(string)
	input, okInput := s["input"].(map[string]any)
	valid := okName && slices.Contains(Steps, name) && okWhy && okInput
	for _, v := range input {
		if _, isStr := v.(string); !isStr {
			valid = false
		}
	}
	for _, f := range []string{"asks_again", "after_both_macs_are_set_up"} {
		if v, present := s[f]; present && v != true {
			valid = false
		}
	}
	need(valid, 400, "a step isn't valid")
}

func checkAction(a map[string]any) {
	need(len(a) == 4 && hasAll(a, "tool", "input", "cwd", "reason"), 400, "an action needs a tool, input, cwd and reason")
	tool, okTool := a["tool"].(string)
	_, okInput := a["input"].(map[string]any)
	cwd, okCwd := a["cwd"].(string)
	_, okReason := a["reason"].(string)
	need(okTool && utf8.RuneCountInString(tool) > 0 && utf8.RuneCountInString(tool) <= 100 && okInput && okCwd &&
		strings.HasPrefix(cwd, "/") && okReason, 400, "an action isn't valid")
}

func hasAll(m map[string]any, keys ...string) bool {
	for _, k := range keys {
		if _, ok := m[k]; !ok {
			return false
		}
	}
	return true
}

func (st *Setup) DecidePlan(pairID, runID, machine, seen, approve any, user string) *Pair {
	p := st.pair(pairID)
	run := p.Run
	m, isStr := machine.(string)
	_, in := run.Macs[m]
	need(isStr && run.ID == str(runID) && isString(runID) && run.State == "planned" && in, 409, "that plan isn't waiting for approval")
	plan := run.Macs[m].Plan
	need(matches(digestRE, seen) && plan.Digest == seen, 409, "the plan has changed; read it again")
	need(plan.Status == "pending", 409, "that plan has already been decided")
	yes, ok := approve.(bool)
	need(ok, 400, "approve or deny")
	if yes {
		plan.Status = "approved"
	} else {
		plan.Status = "denied"
	}
	st.log("plan-"+plan.Status, p, "machine", m, "digest", seen, "by", user)
	if yes {
		st.advance(p)
	} else {
		st.end(p, "cancelled", fmt.Sprintf("%s denied the plan for %s", user, m))
	}
	return p
}

// Request asks for approval of one action, or of the leader's relay access. Sending it again changes nothing.
func (st *Setup) Request(machine string, runID, boot, request, kind, text, sent any) string {
	p := st.mine(machine, runID)
	st.checkBoot(p, machine, boot)
	run := p.Run
	need(run.State == "setting-up", 409, "nothing can be changed in this phase")
	k, _ := kind.(string)
	need(k == "action" || k == "relay-access", 400, "bad kind")
	need(matches(idRE, request), 400, "bad request id")
	rid := request.(string)
	need(isString(sent) && sent == Digest(k, run.ID, machine, rid, str(text)), 400, "the digest doesn't match")
	if old := run.Requests[rid]; old != nil {
		need(old.Machine == machine && old.Digest == sent, 409, "that request id is already used")
		return old.Status
	}
	need(len(run.Requests) < MaxRequests, 429, "too many requests in this run")
	total, pending := utf8.RuneCountInString(str(text)), 0
	for _, r := range run.Requests {
		total += utf8.RuneCountInString(r.Text)
		if r.Status == "pending" && r.Machine == machine {
			pending++
		}
	}
	need(total <= MaxRequestText, 429, "this run's requests are too long altogether")
	need(pending < MaxPending, 429, "too many requests are waiting")
	value := Parse(text, MaxAction)
	if k == "action" {
		checkAction(value)
	} else {
		st.checkAccess(p, machine, value)
	}
	r := &Request{Machine: machine, Kind: k, Text: text.(string), Digest: sent.(string), Status: "pending", Sent: st.Now,
		Expires: st.Now + Expires}
	run.Requests[rid] = r
	st.log("asked", p, "machine", machine, "request", rid, "kind", k, "digest", sent, "text", text)
	if steps, by := relaySteps(p, run.Macs[machine].Role); steps != nil {
		tool, _ := value["tool"].(string)
		allowed := false
		for _, s := range steps {
			if tool == "fleet:"+s {
				allowed = true
			}
		}
		if k == "action" && allowed {
			who, now := "relay", st.Now
			r.Status, r.By, r.Decided = "approved", &who, &now
			st.log("approved", p, "machine", machine, "request", rid, "digest", sent, "by", by)
			// Still "pending" to the Mac: an approval is only ever given out by take, once.
			return "pending"
		}
		if run.Kind == "update" {
			st.end(p, "failed", "Fleet updates offload by itself only when nothing else changes: use Update offload to read and approve this")
		} else {
			st.end(p, "failed", "a port the leader asks for may only change the link's ports")
		}
		return "denied"
	}
	return "pending"
}

// checkAccess: the only relay access there is: this pair's leader, with a bare key, to this pair's follower.
func (st *Setup) checkAccess(p *Pair, machine string, value map[string]any) {
	need(p.Run.Kind == "setup" && !p.removed(), 403, "only setup can ask for relay access")
	need(machine == p.Leader, 403, "only the leader can ask for relay access")
	need(len(value) == 2 && hasAll(value, "key", "port") && matches(Ed25519, value["key"]), 400,
		"relay access needs a bare ssh-ed25519 key and a port")
	port, ok := value["port"].(int)
	need(ok && port == st.SSHPort(p.Follower) && port != 0, 403,
		"relay access can only open the follower's SSH port")
	for _, o := range st.S.Pairs {
		need(!(o != p && o.Access != nil && o.Access.Key == value["key"]), 409, "another link uses that key")
	}
}

func (st *Setup) Decide(pairID, runID, request, seen, approve any, user string) *Pair {
	p := st.pair(pairID)
	run := p.Run
	rid, isStr := request.(string)
	_, in := run.Requests[rid]
	need(run.ID == str(runID) && isString(runID) && run.State == "setting-up" && isStr && in, 409, "that request isn't waiting for approval")
	r := run.Requests[rid]
	need(matches(digestRE, seen) && r.Digest == seen, 409, "the request has changed; read it again")
	need(r.Status == "pending", 409, "that request is already "+r.Status)
	yes, ok := approve.(bool)
	need(ok, 400, "approve or deny")
	if yes && r.Kind == "relay-access" {
		value := Parse(r.Text, MaxAction)
		st.checkAccess(p, r.Machine, value) // again: the pair or its ports may have changed
		key := value["key"].(string)
		p.Access = &Access{Key: key, Port: value["port"].(int), By: user, At: st.Now}
		// Kept after access ends, for removing the pair: the key may have reached the follower anyway.
		p.LastKey = &key
	}
	now := st.Now
	if yes {
		r.Status = "approved"
	} else {
		r.Status = "denied"
	}
	r.By, r.Decided = &user, &now
	st.log(r.Status, p, "machine", r.Machine, "request", rid, "digest", seen, "by", user)
	return p
}

// Take is the decision on a request. An approval is given out once: after that it's "used", even if the first
// reply was lost.
func (st *Setup) Take(machine string, runID, boot, request, sent any) string {
	p := st.mine(machine, runID)
	st.checkBoot(p, machine, boot)
	var r *Request
	if rid, ok := request.(string); ok {
		r = p.Run.Requests[rid]
	}
	need(r != nil && r.Machine == machine && isString(sent) && r.Digest == sent, 404, "no such request")
	status := r.Status
	if status == "approved" && p.Run.State != "setting-up" {
		r.Status, status = "expired", "expired" // an approval is only for the phase that asked for it
	}
	if status == "approved" {
		r.Status = "used"
		st.log("used", p, "machine", machine, "request", request, "digest", sent)
	}
	return status
}

// RequestOf is a request of this Mac's current run, or nil.
func (st *Setup) RequestOf(machine string, runID, request any) *Request {
	p := st.mine(machine, runID)
	rid, _ := request.(string)
	return p.Run.Requests[rid]
}

// Report is a Mac's progress: "note", "result" (what an action did), "set-up", "checked" or "failed".
func (st *Setup) Report(machine string, runID, boot, what, text any) string {
	p := st.mine(machine, runID)
	st.checkBoot(p, machine, boot)
	run := p.Run
	mac := run.Macs[machine]
	t := Note(text)
	need(!HasSecret(t), 422, "it may hold a secret")
	w, _ := what.(string)
	switch {
	case w == "failed":
		if t == "" {
			t = "setup failed"
		}
		st.end(p, "failed", machine+": "+t)
	case w == "note" || w == "result":
		mac.Note = t
		if w == "result" {
			st.log("result", p, "machine", machine, "text", t)
		}
	default:
		need(isString(what) && doneOf[run.State] == w && w != "", 409, "that doesn't fit this phase")
		for _, r := range run.Requests {
			need(!(r.Machine == machine && (r.Status == "pending" || r.Status == "approved")), 409, "a request is still waiting")
		}
		if mac.Done == nil || *mac.Done != w {
			mac.Done = &w
			if w == "checked" && mac.Role == "leader" {
				run.Needs = t
			}
			st.log(w, p, "machine", machine)
			st.advance(p)
		}
	}
	return run.State
}

// ---- relay access ----

func sameMac(p *Pair, machine string, tunnel func(string) string) bool {
	recorded := p.Tunnels[machine]
	return recorded != "" && tunnel(machine) == recorded
}

// Open is one pair's relay access that should be open now.
type Open struct {
	Key  string
	Port int
	Pair string
}

// Opens is the relay access that should be open now, checked again. tunnel gives an active Mac's tunnel key:
// a pair opens nothing once either Mac is gone or was replaced. A follower's port may be in several pairs, each with
// its own leader's key. A key opens one pair only.
func Opens(s *State, sshPort func(string) int, tunnel func(string) string) []Open {
	var out []Open
	keys := map[string]bool{}
	for _, p := range s.sorted() {
		a := p.Access
		// An update, or a port the leader asked for, runs on a pair that's set up, so whatever state it's in,
		// the pair's access stays open.
		if a == nil || p.removed() || (p.Run.Kind != "update" && p.Run.Kind != "forward" &&
			!slices.Contains([]string{"setting-up", "checking", "ready"}, p.Run.State)) {
			continue
		}
		if !sameMac(p, p.Leader, tunnel) || !sameMac(p, p.Follower, tunnel) {
			continue
		}
		port := sshPort(p.Follower)
		if !Ed25519.MatchString(a.Key) || port == 0 || a.Port != port || keys[a.Key] {
			continue
		}
		if !idRE.MatchString(p.ID) {
			return nil
		}
		keys[a.Key] = true
		out = append(out, Open{a.Key, port, p.ID})
	}
	return out
}
