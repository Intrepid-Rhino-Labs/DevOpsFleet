// Package machines is the relay's registry of Macs and the enrollment that adds them: a Mac asks to join
// (public), shows a pairing code, and someone who may add Macs approves it by typing that code, which makes them
// its owner (owners.go). It keeps the files
// web/fleet-api.py kept, machines.json and enrollments.json, in the same shape.
package machines

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/store"
)

const (
	MaxIndex         = 63
	PendingTTL       = time.Hour
	DecidedTTL       = time.Hour
	MaxPending       = 5
	MaxPendingPerNet = 2
	// A relay for Fleet Terminal only is joined from a public app, and lists nobody's waiting Macs, so more may wait. Those
	// of one provider's customer (an IPv6 /48 holds 65,536 networks) can't take all the room.
	MaxPendingTerminals = 50
	MaxPendingPerSite   = 6
	EnrollPerNetPerHr   = 10
	AgentsAPIPort       = 7700
	pairingAlphabet     = "ACDEFGHJKLMNPQRTUVWXY34679" // no look-alikes (0/O, 1/I/L, 2/Z, 5/S, 8/B)
)

const (
	ModeNative    = "native"
	ModeContainer = "container"
	ModeBoth      = "both"
	ModeTerminals = "terminals" // Fleet Terminal's own terminals, for the Mac's owner, and nothing else of the Mac
)

// What a Mac of each mode can be used for. Each names the modes that have it, so a mode this relay doesn't know, or one
// added later, has nothing until it's listed.

// WholeMac: its own SSH, terminals and screen, and offload.
func WholeMac(mode string) bool { return mode == ModeNative || mode == ModeBoth }

// RunsVM: a VM for agents' containers.
func RunsVM(mode string) bool { return mode == ModeContainer || mode == ModeBoth }

// HasFterm: Fleet Terminal, when it's open there and lets its owner in.
func HasFterm(mode string) bool { return WholeMac(mode) || mode == ModeTerminals }

// Managed: its Fleet is updated from here, and may lend slots.
func Managed(mode string) bool { return WholeMac(mode) || RunsVM(mode) }

var (
	MachineID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	Ed25519   = regexp.MustCompile(`^ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[A-Za-z0-9+/]{43}$`)
	macUser   = regexp.MustCompile(`^[a-z_][a-z0-9_.-]{0,31}$`)
	RequestID = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)
	notIDChar = regexp.MustCompile(`[^a-z0-9-]+`)
)

// ReservedIDs would collide with routes or with the relay's own state files.
var ReservedIDs = map[string]bool{"api": true, "assets": true, "static": true, "enroll": true, "join": true,
	"oauth2": true, "screen": true, "vendor": true, "machines": true, "enrollments": true, "vault": true,
	"layouts": true, "passkey": true, "compute": true, "slots": true,
	// The Go relay's own routes and files.
	"auth": true, "setup": true, "invite": true, "users": true, "sessions": true, "download": true,
	"signin": true, "people": true}

// Ports on the relay for a machine's index. The relay holds none of them open: each is a route to the Mac's
// tunnel connection (see the sshgw package). ws was websockify's and is kept for the dashboard's data.
type Ports struct{ SSH, Web, VNC, WS, VMSSH int }

func PortsOf(index int) Ports {
	return Ports{SSH: 2222 + index, Web: 7681 + index, VNC: 5901 + index, WS: 6081 + index, VMSSH: 3222 + index}
}

// ModePorts are the ports a Mac of each mode forwards, by name.
func ModePorts(mode string, index int) map[string]int {
	p := PortsOf(index)
	switch mode {
	case ModeContainer:
		return map[string]int{"web": p.Web, "vmssh": p.VMSSH}
	case ModeBoth:
		return map[string]int{"ssh": p.SSH, "web": p.Web, "vnc": p.VNC, "vmssh": p.VMSSH}
	case ModeNative:
		return map[string]int{"ssh": p.SSH, "web": p.Web, "vnc": p.VNC}
	case ModeTerminals:
		return map[string]int{"web": p.Web}
	default:
		return map[string]int{}
	}
}

// RelayUser is the SSH login a Mac of this mode tunnels as. Container Macs log in as boxhost, which may also
// open a forward to the agents API; native Macs as tunnel, which may not.
func RelayUser(mode string) string {
	switch mode {
	case ModeContainer, ModeBoth:
		return "boxhost"
	case ModeNative, ModeTerminals:
		return "tunnel"
	}
	return "" // no login: a mode this relay doesn't know
}

// Machine is one entry of machines.json.
type Machine struct {
	ID         string `json:"id"`
	Label      string `json:"label"`
	Detail     string `json:"detail"`
	Index      int    `json:"index"`
	Pubkey     string `json:"pubkey"`
	MacUser    string `json:"mac_user"`
	Status     string `json:"status"` // active | revoked
	EnrolledAt *int64 `json:"enrolled_at"`
	ApprovedBy string `json:"approved_by,omitempty"`
	AgentKey   string `json:"agent_key,omitempty"`
	Mode       string `json:"mode,omitempty"`
	RevokedAt  int64  `json:"revoked_at,omitempty"`
	RevokedBy  string `json:"revoked_by,omitempty"`
}

// ModeOf is the machine's mode; entries from before modes are native.
func (m *Machine) ModeOf() string {
	if m.Mode == "" {
		return ModeNative
	}
	return m.Mode
}

func (m *Machine) Ports() Ports { return PortsOf(m.Index) }

// Enrollment is one entry of enrollments.json.
type Enrollment struct {
	Hostname    string  `json:"hostname"`
	Model       string  `json:"model"`
	Arch        string  `json:"arch"`
	OS          string  `json:"os"`
	MacUser     string  `json:"mac_user"`
	Pubkey      string  `json:"pubkey"`
	Mode        string  `json:"mode"`
	Request     string  `json:"request"`
	Token       string  `json:"token"` // sha256 hex of the Mac's bearer token
	PairingCode string  `json:"pairing_code"`
	IP          string  `json:"ip"`
	Created     float64 `json:"created"`
	Status      string  `json:"status"` // pending | approved | rejected
	DecidedAt   float64 `json:"decided_at,omitempty"`
	DecidedBy   string  `json:"decided_by,omitempty"`
	Machine     string  `json:"machine,omitempty"`
}

// JoinRequest is what a joining Mac sends (enroll.Request on the agent's side).
type JoinRequest struct {
	Hostname string `json:"hostname"`
	Model    string `json:"model"`
	Arch     string `json:"arch"`
	OS       string `json:"os"`
	MacUser  string `json:"mac_user"`
	Pubkey   string `json:"pubkey"`
	Mode     string `json:"mode"`
}

// Started is the reply to a join: the token is shown once, the relay keeps its hash.
type Started struct {
	Request     string `json:"request"`
	Token       string `json:"token"`
	PairingCode string `json:"pairing_code"`
	PollSeconds int    `json:"poll_seconds"`
}

// Error carries the HTTP status the API answers with.
type Error struct {
	Code int
	Msg  string
}

func (e *Error) Error() string { return e.Msg }

func fail(code int, format string, a ...any) error { return &Error{code, fmt.Sprintf(format, a...)} }

// Registry is machines.json and enrollments.json behind one lock.
type Registry struct {
	Dir store.Dir
	Now func() time.Time
	// OnlyTerminals: this relay is for Fleet Terminal and nothing else, so Macs join in that mode only, and an owner may
	// let others use its terminals.
	OnlyTerminals bool
	// AgentsKeySet says whether the relay has an agents server's key, which container modes need.
	AgentsKeySet func() bool

	mu   sync.Mutex
	hits map[string][]time.Time // joins per network in the last hour
	// wrong is each person's wrong pairing codes in the last hour.
	wrong map[string][]time.Time
}

func (r *Registry) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Registry) machinesPath() string    { return r.Dir.Path("machines.json") }
func (r *Registry) enrollmentsPath() string { return r.Dir.Path("enrollments.json") }

// load reads every registry entry (any status). Active entries from before agent keys get one, saved.
func (r *Registry) load() ([]*Machine, error) {
	var reg []*Machine
	if _, err := store.Load(r.machinesPath(), &reg); err != nil {
		return nil, err
	}
	changed := false
	for _, m := range reg {
		if m.Status == "active" && m.AgentKey == "" {
			m.AgentKey = NewKey()
			changed = true
		}
	}
	if changed {
		if err := r.save(reg); err != nil {
			return nil, err
		}
	}
	return reg, nil
}

func (r *Registry) save(reg []*Machine) error {
	if reg == nil {
		reg = []*Machine{}
	}
	return store.Save(r.machinesPath(), reg, 0o600)
}

// All returns every registry entry, revoked ones included.
func (r *Registry) All() ([]*Machine, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.load()
}

// Active returns the machines in the fleet.
func (r *Registry) Active() ([]*Machine, error) {
	all, err := r.All()
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(all, func(m *Machine) bool { return m.Status != "active" }), nil
}

// Get returns an active machine by id, or nil.
func (r *Registry) Get(id string) (*Machine, error) {
	ms, err := r.Active()
	if err != nil {
		return nil, err
	}
	for _, m := range ms {
		if m.ID == id {
			return m, nil
		}
	}
	return nil, nil
}

// ByAgentKey returns the active machine holding key, or nil.
func (r *Registry) ByAgentKey(key string) (*Machine, error) {
	if key == "" {
		return nil, nil
	}
	ms, err := r.Active()
	if err != nil {
		return nil, err
	}
	for _, m := range ms {
		if subtle.ConstantTimeCompare([]byte(m.AgentKey), []byte(key)) == 1 {
			return m, nil
		}
	}
	return nil, nil
}

func (r *Registry) loadEnrollments(now time.Time) ([]*Enrollment, error) {
	var items []*Enrollment
	if _, err := store.Load(r.enrollmentsPath(), &items); err != nil {
		return nil, err
	}
	t := float64(now.UnixNano()) / 1e9
	return slices.DeleteFunc(items, func(e *Enrollment) bool {
		if e.Status == "pending" {
			return t-e.Created >= PendingTTL.Seconds()
		}
		at := e.DecidedAt
		if at == 0 {
			at = e.Created
		}
		return t-at >= DecidedTTL.Seconds()
	}), nil
}

func (r *Registry) saveEnrollments(items []*Enrollment) error {
	if items == nil {
		items = []*Enrollment{}
	}
	return store.Save(r.enrollmentsPath(), items, 0o600)
}

// ModesOffered are the modes a Mac may join in: a container VM is only of use to an agents server.
func (r *Registry) ModesOffered() []string {
	if r.OnlyTerminals {
		return []string{ModeTerminals}
	}
	if r.AgentsKeySet != nil && r.AgentsKeySet() {
		return []string{ModeNative, ModeContainer, ModeBoth, ModeTerminals}
	}
	return []string{ModeNative, ModeTerminals}
}

// NetBucket counts an IPv6 address by its /64, which one machine usually holds whole.
func NetBucket(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	a = a.Unmap()
	if a.Is4() {
		return a.String()
	}
	p, _ := a.Prefix(64)
	return p.String()
}

// site counts an IPv6 address by its /48, the most that one customer is usually given.
func site(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil || a.Unmap().Is4() {
		return NetBucket(ip)
	}
	p, _ := a.Prefix(48)
	return p.String()
}

func (r *Registry) rateLimited(ip string, now time.Time) bool {
	if r.hits == nil {
		r.hits = map[string][]time.Time{}
	}
	if len(r.hits) > 1000 {
		for k, v := range r.hits {
			if len(v) == 0 || now.Sub(v[len(v)-1]) >= time.Hour {
				delete(r.hits, k)
			}
		}
	}
	key := NetBucket(ip)
	hits := slices.DeleteFunc(r.hits[key], func(t time.Time) bool { return now.Sub(t) >= time.Hour })
	if len(hits) >= EnrollPerNetPerHr {
		r.hits[key] = hits
		return true
	}
	r.hits[key] = append(hits, now)
	return false
}

// PlainText is short, visible text: no control, format (bidi overrides, zero-width), private-use or
// unassigned characters, so one Mac can't make its request look like another's.
func PlainText(v string) bool {
	n := utf8.RuneCountInString(v)
	if n < 1 || n > 64 || !utf8.ValidString(v) || v != strings.TrimSpace(v) {
		return false
	}
	for _, c := range v {
		if unicode.In(c, unicode.C) || !unicode.In(c, unicode.L, unicode.M, unicode.N, unicode.P, unicode.S, unicode.Z) {
			return false
		}
	}
	return true
}

// Join records a Mac's request to join, from ip.
func (r *Registry) Join(req JoinRequest, ip string) (*Started, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	if r.rateLimited(ip, now) {
		return nil, fail(429, "too many requests; try again later")
	}
	if req.Mode == "" {
		req.Mode = ModeNative // apps from before modes send none
	}
	if req.Mode != ModeNative && req.Mode != ModeContainer && req.Mode != ModeBoth && req.Mode != ModeTerminals {
		return nil, fail(400, "mode must be native, container, both or terminals")
	}
	if r.OnlyTerminals && req.Mode != ModeTerminals {
		return nil, fail(400, "this relay is for Fleet Terminal only: add the Mac from Fleet Terminal's own menu")
	}
	if !slices.Contains(r.ModesOffered(), req.Mode) {
		return nil, fail(400, "this fleet has no agents server, so Macs join for terminal and screen only")
	}
	if !PlainText(req.Hostname) || !PlainText(req.Model) || !PlainText(req.OS) {
		return nil, fail(400, "hostname, model and os must be short printable text")
	}
	if (req.Arch != "arm64" && req.Arch != "x86_64") || !macUser.MatchString(req.MacUser) {
		return nil, fail(400, "bad arch or mac_user")
	}
	if !Ed25519.MatchString(req.Pubkey) {
		return nil, fail(400, "pubkey must be a bare ssh-ed25519 key")
	}
	reg, err := r.load()
	if err != nil {
		return nil, err
	}
	items, err := r.loadEnrollments(now)
	if err != nil {
		return nil, err
	}
	for _, m := range reg {
		if m.Pubkey == req.Pubkey && m.Status == "active" {
			return nil, fail(409, "this key already belongs to a machine")
		}
	}
	pending, sameNet, sameSite, codes := 0, 0, 0, map[string]bool{}
	for _, e := range items {
		if e.Status != "pending" {
			continue
		}
		if e.Pubkey == req.Pubkey {
			return nil, fail(409, "this key is already waiting for approval")
		}
		pending++
		codes[e.PairingCode] = true
		if site(e.IP) == site(ip) {
			sameSite++
		}
		if NetBucket(e.IP) == NetBucket(ip) {
			sameNet++
		}
	}
	if sameNet >= MaxPendingPerNet {
		return nil, fail(429, "this network already has requests waiting for approval")
	}
	most := MaxPending
	if r.OnlyTerminals {
		most = MaxPendingTerminals
		if sameSite >= MaxPendingPerSite {
			return nil, fail(429, "this network already has requests waiting for approval")
		}
	}
	if pending >= most {
		return nil, fail(429, "too many machines waiting for approval")
	}
	code := pairingCode()
	for codes[code] { // a code alone has to say which Mac it is (Find)
		code = pairingCode()
	}
	token := NewKey()
	e := &Enrollment{Hostname: req.Hostname, Model: req.Model, Arch: req.Arch, OS: req.OS, MacUser: req.MacUser,
		Pubkey: req.Pubkey, Mode: req.Mode, Request: randomURL(16), Token: TokenHash(token),
		PairingCode: code, IP: ip, Created: float64(now.UnixNano()) / 1e9, Status: "pending"}
	if err := r.saveEnrollments(append(items, e)); err != nil {
		return nil, err
	}
	return &Started{Request: e.Request, Token: token, PairingCode: e.PairingCode, PollSeconds: 3}, nil
}

// Poll answers a joining Mac: its status, and once approved, its machine. A wrong token or an unknown or
// expired request is not found. An approved request whose machine left the fleet reads rejected.
func (r *Registry) Poll(request, token string) (status string, m *Machine, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	items, err := r.loadEnrollments(r.now())
	if err != nil {
		return "", nil, err
	}
	var e *Enrollment
	for _, x := range items {
		if x.Request == request {
			e = x
		}
	}
	if e == nil || token == "" || subtle.ConstantTimeCompare([]byte(e.Token), []byte(TokenHash(token))) != 1 {
		return "", nil, fail(404, "no such request")
	}
	if e.Status != "approved" {
		return e.Status, nil, nil
	}
	reg, err := r.load()
	if err != nil {
		return "", nil, err
	}
	for _, m := range reg {
		if m.ID == e.Machine && m.Status == "active" {
			return "approved", m, nil
		}
	}
	return "rejected", nil, nil
}

// PendingView is a pending request as the dashboard lists it. The pairing code isn't in it: whoever could read it
// here could approve someone else's Mac and own it. It's read off the Mac.
type PendingView struct {
	Request     string `json:"request"`
	Hostname    string `json:"hostname"`
	Model       string `json:"model"`
	Arch        string `json:"arch"`
	OS          string `json:"os"`
	MacUser     string `json:"mac_user"`
	IP          string `json:"ip"`
	Mode        string `json:"mode"`
	Fingerprint string `json:"fingerprint"`
	Age         int64  `json:"age"`
	SuggestedID string `json:"suggested_id"`
}

// Pending lists the requests waiting for approval.
func (r *Registry) Pending() ([]PendingView, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	items, err := r.loadEnrollments(now)
	if err != nil {
		return nil, err
	}
	out := []PendingView{}
	t := float64(now.UnixNano()) / 1e9
	for _, e := range items {
		if e.Status != "pending" {
			continue
		}
		out = append(out, viewOf(e, t))
	}
	return out, nil
}

func viewOf(e *Enrollment, now float64) PendingView {
	mode := e.Mode
	if mode == "" {
		mode = ModeNative
	}
	sid := strings.Trim(notIDChar.ReplaceAllString(strings.ToLower(e.Hostname), "-"), "-")
	if len(sid) > 32 {
		sid = strings.Trim(sid[:32], "-")
	}
	if sid == "" {
		sid = "mac"
	}
	return PendingView{Request: e.Request, Hostname: e.Hostname,
		Model: e.Model, Arch: e.Arch, OS: e.OS, MacUser: e.MacUser, IP: e.IP, Mode: mode,
		Fingerprint: Fingerprint(e.Pubkey), Age: int64(now - e.Created), SuggestedID: sid}
}

// Found is the waiting Mac a code belongs to. Its SuggestedID is free. Mine is a Mac the person has already under the same
// name: this may be that one, joining again.
type Found struct {
	PendingView
	Mine *Mine `json:"mine,omitempty"`
}

type Mine struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

// Find is the waiting Mac that shows code, for a relay that lists none of them. Wrong codes count as they do in Approve.
func (r *Registry) Find(code string, by By) (*Found, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	items, err := r.loadEnrollments(now)
	if err != nil {
		return nil, err
	}
	if r.tooManyCodes(by.ID, now) {
		return nil, fail(429, "too many wrong codes; try again in an hour")
	}
	i := slices.IndexFunc(items, func(e *Enrollment) bool { return e.Status == "pending" && SameCode(code, e.PairingCode) })
	if i < 0 {
		r.wrong[by.ID] = append(r.wrong[by.ID], now)
		return nil, fail(404, "no Mac is waiting with that code: check it on the Mac, or ask there for a new one")
	}
	reg, err := r.load()
	if err != nil {
		return nil, err
	}
	o, err := r.loadOwners()
	if err != nil {
		return nil, err
	}
	f := &Found{PendingView: viewOf(items[i], float64(now.UnixNano())/1e9)}
	taken := map[string]*Machine{}
	for _, m := range reg {
		if m.Status == "active" {
			taken[m.ID] = m
		}
	}
	if m := taken[f.SuggestedID]; m != nil && o.Owns(by.ID, m) {
		f.Mine = &Mine{ID: m.ID, Label: m.Label}
	}
	base := f.SuggestedID
	for n := 2; taken[f.SuggestedID] != nil || ReservedIDs[f.SuggestedID]; n++ {
		end := fmt.Sprintf("-%d", n)
		f.SuggestedID = strings.TrimRight(base[:min(len(base), 32-len(end))], "-") + end
	}
	return f, nil
}

// By is the person who approves a Mac.
type By struct{ ID, Name string }

// Approval is what someone sends to approve a request.
type Approval struct {
	Code    string `json:"code"`
	ID      string `json:"id"`
	Label   string `json:"label"`
	Detail  string `json:"detail"`
	Replace bool   `json:"replace"`
}

// Approved says what an approval did: Replaced is set when it took the place of an active machine, whose
// connections must end now.
type Approved struct {
	Machine  *Machine
	Replaced bool
}

// Approve adds a pending request's Mac to the fleet. The person approving types the code the Mac shows:
// approving the wrong request (a lookalike from someone else) fails here instead of relying on a careful look.
// They become the Mac's owner. Only a Mac's owner can put another in its place: anyone else would take it over.
func (r *Registry) Approve(request string, a Approval, by By) (*Approved, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	items, err := r.loadEnrollments(now)
	if err != nil {
		return nil, err
	}
	e := pendingIn(items, request)
	if e == nil {
		return nil, fail(404, "no such pending request")
	}
	if r.tooManyCodes(by.ID, now) {
		return nil, fail(429, "too many wrong codes; try again in an hour")
	}
	if !SameCode(a.Code, e.PairingCode) {
		r.wrong[by.ID] = append(r.wrong[by.ID], now)
		return nil, fail(403, "the code doesn't match this request; check the Mac")
	}
	if !MachineID.MatchString(a.ID) || ReservedIDs[a.ID] {
		return nil, fail(400, "id must be lowercase letters, digits and dashes")
	}
	label, detail := a.Label, a.Detail
	if label == "" {
		label = e.Hostname
	}
	if detail == "" {
		detail = e.Model + " · " + e.Arch
	}
	if !PlainText(label) || !PlainText(detail) {
		return nil, fail(400, "label and detail must be short printable text")
	}
	reg, err := r.load()
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(reg, func(m *Machine) bool { return m.ID == a.ID })
	replacing := i >= 0 && reg[i].Status == "active"
	if replacing && !a.Replace {
		return nil, fail(409, "%s already exists; choose replace to swap in this Mac", a.ID)
	}
	o, err := r.loadOwners()
	if err != nil {
		return nil, err
	}
	if replacing && !o.Owns(by.ID, reg[i]) {
		return nil, fail(403, "%s belongs to someone else, so only they can replace it; use another id", a.ID)
	}
	var index int
	if replacing {
		index = reg[i].Index
	}
	if i >= 0 {
		reg = slices.Delete(reg, i, i+1)
	}
	if !replacing {
		var ok bool
		if index, ok = freeIndex(reg); !ok {
			return nil, fail(507, "no free machine slots")
		}
	}
	at := now.Unix()
	m := &Machine{ID: a.ID, Label: label, Detail: detail, Index: index, Pubkey: e.Pubkey, MacUser: e.MacUser,
		Status: "active", EnrolledAt: &at, ApprovedBy: by.Name, AgentKey: NewKey(), Mode: e.Mode}
	// Its owner is saved first, so no Mac is ever in the fleet without one. A replaced Mac keeps its permissions.
	before, entry := o.Macs[a.ID], &owned{Pubkey: m.Pubkey, Owner: by.ID}
	if replacing {
		entry.Access = before.Access
	}
	o.Macs[a.ID] = entry
	if err := r.saveOwners(o); err != nil {
		return nil, err
	}
	if err := r.save(append(reg, m)); err != nil {
		if o.Macs[a.ID] = before; before == nil {
			delete(o.Macs, a.ID)
		}
		return nil, errors.Join(err, r.saveOwners(o))
	}
	e.Status, e.DecidedAt, e.DecidedBy, e.Machine = "approved", float64(now.UnixNano())/1e9, by.Name, a.ID
	if err := r.saveEnrollments(items); err != nil {
		return nil, err
	}
	return &Approved{Machine: m, Replaced: replacing}, nil
}

// Reject turns a pending request down.
func (r *Registry) Reject(request, by string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	items, err := r.loadEnrollments(now)
	if err != nil {
		return err
	}
	e := pendingIn(items, request)
	if e == nil {
		return fail(404, "no such pending request")
	}
	e.Status, e.DecidedAt, e.DecidedBy = "rejected", float64(now.UnixNano())/1e9, by
	return r.saveEnrollments(items)
}

// Revoke takes a machine out of the fleet, and it has no owner any more. Its index is free again.
func (r *Registry) Revoke(id, by string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	reg, err := r.load()
	if err != nil {
		return err
	}
	for _, m := range reg {
		if m.ID == id && m.Status == "active" {
			m.Status, m.RevokedAt, m.RevokedBy = "revoked", r.now().Unix(), by
			if err := r.save(reg); err != nil {
				return err
			}
			o, err := r.loadOwners()
			if err != nil {
				return nil // it can't be read, so it allows nobody anything, and the Mac is gone
			}
			delete(o.Macs, id)
			return r.saveOwners(o)
		}
	}
	return fail(404, "unknown machine")
}

func pendingIn(items []*Enrollment, request string) *Enrollment {
	for _, e := range items {
		if e.Request == request && e.Status == "pending" {
			return e
		}
	}
	return nil
}

func freeIndex(reg []*Machine) (int, bool) {
	used := map[int]bool{}
	for _, m := range reg {
		if m.Status == "active" {
			used[m.Index] = true
		}
	}
	for i := 0; i <= MaxIndex; i++ {
		if !used[i] {
			return i, true
		}
	}
	return 0, false
}

// SameCode compares a typed pairing code with the real one, ignoring case, spaces and dashes.
func SameCode(typed, code string) bool {
	norm := func(c string) string {
		return strings.ToUpper(strings.Map(func(r rune) rune {
			if r == '-' || unicode.IsSpace(r) {
				return -1
			}
			return r
		}, c))
	}
	return typed != "" && subtle.ConstantTimeCompare([]byte(norm(typed)), []byte(norm(code))) == 1
}

func pairingCode() string {
	b := make([]byte, 6)
	for i := range b {
		b[i] = pairingAlphabet[randomInt(len(pairingAlphabet))]
	}
	return string(b[:3]) + "-" + string(b[3:])
}

func randomInt(n int) int {
	var b [1]byte
	for {
		rand.Read(b[:])
		if int(b[0]) < 256-256%n { // no modulo bias
			return int(b[0]) % n
		}
	}
}

func randomURL(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// NewKey is a fresh secret, as Python's secrets.token_urlsafe(32): 43 base64url characters.
func NewKey() string { return randomURL(32) }

// TokenHash is how the relay stores a bearer secret.
func TokenHash(token string) string {
	h := sha256.Sum256([]byte(token))
	return hex.EncodeToString(h[:])
}

// Fingerprint is OpenSSH's SHA256 fingerprint of a public key line.
func Fingerprint(pubkey string) string {
	f := strings.Fields(pubkey)
	if len(f) < 2 {
		return ""
	}
	blob, err := base64.StdEncoding.DecodeString(f[1])
	if err != nil {
		return ""
	}
	h := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(h[:])
}

// AsError returns e's HTTP status and message when err is an *Error.
func AsError(err error) (*Error, bool) {
	var e *Error
	ok := errors.As(err, &e)
	return e, ok
}
