package server

import (
	"net/http"
	"sync"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/httpx"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/machines"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/offloadrules"
)

// The limits a Mac's owner sets on the offload jobs it starts (machines/limits.go). Each Mac's agent is given its own
// with the answer to its task call, and says in that call which it has.

// limitsSaid is what each Mac's agent last said about limits. It's kept in memory: after a restart, the next call
// from each Mac, seconds later, fills it again.
type limitsSaid struct {
	mu   sync.Mutex
	macs map[string]macSaid
}

type macSaid struct {
	has   string // the limits it keeps for its own jobs, by their id; "" if its Fleet doesn't know limits
	heeds bool   // the offload it runs jobs with checks them on the follower
}

func (l *limitsSaid) get(id string) macSaid {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.macs[id]
}

// set keeps what a Mac said, and whether that changed.
func (l *limitsSaid) set(id string, said macSaid) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.macs == nil {
		l.macs = map[string]macSaid{}
	}
	changed := l.macs[id] != said
	l.macs[id] = said
	return changed
}

// heldFor is the Mac whose Fleet or offload must be updated before a pair opens, or "". Another person's pair stays
// closed while either Mac would ignore the limits its follower's owner set for other people. One whose run is going
// stays open: that may be the update it needs.
func (s *Server) heldFor(all *machines.AllLimits, o *machines.Owners, ms []*machines.Machine, p *offloadrules.Pair) string {
	l, f := machineIn(ms, p.Leader), machineIn(ms, p.Follower)
	if l == nil || f == nil || p.Running() || o.Owns(o.Owner(l), f) {
		return ""
	}
	if all != nil && !all.Of(o, f).Others.Any() {
		return ""
	}
	if all == nil || s.said.get(f.ID).has == "" {
		return f.ID
	}
	if !s.said.get(l.ID).heeds {
		return l.ID
	}
	return ""
}

// allLimits is every Mac's limits, or nil when they can't be read.
func (s *Server) allLimits() *machines.AllLimits {
	all, err := s.Registry.Limits()
	if err != nil {
		s.logf("limits: %v", err)
		return nil
	}
	return all
}

// pairLimits adds to a pair's view which limits apply to it, and which Mac holds it closed until it's updated.
func (s *Server) pairLimits(view map[string]any, all *machines.AllLimits, o *machines.Owners, ms []*machines.Machine, p *offloadrules.Pair, rights pairRights) map[string]any {
	view["limits"], view["held_for"] = nil, ""
	l, f := machineIn(ms, p.Leader), machineIn(ms, p.Follower)
	if !rights.any() || l == nil || f == nil || all == nil {
		return view
	}
	set := all.Of(o, f)
	use := set.Others
	if o.Owns(o.Owner(l), f) {
		use = set.Mine
	}
	if use.Any() {
		view["limits"] = use
	}
	view["held_for"] = s.heldFor(all, o, ms, p)
	return view
}

// takeLimits keeps what a Mac's agent said about limits in its task call, and returns what it should have: nil, which
// leaves what it has alone, when that can't be read.
func (s *Server) takeLimits(m *machines.Machine, has, heeds any) any {
	h, _ := has.(string)
	k, _ := heeds.(bool)
	if s.said.set(m.ID, macSaid{h, k}) {
		s.Gateway.Recheck()
	}
	ms, err := s.Registry.Active()
	o, all := s.owners(), s.allLimits()
	if err != nil || o == nil || all == nil {
		return nil
	}
	return all.Sent(o, ms, m)
}

func (s *Server) getLimits(w http.ResponseWriter, r *http.Request) {
	m, _ := s.ownMachine(w, r)
	if m == nil {
		return
	}
	all, err := s.Registry.Limits()
	if err != nil {
		httpx.Error(w, err)
		return
	}
	ms, err := s.Registry.Active()
	if err != nil {
		httpx.Error(w, err)
		return
	}
	sent, said := all.Sent(s.owners(), ms, m), s.said.get(m.ID)
	httpx.Reply(w, 200, map[string]any{"others": sent.Others, "mine": sent.Mine,
		"received": said.has == sent.ID, "understood": said.has != ""})
}

// putLimits sets a Mac's limits. They reach the Mac with its agent's next call, within seconds.
func (s *Server) putLimits(w http.ResponseWriter, r *http.Request) {
	m, owner := s.ownMachine(w, r)
	if m == nil {
		return
	}
	var l machines.Limits
	if err := httpx.ReadJSON(r, httpx.MaxBody, &l); err != nil {
		httpx.Error(w, err)
		return
	}
	if err := s.Registry.SetLimits(m.ID, owner.ID, l); err != nil {
		httpx.Error(w, err)
		return
	}
	s.logf("limits: %s (%s) set %s's offload limits: others %+v, own %+v", owner.Name, owner.ID, m.ID, l.Others, l.Mine)
	s.Gateway.Recheck()
	s.getLimits(w, r)
}
