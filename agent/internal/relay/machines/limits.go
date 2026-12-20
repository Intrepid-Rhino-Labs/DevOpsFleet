package machines

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/config"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/offers"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/store"
)

// A Mac's owner can limit when it starts offload jobs: one set of limits for jobs from their own Macs, and one for
// everyone else's. The relay keeps them and the Mac's agent copies them to it, where offload's worker checks them
// before each job (owner_refusals in offload/worker.py).
//
// They hold for people using offload as it is. They aren't a barrier: Offload gives full control of the Mac's user
// account.
//
// This is kept in limits.json, apart from owners.json: an older relay, run again after a rollback, would drop fields
// it doesn't know. An entry counts only for the Mac and the owner it was made by.

// JobLimits are what must hold before a job starts. One left at its zero value doesn't apply.
type JobLimits struct {
	AwayMin int            `json:"away_min"` // minutes since the keyboard or mouse was last used
	Hours   []config.Hours `json:"hours"`    // inside one of these, in the Mac's own time
	OnPower bool           `json:"on_power"`
	CPU     int            `json:"cpu"`    // percent busy that its CPU must be below
	Memory  int            `json:"memory"` // percent used that its memory must be below
	OneJob  bool           `json:"one_job"`
}

// Any says whether any limit applies.
func (l JobLimits) Any() bool {
	return l.AwayMin != 0 || len(l.Hours) > 0 || l.OnPower || l.CPU != 0 || l.Memory != 0 || l.OneJob
}

func (l JobLimits) check() error {
	if l.AwayMin != 0 && (l.AwayMin < 5 || l.AwayMin > 240) {
		return fail(400, "minutes away must be 5 to 240")
	}
	for _, percent := range []int{l.CPU, l.Memory} {
		if percent != 0 && (percent < 10 || percent > 95) {
			return fail(400, "a percentage must be 10 to 95")
		}
	}
	if len(l.Hours) > 7 {
		return fail(400, "there can be at most 7 sets of hours")
	}
	if _, err := offers.ParseRules(config.Rules{Hours: l.Hours}); err != nil {
		return fail(400, "%v", err)
	}
	return nil
}

func (l JobLimits) clean() JobLimits {
	if l.Hours == nil {
		l.Hours = []config.Hours{}
	}
	return l
}

// Limits are a Mac's: for jobs from other people's Macs, and from its owner's own.
type Limits struct {
	Others JobLimits `json:"others"`
	Mine   JobLimits `json:"mine"`
}

type limited struct {
	Pubkey string `json:"pubkey"`
	Owner  string `json:"owner"`
	Limits
}

// AllLimits is limits.json as it was read.
type AllLimits struct {
	Macs map[string]*limited `json:"macs"`
}

// Of is m's limits, given who owns it.
func (a *AllLimits) Of(o *Owners, m *Machine) Limits {
	var l Limits
	if a != nil && m != nil {
		if e := a.Macs[m.ID]; e != nil && e.Owner != "" && e.Pubkey == m.Pubkey && o.Owns(e.Owner, m) {
			l = e.Limits
		}
	}
	return Limits{l.Others.clean(), l.Mine.clean()}
}

// SentLimits is what a Mac's agent is given, and keeps for offload's worker to read.
type SentLimits struct {
	Limits
	Leaders []string `json:"leaders"` // the owner's own Macs, whose jobs Mine is for
	Set     bool     `json:"set"`
	ID      string   `json:"id"` // changes when anything else here does; the agent says which it has
}

// Sent is what m should be given.
func (a *AllLimits) Sent(o *Owners, ms []*Machine, m *Machine) SentLimits {
	s := SentLimits{Limits: a.Of(o, m), Leaders: []string{}}
	s.Set = s.Others.Any() || s.Mine.Any()
	if owner := o.Owner(m); owner != "" {
		for _, x := range ms {
			if x.ID != m.ID && o.Owns(owner, x) {
				s.Leaders = append(s.Leaders, x.ID)
			}
		}
	}
	slices.Sort(s.Leaders)
	b, _ := json.Marshal(s)
	sum := sha256.Sum256(b)
	s.ID = hex.EncodeToString(sum[:8])
	return s
}

func (r *Registry) limitsPath() string { return r.Dir.Path("limits.json") }

func (r *Registry) loadLimits() (*AllLimits, error) {
	a := &AllLimits{}
	if _, err := store.Load(r.limitsPath(), a); err != nil {
		return nil, err
	}
	if a.Macs == nil {
		a.Macs = map[string]*limited{}
	}
	return a, nil
}

// Limits reads every Mac's limits. With an error, nobody knows what they are.
func (r *Registry) Limits() (*AllLimits, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.loadLimits()
}

// SetLimits replaces a Mac's limits. Only its owner can.
func (r *Registry) SetLimits(id, by string, l Limits) error {
	for _, set := range []JobLimits{l.Others, l.Mine} {
		if err := set.check(); err != nil {
			return err
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	m, err := r.owns(id, by)
	if err != nil {
		return err
	}
	a, err := r.loadLimits()
	if err != nil {
		return err
	}
	if l.Others.Any() || l.Mine.Any() {
		a.Macs[id] = &limited{m.Pubkey, by, Limits{l.Others.clean(), l.Mine.clean()}}
	} else {
		delete(a.Macs, id)
	}
	return store.Save(r.limitsPath(), a, 0o600)
}

// dropLimits forgets a Mac's limits once someone else owns it. If that fails they still don't count, as they're the
// last owner's. Under r.mu.
func (r *Registry) dropLimits(id string) {
	if a, err := r.loadLimits(); err == nil && a.Macs[id] != nil {
		delete(a.Macs, id)
		_ = store.Save(r.limitsPath(), a, 0o600)
	}
}
