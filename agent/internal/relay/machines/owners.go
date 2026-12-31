package machines

import (
	"slices"
	"strings"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/store"
)

// Every Mac has an owner, the person who added it, who says what other people may do with it: admins and the
// fleet's owner included. Only the Mac's owner can hand it to someone else. Admins can delete a Mac, never take it.
//
// This is kept in owners.json, apart from machines.json: an older relay, run again after a rollback, would drop
// fields it doesn't know. An entry counts only for the Mac whose tunnel key it has. A Mac with no entry, or a file
// that can't be read, means nobody may use it, and nobody is ever made its owner by a guess.

// What a person may do with a Mac. Terminal and Offload each give full control of its user's account.
const (
	Terminal = "terminal" // the web terminal, and SSH through the relay
	Screen   = "screen"   // screen sharing, in the browser or the Mac's own app
	Offload  = "offload"  // the person's own Macs may send jobs to it
	// FleetTerminal: the terminals of the Fleet Terminal app, on a relay for that only (Registry.OnlyTerminals). As full
	// control as Terminal. It is given to people by name, never to everyone.
	FleetTerminal = "fleet-terminal"
)

// Uses is every permission a whole Mac has.
var Uses = []string{Terminal, Screen, Offload}

// wrongCodesPerHour is how many wrong pairing codes one person may type in an hour.
const wrongCodesPerHour = 10

// Access is who may do what with a Mac, besides its owner.
type Access struct {
	Everyone []string `json:"everyone"`
	// People has a person's own setting, by id, which wins over Everyone: an empty list blocks them.
	People map[string][]string `json:"people"`
}

type owned struct {
	Pubkey string `json:"pubkey"`
	Owner  string `json:"owner"` // a person's id
	Access Access `json:"access"`
}

// Owners is owners.json as it was read.
type Owners struct {
	// Since is when the file was first written, so the changeover from Macs without owners happens once.
	Since int64             `json:"since"`
	Macs  map[string]*owned `json:"macs"`

	onlyTerminals bool // of the Registry it was read by
}

// uses is what there is to allow on m.
func (o *Owners) uses(m *Machine) []string {
	switch {
	case o.onlyTerminals && m.ModeOf() == ModeTerminals:
		return []string{FleetTerminal}
	case !o.onlyTerminals && (WholeMac(m.ModeOf()) || RunsVM(m.ModeOf())):
		return Uses
	}
	return nil // to its owner either
}

func (o *Owners) of(m *Machine) *owned {
	if o == nil || m == nil || m.Status != "active" {
		return nil
	}
	if e := o.Macs[m.ID]; e != nil && e.Owner != "" && e.Pubkey == m.Pubkey {
		return e
	}
	return nil
}

// Owner is the id of the person who owns m, or "".
func (o *Owners) Owner(m *Machine) string {
	if e := o.of(m); e != nil {
		return e.Owner
	}
	return ""
}

// Owns says whether person owns m.
func (o *Owners) Owns(person string, m *Machine) bool { return person != "" && o.Owner(m) == person }

// Allowed is what person may do with m.
func (o *Owners) Allowed(person string, m *Machine) []string {
	e := o.of(m)
	if e == nil || person == "" {
		return []string{}
	}
	uses := o.uses(m)
	if e.Owner == person {
		return append([]string{}, uses...)
	}
	if own, set := e.Access.People[person]; set {
		return cleanUses(own, uses)
	}
	return cleanUses(e.Access.Everyone, everyone(uses))
}

// May says whether person may use m this way.
func (o *Owners) May(person string, m *Machine, use string) bool {
	return slices.Contains(o.Allowed(person, m), use)
}

// Access is m's settings, for its owner.
func (o *Owners) Access(m *Machine) Access {
	out := Access{Everyone: []string{}, People: map[string][]string{}}
	if e := o.of(m); e != nil {
		all := o.uses(m)
		out.Everyone = cleanUses(e.Access.Everyone, everyone(all))
		for id, uses := range e.Access.People {
			out.People[id] = cleanUses(uses, all)
		}
	}
	return out
}

// everyone is what of uses may be allowed to everyone at once.
func everyone(uses []string) []string {
	return slices.DeleteFunc(slices.Clone(uses), func(u string) bool { return u == FleetTerminal })
}

// cleanUses is the permissions in list that are among all, each once, in order.
func cleanUses(list, all []string) []string {
	out := []string{}
	for _, u := range all {
		if slices.Contains(list, u) {
			out = append(out, u)
		}
	}
	return out
}

func (r *Registry) ownersPath() string { return r.Dir.Path("owners.json") }

func (r *Registry) loadOwners() (*Owners, error) {
	o := &Owners{}
	if _, err := store.Load(r.ownersPath(), o); err != nil {
		return nil, err
	}
	if o.Macs == nil {
		o.Macs = map[string]*owned{}
	}
	o.onlyTerminals = r.OnlyTerminals
	return o, nil
}

func (r *Registry) saveOwners(o *Owners) error {
	if o.Since == 0 {
		o.Since = r.now().Unix()
	}
	return store.Save(r.ownersPath(), o, 0o600)
}

// Owners reads who owns each Mac. With an error it is nil, which allows nobody anything.
func (r *Registry) Owners() (*Owners, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.loadOwners()
}

// AssignOwners gives each Mac from before owners to the person who approved it, once for this relay. person finds
// someone's id by the name in the registry, or "". It returns the Macs it gave an owner, and those it couldn't.
func (r *Registry) AssignOwners(person func(name string) string) (given, left []string, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	o, err := r.loadOwners()
	if err != nil || o.Since != 0 {
		return nil, nil, err
	}
	reg, err := r.load()
	if err != nil {
		return nil, nil, err
	}
	for _, m := range reg {
		if m.Status != "active" {
			continue
		}
		id := ""
		if m.ApprovedBy != "" {
			id = person(m.ApprovedBy)
		}
		if id == "" {
			left = append(left, m.ID)
			continue
		}
		o.Macs[m.ID] = &owned{Pubkey: m.Pubkey, Owner: id}
		given = append(given, m.ID)
	}
	return given, left, r.saveOwners(o)
}

// own runs change on the entry of the active Mac id, which by must own, and saves.
func (r *Registry) own(id, by string, change func(e *owned) error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, err := r.owns(id, by); err != nil {
		return err
	}
	o, err := r.loadOwners()
	if err != nil {
		return err
	}
	if err := change(o.Macs[id]); err != nil {
		return err
	}
	return r.saveOwners(o)
}

// owns is the active Mac id if by owns it, or why not. Under r.mu.
func (r *Registry) owns(id, by string) (*Machine, error) {
	reg, err := r.load()
	if err != nil {
		return nil, err
	}
	i := slices.IndexFunc(reg, func(m *Machine) bool { return m.ID == id && m.Status == "active" })
	if i < 0 {
		return nil, fail(404, "unknown machine")
	}
	o, err := r.loadOwners()
	if err != nil {
		return nil, err
	}
	if !o.Owns(by, reg[i]) {
		return nil, fail(403, "only this Mac's owner can do that")
	}
	return reg[i], nil
}

// SetAccess replaces who may do what with a Mac. exists says whether a person is in the fleet.
func (r *Registry) SetAccess(id, by string, a Access, exists func(id string) bool) error {
	return r.own(id, by, func(e *owned) error {
		all := Uses
		if r.OnlyTerminals {
			all = []string{FleetTerminal}
			if len(a.Everyone) > 0 {
				return fail(400, "a Mac's terminals are shared with people by name, not with everyone")
			}
		}
		next := Access{Everyone: cleanUses(a.Everyone, all), People: map[string][]string{}}
		lists := [][]string{a.Everyone}
		for person, uses := range a.People {
			if !exists(person) {
				return fail(400, "no such person")
			}
			lists = append(lists, uses)
			if person != e.Owner {
				next.People[person] = cleanUses(uses, all)
			}
		}
		for _, uses := range lists {
			for _, u := range uses {
				if !slices.Contains(all, u) {
					return fail(400, "a permission is one of %s", strings.Join(all, ", "))
				}
			}
		}
		e.Access = next
		return nil
	})
}

// Give hands a Mac to someone else. Nobody but its owner can. The new owner starts with nobody else allowed.
func (r *Registry) Give(id, by, to string, exists func(id string) bool) error {
	err := r.own(id, by, func(e *owned) error {
		if to == by {
			return fail(400, "it's already yours")
		}
		if !exists(to) {
			return fail(400, "no such person")
		}
		e.Owner, e.Access = to, Access{}
		return nil
	})
	if err == nil {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.dropLimits(id)
	}
	return err
}

// RemovePerson runs remove, which takes person out of the fleet, unless they own Macs: nobody else could ever
// own those. Their permissions on other Macs go too.
func (r *Registry) RemovePerson(person string, remove func() error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	reg, err := r.load()
	if err != nil {
		return err
	}
	o, err := r.loadOwners()
	if err != nil {
		return err
	}
	var theirs []string
	for _, m := range reg {
		if o.Owns(person, m) {
			theirs = append(theirs, m.Label)
		}
	}
	if len(theirs) > 0 {
		return fail(409, "they own %s: they must give those Macs to someone else, or an admin must remove them from the fleet, first",
			strings.Join(theirs, ", "))
	}
	if err := remove(); err != nil {
		return err
	}
	changed := false
	for _, e := range o.Macs {
		if _, has := e.Access.People[person]; has {
			delete(e.Access.People, person)
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return r.saveOwners(o)
}

// tooManyCodes says whether person has typed too many wrong codes in the last hour; wrong counts one more.
func (r *Registry) tooManyCodes(person string, now time.Time) bool {
	recent := slices.DeleteFunc(r.wrong[person], func(t time.Time) bool { return now.Sub(t) >= time.Hour })
	if r.wrong == nil {
		r.wrong = map[string][]time.Time{}
	}
	r.wrong[person] = recent
	return len(recent) >= wrongCodesPerHour
}
