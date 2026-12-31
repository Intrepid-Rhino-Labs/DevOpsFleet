package server

import (
	"net/http"
	"os"
	"strings"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/auth"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/httpx"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/machines"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/sshgw"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/store"
)

// Who may use which Mac. Its owner says (machines.Owners); being an admin, or the fleet's owner, gives nobody a way in.

// owners is who owns each Mac now. When that can't be read it is nil, which allows nobody anything.
func (s *Server) owners() *machines.Owners {
	o, err := s.Registry.Owners()
	if err != nil {
		s.logf("owners.json can't be read, so nobody may use any Mac: %v", err)
	}
	return o
}

// ownerOnly, as a stream's Use, is what only the Mac's owner may open, whatever they let others do: Fleet Terminal shows
// their live sessions and what was said in them.
const ownerOnly = "owner"

// ftermUse is what opening a Mac's Fleet Terminal takes: owning it, or on a relay for that only, its owner's permission.
func (s *Server) ftermUse() string {
	if s.OnlyTerminals {
		return machines.FleetTerminal
	}
	return ownerOnly
}

// StreamAllowed is the gateway's rule for a person's own stream from the browser (sshgw.Gateway.Allowed).
func (s *Server) StreamAllowed(m sshgw.Meta, port int) bool {
	if p, err := s.People.Get(m.Person); err != nil || p == nil {
		return false
	}
	ms, err := s.Registry.Active()
	if err != nil {
		return false
	}
	for _, x := range ms {
		if x.Ports().Web == port || x.Ports().VNC == port {
			if m.Use == ownerOnly {
				return s.owners().Owns(m.Person, x)
			}
			return s.owners().May(m.Person, x, m.Use)
		}
	}
	return false
}

// mayUse answers 403, and says who to ask, unless the person signed in may use m this way.
func (s *Server) mayUse(w http.ResponseWriter, r *http.Request, m *machines.Machine, use string) bool {
	o := s.owners()
	if o.May(s.person(r).ID, m, use) {
		return true
	}
	ask := "it has no owner, so an admin has to remove it and add it again"
	if id := o.Owner(m); id != "" {
		ask = "ask " + s.nameOf(id) + ", who owns it"
	}
	httpx.Error(w, httpx.Fail(403, "you aren't allowed to use this Mac that way: "+ask))
	return false
}

// nameOf is a person's name, for people to read.
func (s *Server) nameOf(id string) string {
	if p, _ := s.People.Get(id); p != nil {
		return p.Name
	}
	return "someone who left"
}

func (s *Server) exists(id string) bool {
	p, err := s.People.Get(id)
	return err == nil && p != nil
}

// manages answers 403 unless the person signed in owns m or is an admin: who may update and delete it.
func (s *Server) manages(w http.ResponseWriter, r *http.Request, m *machines.Machine) *auth.Person {
	p := s.person(r)
	if p.IsAdmin() || s.owners().Owns(p.ID, m) {
		return p
	}
	httpx.Error(w, httpx.Fail(403, "only this Mac's owner or an admin can do that"))
	return nil
}

// ownMachine is the Mac a request names, if the person signed in owns it.
func (s *Server) ownMachine(w http.ResponseWriter, r *http.Request) (*machines.Machine, *auth.Person) {
	m := s.activeMachine(w, r.PathValue("id"))
	if m == nil {
		return nil, nil
	}
	p := s.person(r)
	if !s.owners().Owns(p.ID, m) {
		httpx.Error(w, httpx.Fail(403, "only this Mac's owner can do that"))
		return nil, nil
	}
	return m, p
}

// getAccess tells a Mac's owner who may use it: everyone's setting, and each person's own, or null.
func (s *Server) getAccess(w http.ResponseWriter, r *http.Request) {
	m, owner := s.ownMachine(w, r)
	if m == nil {
		return
	}
	ps, err := s.People.List()
	if err != nil {
		httpx.Error(w, err)
		return
	}
	a := s.owners().Access(m)
	people := []map[string]any{}
	for _, p := range ps {
		if p.ID == owner.ID {
			continue
		}
		var may any
		if uses, set := a.People[p.ID]; set {
			may = uses
		}
		people = append(people, map[string]any{"id": p.ID, "name": p.Name, "may": may})
	}
	httpx.Reply(w, 200, map[string]any{"everyone": a.Everyone, "people": people})
}

// putAccess sets who may use a Mac. What someone may no longer do ends before the answer goes out.
func (s *Server) putAccess(w http.ResponseWriter, r *http.Request) {
	m, owner := s.ownMachine(w, r)
	if m == nil {
		return
	}
	var a machines.Access
	if err := httpx.ReadJSON(r, httpx.MaxBody, &a); err != nil {
		httpx.Error(w, err)
		return
	}
	if err := s.Registry.SetAccess(m.ID, owner.ID, a, s.exists); err != nil {
		httpx.Error(w, err)
		return
	}
	s.logf("owners: %s (%s) set who may use %s: everyone %v, people %v", owner.Name, owner.ID, m.ID, a.Everyone, a.People)
	s.Gateway.Recheck()
	s.getAccess(w, r)
}

// giveMachine hands a Mac to someone else. Only its owner can, and they keep nothing.
func (s *Server) giveMachine(w http.ResponseWriter, r *http.Request) {
	m, owner := s.ownMachine(w, r)
	if m == nil {
		return
	}
	var b struct {
		To string `json:"to"`
	}
	if err := httpx.ReadJSON(r, 4096, &b); err != nil {
		httpx.Error(w, err)
		return
	}
	if err := s.Registry.Give(m.ID, owner.ID, b.To, s.exists); err != nil {
		httpx.Error(w, err)
		return
	}
	s.logf("owners: %s (%s) gave %s to %s (%s)", owner.Name, owner.ID, m.ID, s.nameOf(b.To), b.To)
	if err := s.Vaults.forget(m.ID); err != nil {
		s.logf("vault: forgetting sign-ins for %s: %v", m.ID, err)
	}
	s.Gateway.Recheck()
	httpx.Reply(w, 200, map[string]any{"owner": map[string]string{"id": b.To, "name": s.nameOf(b.To)}})
}

// AssignOwners gives the Macs from before owners to whoever approved them, the first time this relay starts.
func (s *Server) AssignOwners() error {
	ps, err := s.People.List()
	if err != nil {
		return err
	}
	given, left, err := s.Registry.AssignOwners(func(name string) string {
		id := ""
		for _, p := range ps {
			// The old relay recorded a GitHub login, which a person moved from it keeps as their vault name.
			if strings.EqualFold(p.Name, name) || (p.VaultName != "" && strings.EqualFold(p.VaultName, name)) {
				if id != "" {
					return "" // two people could be meant
				}
				id = p.ID
			}
		}
		return id
	})
	for _, id := range given {
		s.logf("owners: %s belongs to the person who approved it", id)
	}
	for _, id := range left {
		s.logf("owners: %s has no owner, as nobody here is known to have approved it: remove it and add it again", id)
	}
	return err
}

// forget drops everyone's saved screen sign-in for a Mac id: another Mac under that id, or the same one in someone
// else's hands, must never be sent it.
func (v *Vaults) forget(id string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	files, err := os.ReadDir(v.Dir.Path("vault"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range files {
		if e.IsDir() || strings.HasPrefix(e.Name(), ".") || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		path, f := v.Dir.Path("vault", e.Name()), &vaultFile{}
		if _, err := store.Load(path, f); err != nil {
			continue // nobody can open a damaged vault either
		}
		if f.Saved[id] == nil {
			continue
		}
		delete(f.Saved, id)
		if err := store.Save(path, f, 0o600); err != nil {
			return err
		}
	}
	return nil
}
