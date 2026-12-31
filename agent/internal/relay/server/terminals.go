package server

import (
	"context"
	"net/http"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/auth"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/httpx"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/machines"
)

// A relay for Fleet Terminal only (relay.json's "only"): people add Macs, use the terminals of the Fleet Terminal app on
// them, and let others in, Mac by Mac. It has the routes listed here and no others, so nothing else of Fleet can be
// reached on it, whoever asks. Unlike in a fleet, people don't know of Macs that are neither theirs nor shared with them.

func (s *Server) terminalRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /enroll", s.enrollModes)
	mux.HandleFunc("POST /enroll", s.enrollCreate)
	mux.HandleFunc("GET /enroll/{request}", s.enrollPoll)
	mux.HandleFunc("GET /api/me", s.me)
	mux.HandleFunc("POST /api/enrollments/find", s.findWaiting)
	mux.HandleFunc("POST /api/enrollments/{request}/{action}", s.decide)
	mux.HandleFunc("GET /api/machines", s.terminalMacs)
	mux.HandleFunc("POST /api/machines/{id}/revoke", s.hidden(s.revoke))
	mux.HandleFunc("GET /api/machines/{id}/access", s.hidden(s.getAccess))
	mux.HandleFunc("PUT /api/machines/{id}/access", s.hidden(s.putAccess))
	mux.HandleFunc("POST /api/machines/{id}/owner", s.hidden(s.giveMachine))
	mux.HandleFunc("GET /api/list-keys", s.myListKeys)
	mux.HandleFunc("POST /api/list-keys", s.makeListKey)
	mux.HandleFunc("DELETE /api/list-keys/{id}", s.dropListKey)
	mux.HandleFunc("GET /api/list", s.list)
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) { httpx.Error(w, httpx.Fail(404, "not found")) })
	mux.HandleFunc("/", s.terminalRest)
}

// terminalPages are the paths its one page answers.
var terminalPages = map[string]bool{"/": true, "/signin": true, "/signin/email": true, "/setup": true, "/invite": true, "/people": true}

func (s *Server) terminalRest(w http.ResponseWriter, r *http.Request) {
	p := path.Clean(r.URL.Path)
	first, tail, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	get := r.Method == http.MethodGet || r.Method == http.MethodHead
	switch {
	case terminalPages[r.URL.Path] && get:
		s.serveFile(w, r, "terminals.html")
	case get && (strings.HasPrefix(p, "/assets/") || p == "/favicon.svg" || p == "/version.json"):
		s.serveFile(w, r, strings.TrimPrefix(p, "/"))
	case (tail == "ft" || strings.HasPrefix(tail, "ft/")) && machines.MachineID.MatchString(first) && !machines.ReservedIDs[first]:
		if m, _ := s.Registry.Get(first); m != nil && m.ModeOf() == machines.ModeTerminals {
			s.fterm(w, r, m, strings.TrimPrefix(tail, "ft/"))
			return
		}
		http.NotFound(w, r)
	default:
		http.NotFound(w, r)
	}
}

// knows: whom a Mac is there for at all: its owner, those it is shared with, and admins, who see its name and can remove it.
func (s *Server) knows(p *auth.Person, m *machines.Machine, o *machines.Owners) bool {
	return p.IsAdmin() || o.Owns(p.ID, m) || len(o.Allowed(p.ID, m)) > 0
}

// hidden answers as if a Mac didn't exist to someone who doesn't know of it.
func (s *Server) hidden(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if m, err := s.Registry.Get(r.PathValue("id")); err == nil && m != nil && !s.knows(s.person(r), m, s.owners()) {
			httpx.Error(w, httpx.Fail(404, "unknown machine"))
			return
		}
		next(w, r)
	}
}

// findWaiting is the Mac that shows a code, for someone who may add one. None of the others is told of.
func (s *Server) findWaiting(w http.ResponseWriter, r *http.Request) {
	p := s.person(r)
	if !p.AddsMacs() {
		httpx.Error(w, httpx.Fail(403, "your role can't add Macs"))
		return
	}
	var b struct {
		Code string `json:"code"`
	}
	if err := httpx.ReadJSON(r, 4096, &b); err != nil {
		httpx.Error(w, err)
		return
	}
	f, err := s.Registry.Find(b.Code, machines.By{ID: p.ID, Name: p.Name})
	if err != nil {
		httpx.Error(w, err)
		return
	}
	httpx.Reply(w, 200, f)
}

// terminalMac is one Mac in the list. Open: Fleet Terminal answers there, and lets browsers in.
type terminalMac struct {
	ID     string            `json:"id"`
	Label  string            `json:"label"`
	Detail string            `json:"detail,omitempty"`
	Owner  map[string]string `json:"owner"`
	Mine   bool              `json:"mine"`
	May    bool              `json:"may"`
	Online bool              `json:"online"`
	Open   bool              `json:"open"`
	Shared []string          `json:"shared,omitempty"` // for its owner: the names of those it is shared with
}

func (s *Server) terminalMacs(w http.ResponseWriter, r *http.Request) {
	ms, err := s.Registry.Active()
	if err != nil {
		httpx.Error(w, err)
		return
	}
	p, o := s.person(r), s.owners()
	out := []*terminalMac{}
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for _, m := range ms {
		if !s.knows(p, m, o) {
			continue
		}
		v := &terminalMac{ID: m.ID, Label: m.Label, Mine: o.Owns(p.ID, m), May: o.May(p.ID, m, machines.FleetTerminal)}
		if id := o.Owner(m); id != "" {
			v.Owner = map[string]string{"id": id, "name": s.nameOf(id)}
		}
		out = append(out, v)
		if !v.May {
			continue // an admin learns no more than whose it is
		}
		v.Detail, v.Online = m.Detail, s.Gateway.Online(m.Ports().Web)
		if v.Mine {
			for id, uses := range o.Access(m).People {
				if len(uses) > 0 && s.exists(id) {
					v.Shared = append(v.Shared, s.nameOf(id))
				}
			}
		}
		if !v.Online {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
			defer cancel()
			st := s.agentGet(ctx, m, "status")
			v.Online, v.Open = st != nil, st != nil && st["fterm"] != nil
		}()
	}
	wg.Wait()
	httpx.Reply(w, 200, out)
}
