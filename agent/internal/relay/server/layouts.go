package server

import (
	"encoding/json"
	"net/http"
	"os"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/httpx"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/machines"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/store"
)

// A machine's saved pane layout: whatever JSON object the dashboard keeps there.

func (s *Server) layoutPath(id string) string {
	path := s.Dir.Path("layouts", id+".json")
	// Layouts used to sit next to the registry as <id>.json, where an id like "machines" would have
	// overwritten it; an old file is moved into layouts/ when found.
	if _, err := os.Stat(path); os.IsNotExist(err) && !machines.ReservedIDs[id] {
		if _, err := os.Stat(s.Dir.Path(id + ".json")); err == nil {
			os.MkdirAll(s.Dir.Path("layouts"), 0o700)
			os.Rename(s.Dir.Path(id+".json"), path)
		}
	}
	return path
}

func (s *Server) activeMachine(w http.ResponseWriter, id string) *machines.Machine {
	m, err := s.Registry.Get(id)
	if err != nil || m == nil || m.Status != "active" {
		httpx.Error(w, httpx.Fail(404, "unknown machine"))
		return nil
	}
	return m
}

func (s *Server) getLayout(w http.ResponseWriter, r *http.Request) {
	m := s.activeMachine(w, r.PathValue("id"))
	if m == nil || !s.mayUse(w, r, m, machines.Terminal) {
		return
	}
	var layout map[string]json.RawMessage
	if found, err := store.Load(s.layoutPath(m.ID), &layout); err != nil || !found || layout == nil {
		layout = map[string]json.RawMessage{} // a damaged layout is no layout, as before
	}
	httpx.Reply(w, 200, layout)
}

func (s *Server) putLayout(w http.ResponseWriter, r *http.Request) {
	m := s.activeMachine(w, r.PathValue("id"))
	if m == nil || !s.mayUse(w, r, m, machines.Terminal) {
		return
	}
	var layout map[string]json.RawMessage
	if err := httpx.ReadJSON(r, httpx.MaxBody, &layout); err != nil {
		httpx.Error(w, err)
		return
	}
	if err := os.MkdirAll(s.Dir.Path("layouts"), 0o700); err != nil {
		httpx.Error(w, err)
		return
	}
	if err := store.Save(s.layoutPath(m.ID), layout, 0o600); err != nil {
		httpx.Error(w, err)
		return
	}
	httpx.Reply(w, 204, nil)
}
