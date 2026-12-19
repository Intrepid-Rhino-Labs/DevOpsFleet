package server

import (
	"context"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/httpx"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/machines"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/store"
)

// Compute is compute.json: the agents server's key, which container Macs trust.
type Compute struct {
	AgentsPubkey string `json:"agents_pubkey"`
}

func (s *Server) compute() Compute {
	var c Compute
	store.Load(s.Dir.Path("compute.json"), &c)
	return c
}

func (s *Server) enrollModes(w http.ResponseWriter, r *http.Request) {
	httpx.Reply(w, 200, map[string]any{"modes": s.Registry.ModesOffered()})
}

func (s *Server) enrollCreate(w http.ResponseWriter, r *http.Request) {
	var req machines.JoinRequest
	if err := httpx.ReadJSON(r, httpx.MaxBody, &req); err != nil {
		httpx.Error(w, err)
		return
	}
	started, err := s.Registry.Join(req, s.clientIP(r))
	if err != nil {
		httpx.Error(w, err)
		return
	}
	httpx.Reply(w, 201, started)
}

func (s *Server) enrollPoll(w http.ResponseWriter, r *http.Request) {
	token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	status, m, err := s.Registry.Poll(r.PathValue("request"), token)
	if err != nil {
		httpx.Error(w, err)
		return
	}
	if status != "approved" {
		httpx.Reply(w, 200, map[string]string{"status": status})
		return
	}
	mode := m.ModeOf()
	reply := map[string]any{
		"status": "approved",
		"machine": map[string]any{"id": m.ID, "label": m.Label, "mode": mode,
			"ports": machines.ModePorts(mode, m.Index), "agent_key": m.AgentKey},
		"relay": map[string]any{"host": hostOnly(s.Host), "port": s.SSHPort, "user": machines.RelayUser(mode),
			"host_key": s.HostKey},
		"admin_pubkey": s.AdminPubkey,
		"dashboard":    "https://" + s.Host + "/",
	}
	if mode != machines.ModeNative {
		reply["compute"] = map[string]any{"agents_pubkey": s.compute().AgentsPubkey, "api_port": machines.AgentsAPIPort}
	}
	httpx.Reply(w, 200, reply)
}

func (s *Server) pending(w http.ResponseWriter, r *http.Request) {
	ps, err := s.Registry.Pending()
	if err != nil {
		httpx.Error(w, err)
		return
	}
	httpx.Reply(w, 200, ps)
}

func (s *Server) decide(w http.ResponseWriter, r *http.Request) {
	by := s.admin(w, r)
	if by == nil {
		return
	}
	request := r.PathValue("request")
	switch r.PathValue("action") {
	case "reject":
		if err := s.Registry.Reject(request, by.Name); err != nil {
			httpx.Error(w, err)
			return
		}
		httpx.Reply(w, 200, map[string]string{"rejected": request})
	case "approve":
		var a machines.Approval
		if err := httpx.ReadJSON(r, httpx.MaxBody, &a); err != nil {
			httpx.Error(w, err)
			return
		}
		done, err := s.Registry.Approve(request, a, by.Name)
		if err != nil {
			httpx.Error(w, err)
			return
		}
		// A replaced Mac (often lost or compromised) loses its tunnel now; admin logins gain the new ports.
		if done.Replaced {
			s.endOffload(done.Machine.ID)
		}
		s.Gateway.Recheck()
		httpx.Reply(w, 200, map[string]any{"approved": done.Machine.ID, "index": done.Machine.Index,
			"replaced": done.Replaced})
	default:
		httpx.Error(w, httpx.Fail(404, "not found"))
	}
}

func (s *Server) revoke(w http.ResponseWriter, r *http.Request) {
	by := s.admin(w, r)
	if by == nil {
		return
	}
	id := r.PathValue("id")
	if err := s.Registry.Revoke(id, by.Name); err != nil {
		httpx.Error(w, err)
		return
	}
	s.endOffload(id)
	if err := s.Updates.DropAuto(id); err != nil {
		s.logf("update: forgetting %s's automatic updates: %v", id, err)
	}
	s.Gateway.Recheck()
	httpx.Reply(w, 200, map[string]any{"revoked": id, "dropped": s.Gateway.Drop("machine:" + id)})
}

// screenView is a screen share as the dashboard shows it.
type screenView struct {
	ID    int    `json:"id"`
	Kind  string `json:"kind"` // native: the Screen Sharing app through an SSH forward; web: the browser viewer
	From  string `json:"from,omitempty"`
	Since int64  `json:"since"`
}

func (s *Server) screens(m *machines.Machine) []screenView {
	out := []screenView{}
	for _, st := range s.Gateway.Streams(m.Ports().VNC) {
		out = append(out, screenView{ID: st.ID, Kind: st.Kind, From: st.From, Since: st.Since.Unix()})
	}
	return out
}

func (s *Server) endScreen(w http.ResponseWriter, r *http.Request) {
	m, err := s.Registry.Get(r.PathValue("id"))
	n, nerr := strconv.Atoi(r.PathValue("n"))
	if err != nil || m == nil || m.Status != "active" || nerr != nil {
		httpx.Error(w, httpx.Fail(404, "unknown machine"))
		return
	}
	ended, closed := s.Gateway.EndStream(m.Ports().VNC, n)
	if !ended {
		httpx.Error(w, httpx.Fail(404, "no such screen share"))
		return
	}
	httpx.Reply(w, 200, map[string]any{"ended": n, "tunnel_closed": closed})
}

// machineView is one row of /api/machines, as fleet-api.py's machine_view gave it. Offload jobs come with
// offload's phase; until then there are none.
func (s *Server) machineView(ctx context.Context, m *machines.Machine) map[string]any {
	st := map[string]any(nil)
	if s.Gateway.Online(m.Ports().Web) {
		st = s.agentGet(ctx, m, "status")
	}
	get := func(k string) any {
		if st == nil {
			return nil
		}
		return st[k]
	}
	sessions := get("sessions")
	if sessions == nil {
		sessions = []any{}
	}
	var compute any
	if m.ModeOf() != machines.ModeNative {
		compute = get("compute")
	}
	var screens any
	if m.ModeOf() != machines.ModeContainer {
		screens = s.screens(m)
	}
	view := map[string]any{
		"id": m.ID, "label": m.Label, "detail": m.Detail, "mode": m.ModeOf(),
		"online": st != nil, "compute": compute, "system": get("system"), "sessions": sessions,
		"screens": screens, "checked": time.Now().Unix(),
		"offload_jobs": offloadJobs(st, "offload_jobs", offloadJobsMax),
	}
	for k, v := range s.updateFields(m, st) {
		view[k] = v
	}
	return view
}

func nilIfEmpty(v string) any {
	if v == "" {
		return nil
	}
	return v
}

func (s *Server) machineList(w http.ResponseWriter, r *http.Request) {
	ms, err := s.Registry.Active()
	if err != nil {
		httpx.Error(w, err)
		return
	}
	out := make([]map[string]any, len(ms))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for i, m := range ms {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			out[i] = s.machineView(r.Context(), m)
		}()
	}
	wg.Wait()
	httpx.Reply(w, 200, out)
}

func (s *Server) listKeys(w http.ResponseWriter, r *http.Request) {
	ks, err := s.AdminKeys.Of(s.person(r).ID)
	if err != nil {
		httpx.Error(w, err)
		return
	}
	httpx.Reply(w, 200, ks)
}

func (s *Server) addKey(w http.ResponseWriter, r *http.Request) {
	var b struct{ Name, Key string }
	if err := httpx.ReadJSON(r, 16*1024, &b); err != nil {
		httpx.Error(w, err)
		return
	}
	k, err := s.AdminKeys.Add(s.person(r).ID, strings.TrimSpace(b.Name), b.Key)
	if err != nil {
		httpx.Error(w, err)
		return
	}
	httpx.Reply(w, 201, k)
}

func (s *Server) removeKey(w http.ResponseWriter, r *http.Request) {
	k, err := s.AdminKeys.Remove(r.PathValue("id"), s.person(r))
	if err != nil {
		httpx.Error(w, err)
		return
	}
	s.Gateway.Recheck() // its logins close now
	httpx.Reply(w, 200, k)
}

// hostOnly is the relay's name without the HTTP port a test or a nonstandard setup may give it: the Mac's
// SSH port is told separately.
func hostOnly(h string) string {
	if name, _, err := net.SplitHostPort(h); err == nil {
		return name
	}
	return h
}
