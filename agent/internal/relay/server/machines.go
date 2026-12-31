package server

import (
	"context"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/auth"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/httpx"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/machines"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/sshgw"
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
		"dashboard": "https://" + s.Host + "/",
	}
	if machines.WholeMac(mode) {
		reply["admin_pubkey"] = s.AdminPubkey
	}
	if machines.RunsVM(mode) {
		reply["compute"] = map[string]any{"agents_pubkey": s.compute().AgentsPubkey, "api_port": machines.AgentsAPIPort}
	}
	httpx.Reply(w, 200, reply)
}

// pending lists the Macs waiting to join, for people who may add them. Nobody else sees any.
func (s *Server) pending(w http.ResponseWriter, r *http.Request) {
	if !s.person(r).AddsMacs() {
		httpx.Reply(w, 200, []machines.PendingView{})
		return
	}
	ps, err := s.Registry.Pending()
	if err != nil {
		httpx.Error(w, err)
		return
	}
	httpx.Reply(w, 200, ps)
}

// decide approves a joining Mac, for whoever has its code and may add Macs: it becomes theirs. Only an admin rejects
// one, since it may be someone else's.
func (s *Server) decide(w http.ResponseWriter, r *http.Request) {
	by := s.person(r)
	if !by.AddsMacs() {
		httpx.Error(w, httpx.Fail(403, "your role can't add Macs"))
		return
	}
	request := r.PathValue("request")
	switch r.PathValue("action") {
	case "reject":
		if s.admin(w, r) == nil {
			return
		}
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
		done, err := s.Registry.Approve(request, a, machines.By{ID: by.ID, Name: by.Name})
		if err != nil {
			httpx.Error(w, err)
			return
		}
		// A replaced Mac (often lost or compromised) loses its tunnel now; admin logins gain the new ports.
		if done.Replaced {
			s.endOffload(done.Machine.ID)
		}
		if err := s.Vaults.forget(done.Machine.ID); err != nil {
			s.logf("vault: forgetting sign-ins for an earlier %s: %v", done.Machine.ID, err)
		}
		s.logf("owners: %s (%s) added %s (replaced: %v)", by.Name, by.ID, done.Machine.ID, done.Replaced)
		s.Gateway.Recheck()
		httpx.Reply(w, 200, map[string]any{"approved": done.Machine.ID, "index": done.Machine.Index,
			"replaced": done.Replaced})
	default:
		httpx.Error(w, httpx.Fail(404, "not found"))
	}
}

func (s *Server) revoke(w http.ResponseWriter, r *http.Request) {
	m := s.activeMachine(w, r.PathValue("id"))
	if m == nil {
		return
	}
	by := s.manages(w, r, m)
	if by == nil {
		return
	}
	id, owner := m.ID, s.owners().Owner(m)
	if err := s.Registry.Revoke(id, by.Name); err != nil {
		httpx.Error(w, err)
		return
	}
	s.logf("owners: %s (%s) removed %s, which belonged to %q", by.Name, by.ID, id, owner)
	s.endOffload(id)
	if err := s.Vaults.forget(id); err != nil {
		s.logf("vault: forgetting sign-ins for %s: %v", id, err)
	}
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
	Who   string `json:"who,omitempty"`
	// CanEnd: the Mac's owner ends any of them, and everyone their own.
	CanEnd bool `json:"can_end"`
}

func (s *Server) screens(m *machines.Machine, p *auth.Person, owns bool) []screenView {
	out := []screenView{}
	for _, st := range s.Gateway.Streams(m.Ports().VNC) {
		v := screenView{ID: st.ID, Kind: st.Kind, From: st.From, Since: st.Since.Unix(), CanEnd: owns || st.Person == p.ID}
		if st.Person != "" {
			v.Who = s.nameOf(st.Person)
		}
		out = append(out, v)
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
	by := s.person(r)
	if !s.owners().Owns(by.ID, m) && !slices.ContainsFunc(s.Gateway.Streams(m.Ports().VNC),
		func(st sshgw.Stream) bool { return st.ID == n && st.Person == by.ID }) {
		httpx.Error(w, httpx.Fail(403, "only this Mac's owner, or whoever is sharing, can end it"))
		return
	}
	ended, closed := s.Gateway.EndStream(m.Ports().VNC, n)
	if !ended {
		httpx.Error(w, httpx.Fail(404, "no such screen share"))
		return
	}
	httpx.Reply(w, 200, map[string]any{"ended": n, "tunnel_closed": closed})
}

// publicStats is what everyone on the fleet sees of how busy a Mac is: numbers, and its chip and macOS. Who is logged in
// at it and its host name are left out, and so is anything an agent adds later, until it's listed here.
func publicStats(st map[string]any) any {
	sys, ok := st["system"].(map[string]any)
	if !ok {
		return nil
	}
	out := map[string]any{}
	for _, k := range []string{"cpu", "cpus", "load", "mem_used", "mem_total", "disk_used", "disk_total", "uptime", "sampled", "os", "arch"} {
		if v, has := sys[k]; has {
			out[k] = v
		}
	}
	return out
}

// machineView is one row of /api/machines, as fleet-api.py's machine_view gave it. Offload jobs come with
// offload's phase; until then there are none. Someone who may not use the Mac sees its name, its owner, whether
// it's online and how busy it is (publicStats); an admin, who may update it, also sees its version.
func (s *Server) machineView(ctx context.Context, m *machines.Machine, p *auth.Person, o *machines.Owners) map[string]any {
	may, owns := o.Allowed(p.ID, m), o.Owns(p.ID, m)
	var owner any
	if id := o.Owner(m); id != "" {
		owner = map[string]string{"id": id, "name": s.nameOf(id)}
	}
	if len(may) == 0 && !(owns && m.ModeOf() == machines.ModeTerminals) {
		online := s.Gateway.Online(m.Ports().Web)
		var st map[string]any
		if online {
			st = s.agentGet(ctx, m, "status")
		}
		view := map[string]any{"id": m.ID, "label": m.Label, "detail": "", "mode": m.ModeOf(), "owner": owner, "mine": false, "may": may,
			"online": online, "checked": time.Now().Unix(), "compute": nil, "system": publicStats(st),
			"sessions": []any{}, "screens": nil, "offload_jobs": []any{}}
		if p.IsAdmin() && machines.Managed(m.ModeOf()) {
			for k, v := range s.updateFields(m, st) {
				view[k] = v
			}
		}
		return view
	}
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
	if machines.RunsVM(m.ModeOf()) {
		compute = get("compute")
	}
	var screens any
	if machines.WholeMac(m.ModeOf()) {
		screens = s.screens(m, p, owns)
	}
	view := map[string]any{
		"id": m.ID, "label": m.Label, "detail": m.Detail, "mode": m.ModeOf(), "owner": owner, "mine": owns, "may": may,
		"online": st != nil, "compute": compute, "system": get("system"), "sessions": sessions,
		"screens": screens, "checked": time.Now().Unix(),
		"offload_jobs": offloadJobs(st, "offload_jobs", offloadJobsMax),
	}
	if fterm := get("fterm"); owns && fterm != nil && machines.HasFterm(m.ModeOf()) {
		view["fterm"] = fterm // the Mac's Fleet Terminal lets its owner in
	}
	if machines.Managed(m.ModeOf()) {
		for k, v := range s.updateFields(m, st) {
			view[k] = v
		}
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
	out, p, o := make([]map[string]any, len(ms)), s.person(r), s.owners()
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for i, m := range ms {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			out[i] = s.machineView(r.Context(), m, p, o)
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
