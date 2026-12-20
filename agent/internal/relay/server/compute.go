package server

import (
	"net/http"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/httpx"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/machines"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/store"
)

// Compute: container Macs run an agents server's containers in a VM. The agents server logs in as agents,
// publishes its API on the relay's port 7700 and reaches each container Mac's VM SSH port; the Macs log in as
// boxhost and may open 7700. compute.json holds the agents server's key.

type computeFile struct {
	AgentsPubkey string `json:"agents_pubkey"`
	SetBy        string `json:"set_by,omitempty"`
	SetAt        int64  `json:"set_at,omitempty"`
}

func (s *Server) computeHosts(w http.ResponseWriter, r *http.Request) {
	if s.admin(w, r) == nil {
		return
	}
	ms, err := s.Registry.Active()
	if err != nil {
		httpx.Error(w, err)
		return
	}
	hosts := []map[string]any{}
	for _, m := range ms {
		if m.ModeOf() == machines.ModeNative {
			continue
		}
		var st map[string]any
		if s.Gateway.Online(m.Ports().Web) {
			st = s.agentGet(r.Context(), m, "status")
		}
		c, _ := st["compute"].(map[string]any)
		hosts = append(hosts, map[string]any{"id": m.ID, "label": m.Label, "online": st != nil,
			"vmssh_port": m.Ports().VMSSH, "vm_host_key": c["vm_host_key"], "vm": c["vm"], "cpus": c["cpus"],
			"memory_gib": c["memory_gib"], "disk_gib": c["disk_gib"], "arch": c["arch"], "boxes": c["boxes"]})
	}
	httpx.Reply(w, 200, map[string]any{"relay": hostOnly(s.Host), "relay_user": "agents", "relay_port": s.SSHPort,
		"api_port": machines.AgentsAPIPort, "hosts": hosts})
}

func (s *Server) getComputeKey(w http.ResponseWriter, r *http.Request) {
	httpx.Reply(w, 200, map[string]string{"agents_pubkey": s.compute().AgentsPubkey})
}

// setComputeKey: an admin names the agents server's key. Its old key's login closes now.
func (s *Server) setComputeKey(w http.ResponseWriter, r *http.Request) {
	by := s.admin(w, r)
	if by == nil {
		return
	}
	var b struct {
		AgentsPubkey any `json:"agents_pubkey"`
	}
	if err := httpx.ReadJSON(r, httpx.MaxBody, &b); err != nil {
		httpx.Error(w, err)
		return
	}
	key, _ := b.AgentsPubkey.(string)
	if !machines.Ed25519.MatchString(key) {
		httpx.Error(w, httpx.Fail(400, "agents_pubkey must be a bare ssh-ed25519 key"))
		return
	}
	// A public key; 0644 as before, when root's fleet-helper read it.
	if err := store.Save(s.Dir.Path("compute.json"), computeFile{AgentsPubkey: key, SetBy: by.Name, SetAt: time.Now().Unix()}, 0o644); err != nil {
		httpx.Error(w, err)
		return
	}
	s.Gateway.Recheck()
	httpx.Reply(w, 200, map[string]string{"agents_pubkey": key})
}
