package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/auth"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/machines"
)

// The fleet CLI's commands on the admin login, in place of reading the old relay's files over ubuntu@relay.
// Each answers JSON, or a line of text and status 1. They are read-only, and see what the person could see
// on the dashboard.

// maxWait bounds "wait": long enough for Screen Sharing to connect through a forward opened beside it.
const maxWait = 60

func (s *Server) adminExec(personID string) func(ctx context.Context, command string) ([]byte, int) {
	return func(ctx context.Context, command string) ([]byte, int) {
		p, err := s.People.Get(personID)
		if err != nil || p == nil {
			return []byte("fleet-relay: you aren't in this fleet any more\n"), 1
		}
		args := strings.Fields(command)
		if len(args) == 0 {
			args = []string{""}
		}
		switch args[0] {
		case "machines":
			return s.cliMachines(p)
		case "compute-hosts":
			return s.cliComputeHosts(ctx, p)
		case "wait":
			n, err := strconv.Atoi(strings.Join(args[1:], ""))
			if err != nil || n < 1 || n > maxWait {
				return []byte(fmt.Sprintf("fleet-relay: wait takes 1 to %d seconds\n", maxWait)), 1
			}
			select {
			case <-ctx.Done():
			case <-time.After(time.Duration(n) * time.Second):
			}
			return nil, 0
		}
		return []byte("fleet-relay: this login answers machines, compute-hosts and wait N\n"), 1
	}
}

func reply(v any) ([]byte, int) {
	b, err := json.Marshal(v)
	if err != nil {
		return []byte("fleet-relay: " + err.Error() + "\n"), 1
	}
	return append(b, '\n'), 0
}

// cliMachines is every active Mac this login reaches: its Mac user, its relay ports and what the person may do.
func (s *Server) cliMachines(p *auth.Person) ([]byte, int) {
	ms, err := s.Registry.Active()
	if err != nil {
		return []byte("fleet-relay: the registry can't be read\n"), 1
	}
	out, o := []map[string]any{}, s.owners()
	for _, m := range ms {
		if m.ModeOf() == machines.ModeContainer || !(o.May(p.ID, m, machines.Terminal) || o.May(p.ID, m, machines.Screen)) {
			continue
		}
		user := m.MacUser
		if user == "" {
			user = "-"
		}
		out = append(out, map[string]any{"id": m.ID, "label": m.Label, "mac_user": user, "ssh_port": m.Ports().SSH,
			"vnc_port": m.Ports().VNC, "may": o.Allowed(p.ID, m), "online": s.Gateway.Online(m.Ports().Web)})
	}
	return reply(map[string]any{"relay": hostOnly(s.Host), "relay_port": s.SSHPort, "host_key": s.HostKey, "machines": out})
}

// cliComputeHosts is /api/compute/hosts with the relay's host key, for the agents server's SSH config.
func (s *Server) cliComputeHosts(ctx context.Context, p *auth.Person) ([]byte, int) {
	if !p.IsAdmin() {
		return []byte("fleet-relay: only an admin can read the compute hosts\n"), 1
	}
	ms, err := s.Registry.Active()
	if err != nil {
		return []byte("fleet-relay: the registry can't be read\n"), 1
	}
	hosts := []map[string]any{}
	for _, m := range ms {
		if m.ModeOf() == machines.ModeNative {
			continue
		}
		var st map[string]any
		if s.Gateway.Online(m.Ports().Web) {
			st = s.agentGet(ctx, m, "status")
		}
		c, _ := st["compute"].(map[string]any)
		hosts = append(hosts, map[string]any{"id": m.ID, "vmssh_port": m.Ports().VMSSH, "vm_host_key": c["vm_host_key"]})
	}
	return reply(map[string]any{"relay": hostOnly(s.Host), "relay_user": "agents", "relay_port": s.SSHPort,
		"api_port": machines.AgentsAPIPort, "host_key": s.HostKey, "hosts": hosts})
}
