package server

import (
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/adminaccess"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/httpx"
)

// Admin SSH to the relay's host: who may reach it, from where. Admins only; allowing an address takes a
// passkey (auth.Service.BeginConfirm), removing one doesn't. The relay only writes its list: a root unit
// turns it into firewall rules (adminaccess).

const confirmAdminAccess = "admin-access"

type adminAccessAsk struct {
	IP       string `json:"ip"`
	Label    string `json:"label"`
	Duration string `json:"duration"`
}

func (s *Server) adminAccessList(w http.ResponseWriter, r *http.Request) {
	if s.admin(w, r) == nil {
		return
	}
	you := s.clientIP(r)
	if s.AdminAccess == nil {
		httpx.Reply(w, 200, map[string]any{"enabled": false, "you": you})
		return
	}
	mine, err := s.AdminAccess.Read()
	if err != nil {
		httpx.Error(w, err)
		return
	}
	now := time.Now()
	type row struct {
		adminaccess.Entry
		Host bool `json:"host"` // set on the server at install; only root changes it
	}
	rows := []row{}
	for _, e := range adminaccess.Live(s.AdminAccess.Host.Entries, now) {
		rows = append(rows, row{e, true})
	}
	for _, e := range mine {
		rows = append(rows, row{e, false})
	}
	allowed := false
	for _, e := range adminaccess.Live(append(append([]adminaccess.Entry{}, s.AdminAccess.Host.Entries...), mine...), now) {
		allowed = allowed || e.IP == you
	}
	// Each Mac's address as its tunnel arrives, to allow with one tap.
	macs := []map[string]string{}
	if s.Gateway != nil {
		from := s.Gateway.From()
		all, _ := s.Registry.All()
		for _, m := range all {
			if ip := from["machine:"+m.ID]; ip != "" {
				if _, err := adminaccess.ParseIP(ip); err == nil {
					macs = append(macs, map[string]string{"id": m.ID, "label": m.Label, "ip": ip})
				}
			}
		}
	}
	httpx.Reply(w, 200, map[string]any{"enabled": true, "port": s.AdminAccess.Host.Port, "you": you,
		"you_allowed": allowed, "entries": rows, "macs": macs})
}

func (s *Server) adminAccessBegin(w http.ResponseWriter, r *http.Request) {
	p := s.admin(w, r)
	if p == nil {
		return
	}
	if s.AdminAccess == nil {
		httpx.Error(w, httpx.Fail(404, "this relay doesn't manage its host's firewall"))
		return
	}
	var ask adminAccessAsk
	if err := httpx.ReadJSON(r, httpx.MaxBody, &ask); err != nil {
		httpx.Error(w, err)
		return
	}
	a, err := adminaccess.ParseIP(ask.IP)
	if err != nil {
		httpx.Error(w, httpx.Fail(400, err.Error()))
		return
	}
	if _, ok := adminaccess.Durations[ask.Duration]; !ok {
		httpx.Error(w, httpx.Fail(400, "duration must be 1h, 6h, 24h or always"))
		return
	}
	ask.IP, ask.Label = a.String(), adminaccess.CleanLabel(ask.Label)
	detail, _ := json.Marshal(ask)
	opts, err := s.Auth.BeginConfirm(w, r, p, confirmAdminAccess, string(detail))
	if err != nil {
		httpx.Error(w, err)
		return
	}
	httpx.Reply(w, 200, opts)
}

func (s *Server) adminAccessFinish(w http.ResponseWriter, r *http.Request) {
	p := s.admin(w, r)
	if p == nil {
		return
	}
	if s.AdminAccess == nil {
		httpx.Error(w, httpx.Fail(404, "this relay doesn't manage its host's firewall"))
		return
	}
	detail, err := s.Auth.FinishConfirm(w, r, p, confirmAdminAccess)
	if err != nil {
		httpx.Error(w, err)
		return
	}
	var ask adminAccessAsk
	if err := json.Unmarshal([]byte(detail), &ask); err != nil {
		httpx.Error(w, err)
		return
	}
	e, err := s.AdminAccess.Add(ask.IP, ask.Label, p.Name, adminaccess.Durations[ask.Duration])
	if err != nil {
		httpx.Error(w, httpx.Fail(400, err.Error()))
		return
	}
	log.Printf("admin-access: %s (%s) allowed %s for %s, from %s", p.Name, p.ID, e.IP, ask.Duration, s.clientIP(r))
	httpx.Reply(w, 200, e)
}

func (s *Server) adminAccessRemove(w http.ResponseWriter, r *http.Request) {
	p := s.admin(w, r)
	if p == nil {
		return
	}
	if s.AdminAccess == nil {
		httpx.Error(w, httpx.Fail(404, "this relay doesn't manage its host's firewall"))
		return
	}
	ip := strings.TrimSpace(r.PathValue("ip"))
	found, err := s.AdminAccess.Remove(ip)
	switch {
	case err != nil:
		httpx.Error(w, httpx.Fail(400, err.Error()))
	case !found:
		httpx.Error(w, httpx.Fail(404, "that address isn't on the list the web app keeps"))
	default:
		log.Printf("admin-access: %s (%s) removed %s, from %s", p.Name, p.ID, ip, s.clientIP(r))
		httpx.Reply(w, 204, nil)
	}
}
