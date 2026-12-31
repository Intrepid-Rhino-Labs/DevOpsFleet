// Package server is the relay's HTTP side: the dashboard and its API, enrollment, sign-in, and each Mac's
// terminal, display and screen reached through its tunnel. It replaces Caddy's routes, fleet-api.py,
// fleet-helper.py and websockify.
package server

import (
	"context"
	"encoding/json"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/adminaccess"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/auth"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/httpx"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/machines"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/sshgw"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/store"
)

// agentKeyHeader carries a Mac's agent key on every request the relay sends it (agentKeyHeader on the
// agent's side; the relay can't import that package, which builds only for macOS).
const agentKeyHeader = "X-Fleet-Agent-Key"

const (
	statusTimeout  = 2 * time.Second
	statusMaxBytes = 256 * 1024
)

// Server holds what the routes need.
type Server struct {
	Dir  store.Dir
	Host string // the relay's DNS name, as browsers and Macs reach it
	// OldHost is the name the relay had before, which it still answers to: Macs, tools and passkeys carry on there. With
	// RedirectOld, its pages send a browser on to Host.
	OldHost     string
	RedirectOld bool
	// OnlyTerminals: a relay for Fleet Terminal and nothing else (terminals.go). Its Registry has to say so too.
	OnlyTerminals bool
	SSHPort       int    // where Macs tunnel to
	HostKey       string // the SSH host key, authorized_keys form, given to joining Macs
	AdminPubkey   string // the key joining Macs trust for SSH logins through their tunnel
	Registry      *machines.Registry
	People        *auth.People
	Auth          *auth.Service
	AdminKeys     *AdminKeys
	Updates       *Updates
	Vaults        *Vaults
	Slots         *Slots
	Offload       *Offload
	// AdminAccess is who may reach the host's own SSH; nil when the host has no /etc/fleet-relay/firewall.json.
	AdminAccess *adminaccess.Store
	// JobsOf, when set, stands in for reading a Mac's /jobs through its tunnel (tests).
	JobsOf func(m *machines.Machine) map[string]any
	// StatusOf, when set, stands in for reading a Mac's /status through its tunnel (tests).
	StatusOf func(ctx context.Context, m *machines.Machine) map[string]any
	Gateway  *sshgw.Gateway
	said     limitsSaid
	listMu   sync.Mutex // list_keys.json and connected.json
	heard    sync.Map   // what connected relays answered, by connection
	// Outside, when set, fetches from connected relays instead (tests).
	Outside *http.Client
	// AccountsOf, when set, stands in for reading a Mac's /claude-accounts through its tunnel (tests).
	AccountsOf func(m *machines.Machine) map[string]any
	// Static is the dashboard as built: index.html, join.html, term.html, screen.html, assets/, static/.
	Static fs.FS
	// Plain serves over plain HTTP (tests and the loopback test site): no Secure cookies, ws: not wss:.
	Plain bool
	// BehindProxy: a TLS proxy on this host forwards to the relay, so a request from loopback names its
	// client in X-Forwarded-For.
	BehindProxy bool
}

// Handler is every route, behind the sign-in gate and the security headers.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	if s.Auth.ClientIP == nil {
		s.Auth.ClientIP = s.clientIP
	}
	s.Auth.Routes(mux)
	if s.OnlyTerminals {
		s.terminalRoutes(mux)
		return s.named(s.headers(s.gate(mux)))
	}
	mux.HandleFunc("GET /enroll", s.enrollModes)
	mux.HandleFunc("POST /enroll", s.enrollCreate)
	mux.HandleFunc("GET /enroll/{request}", s.enrollPoll)
	mux.HandleFunc("GET /api/me", s.me)
	mux.HandleFunc("GET /api/me/keys", s.listKeys)
	mux.HandleFunc("POST /api/me/keys", s.addKey)
	mux.HandleFunc("DELETE /api/me/keys/{id}", s.removeKey)
	mux.HandleFunc("GET /api/enrollments", s.pending)
	mux.HandleFunc("POST /api/enrollments/{request}/{action}", s.decide)
	mux.HandleFunc("GET /api/machines", s.machineList)
	mux.HandleFunc("POST /api/machines/{id}/revoke", s.revoke)
	mux.HandleFunc("GET /api/machines/{id}/access", s.getAccess)
	mux.HandleFunc("PUT /api/machines/{id}/access", s.putAccess)
	mux.HandleFunc("GET /api/machines/{id}/limits", s.getLimits)
	mux.HandleFunc("PUT /api/machines/{id}/limits", s.putLimits)
	mux.HandleFunc("POST /api/machines/{id}/owner", s.giveMachine)
	mux.HandleFunc("POST /api/machines/{id}/screens/{n}/end", s.endScreen)
	mux.HandleFunc("POST /api/machines/{id}/update", s.askUpdate)
	mux.HandleFunc("POST /api/machines/{id}/auto-update", s.setAutoUpdate)
	mux.HandleFunc("POST /api/agent/update", s.agentUpdate)
	mux.HandleFunc("GET /api/terminal-relays", s.myConnected)
	mux.HandleFunc("POST /api/terminal-relays", s.connect)
	mux.HandleFunc("DELETE /api/terminal-relays/{id}", s.disconnect)
	mux.HandleFunc("GET /api/vault", s.vaultIndex)
	mux.HandleFunc("PUT /api/vault/passkey", s.vaultPasskey)
	mux.HandleFunc("/api/vault/{id}", s.vaultMachine)
	mux.HandleFunc("GET /api/layout/{id}", s.getLayout)
	mux.HandleFunc("PUT /api/layout/{id}", s.putLayout)
	mux.HandleFunc("GET /api/slots", s.slotsList)
	mux.HandleFunc("POST /api/slots/leases", s.leaseCreate)
	mux.HandleFunc("POST /api/slots/leases/{id}/renew", s.leaseChange(true))
	mux.HandleFunc("DELETE /api/slots/leases/{id}", s.leaseChange(false))
	mux.HandleFunc("GET /api/agent/leases", s.agentLeases)
	mux.HandleFunc("GET /api/slot-consumers", s.consumersList)
	mux.HandleFunc("POST /api/slot-consumers", s.consumerAdd)
	mux.HandleFunc("DELETE /api/slot-consumers/{name}", s.consumerRemove)
	mux.HandleFunc("GET /api/offload", s.offloadList)
	mux.HandleFunc("GET /api/offload/audit", s.offloadAudit)
	mux.HandleFunc("POST /api/offload/pairs", s.offloadAdmin("create"))
	mux.HandleFunc("POST /api/offload/pairs/{id}/{action}", s.offloadAdmin(""))
	mux.HandleFunc("POST /api/agent/offload", s.offloadAgent)
	mux.HandleFunc("GET /api/machines/{id}/jobs", s.machineJobs)
	mux.HandleFunc("GET /api/machines/{id}/claude-accounts", s.machineAccounts)
	mux.HandleFunc("GET /api/compute/hosts", s.computeHosts)
	mux.HandleFunc("GET /api/compute/key", s.getComputeKey)
	mux.HandleFunc("POST /api/compute/key", s.setComputeKey)
	mux.HandleFunc("GET /api/admin-access", s.adminAccessList)
	mux.HandleFunc("POST /api/admin-access/begin", s.adminAccessBegin)
	mux.HandleFunc("POST /api/admin-access/finish", s.adminAccessFinish)
	mux.HandleFunc("DELETE /api/admin-access/{ip}", s.adminAccessRemove)
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) { httpx.Error(w, httpx.Fail(404, "not found")) })
	mux.HandleFunc("/", s.rest)
	return s.named(s.headers(s.gate(mux)))
}

// public says whether a path is served without sign-in: a Mac joining, the join page and its files, the
// released app, and sign-in itself.
func public(p string) bool {
	switch p {
	case "/enroll", "/join", "/join.sh", "/release.json", "/version.json", "/favicon.svg", "/signin", "/signin/email", "/setup", "/invite", "/oauth2/callback":
		return true
	}
	if keyed(p) {
		return true
	}
	for _, prefix := range []string{"/enroll/", "/assets/", "/download/", "/api/auth/", "/auth/github/", "/auth/google/"} {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

// keyed: a route that authenticates its caller by a key in a header, never by a cookie: Macs' agents (their
// agent key), slot consumers (their API key) and dashboards elsewhere (a list key). A page on another site can't make those requests with
// a key it doesn't have, so they need no X-Fleet-Request either.
func keyed(p string) bool {
	return p == "/api/list" || strings.HasPrefix(p, "/api/agent/") || p == "/api/slots" || strings.HasPrefix(p, "/api/slots/")
}

// gate signs requests in. Every write needs X-Fleet-Request: 1, which a page on another site can't send
// without a CORS preflight that the relay never grants; the Mac's own POST /enroll is the one exception,
// as it carries no session. A request with no session gets 401 for the API, or the sign-in page.
func (s *Server) gate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		write := r.Method != http.MethodGet && r.Method != http.MethodHead
		if write && p != "/enroll" && !keyed(p) && r.Header.Get("X-Fleet-Request") != "1" {
			httpx.Error(w, httpx.Fail(403, "missing X-Fleet-Request header"))
			return
		}
		if public(p) {
			next.ServeHTTP(w, r)
			return
		}
		if s.Auth.Person(r) == nil {
			if strings.HasPrefix(p, "/api/") || write {
				httpx.Error(w, httpx.Fail(401, "not signed in"))
				return
			}
			http.Redirect(w, r, "/signin?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) headers(next http.Handler) http.Handler {
	scheme := "wss"
	if s.Plain {
		scheme = "ws"
	}
	// As Caddy set it. data: images: noVNC draws the remote cursor as a data URL.
	csp := func(host string) string {
		return "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; " +
			"img-src 'self' data: https://github.com https://avatars.githubusercontent.com; connect-src 'self' " +
			scheme + "://" + host + "; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
	}
	own, old := csp(s.Host), csp(s.OldHost)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		policy := own
		if s.atOld(r) {
			policy = old
		}
		h.Set("Content-Security-Policy", policy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		if !s.Plain {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) person(r *http.Request) *auth.Person { return s.Auth.Person(r) }

func (s *Server) admin(w http.ResponseWriter, r *http.Request) *auth.Person {
	p := s.person(r)
	if !p.IsAdmin() {
		httpx.Error(w, httpx.Fail(403, "only an admin can do that"))
		return nil
	}
	return p
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	p := s.person(r)
	// user is what the dashboard seals saved screen sign-ins with, as the old relay's GitHub login was.
	httpx.Reply(w, 200, map[string]any{"user": p.Vault(), "name": p.Name, "id": p.ID, "role": p.Role})
}

func (s *Server) clientIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		h = r.RemoteAddr
	}
	// Only a proxy on this host is believed, and only its own entry: the last one, which it appended.
	if ip := net.ParseIP(h); s.BehindProxy && ip != nil && ip.IsLoopback() {
		xff := r.Header.Values("X-Forwarded-For")
		if len(xff) > 0 {
			parts := strings.Split(xff[len(xff)-1], ",")
			if last := strings.TrimSpace(parts[len(parts)-1]); net.ParseIP(last) != nil {
				return last
			}
		}
	}
	return h
}

// rest serves a Mac's pages and sockets (/<id>/…) and otherwise the dashboard's files.
func (s *Server) rest(w http.ResponseWriter, r *http.Request) {
	first, tail, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if machines.MachineID.MatchString(first) && !machines.ReservedIDs[first] {
		if m, _ := s.Registry.Get(first); m != nil && m.Status == "active" {
			s.machineRoute(w, r, m, tail, strings.HasSuffix(r.URL.Path, first))
			return
		}
	}
	s.file(w, r)
}

// pages: a path the dashboard serves as one of its pages.
var pages = map[string]string{"/": "index.html", "/join": "join.html", "/signin": "index.html", "/signin/email": "index.html",
	"/setup": "index.html", "/invite": "index.html", "/people": "index.html"}

func (s *Server) file(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	name, ok := pages[r.URL.Path]
	if !ok {
		name = strings.TrimPrefix(path.Clean(r.URL.Path), "/")
	}
	if published(name) {
		if f, err := s.releases().Open(name); err == nil {
			f.Close()
			s.serveFrom(w, r, s.releases(), name)
			return
		}
	}
	s.serveFile(w, r, name)
}

// published: the Fleet.app release this relay offers its Macs, which its operator publishes into the data
// folder's release/ (release/release.sh does): release.json, the join script and the downloads. The
// dashboard's own files are only the fallback, for a relay with nothing published.
func published(name string) bool {
	return name == "release.json" || name == "join.sh" || strings.HasPrefix(name, "download/")
}

func (s *Server) releases() fs.FS { return os.DirFS(s.Dir.Path("release")) }

func (s *Server) serveFile(w http.ResponseWriter, r *http.Request, name string) {
	if s.Static == nil {
		http.NotFound(w, r)
		return
	}
	s.serveFrom(w, r, s.Static, name)
}

func (s *Server) serveFrom(w http.ResponseWriter, r *http.Request, files fs.FS, name string) {
	f, err := files.Open(name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.IsDir() {
		http.NotFound(w, r)
		return
	}
	switch {
	case strings.HasPrefix(name, "assets/"): // Vite's hashed bundles never change
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	case name == "join.sh":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
	case !strings.HasPrefix(name, "static/vendor/"):
		w.Header().Set("Cache-Control", "no-cache")
	}
	rs, ok := f.(io.ReadSeeker)
	if !ok {
		http.NotFound(w, r)
		return
	}
	http.ServeContent(w, r, name, st.ModTime(), rs)
}

// agentGet is one of a Mac's JSON answers (status, jobs) through its tunnel; nil when it doesn't answer.
// Bounded in size and in time, so one slow or chatty Mac can't hold up the dashboard.
func (s *Server) agentGet(ctx context.Context, m *machines.Machine, what string) map[string]any {
	return s.agentGetMax(ctx, m, what, statusMaxBytes, statusTimeout)
}

// agentGetMax is agentGet with its own limits.
func (s *Server) agentGetMax(ctx context.Context, m *machines.Machine, what string, most int, wait time.Duration) map[string]any {
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", "http://"+portHost(m.Ports().Web)+"/"+m.ID+"/"+what, nil)
	req.Header.Set(agentKeyHeader, m.AgentKey)
	res, err := s.client(wait).Do(req)
	if err != nil {
		return nil
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, int64(most)+1))
	if err != nil || len(b) > most {
		return nil
	}
	var out map[string]any
	if json.Unmarshal(b, &out) != nil {
		return nil
	}
	return out
}

// portHost names a relay port as a URL host, for a transport that dials it through the gateway.
func portHost(port int) string { return "port-" + strconv.Itoa(port) }

func (s *Server) dialer(m sshgw.Meta) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, _, addr string) (net.Conn, error) {
		h, _, _ := net.SplitHostPort(addr)
		port, err := strconv.Atoi(strings.TrimPrefix(h, "port-"))
		if err != nil || !strings.HasPrefix(h, "port-") {
			return nil, &net.AddrError{Err: "not a relay port", Addr: addr}
		}
		return s.Gateway.Dial(port, m)
	}
}

func (s *Server) client(wait time.Duration) *http.Client {
	return &http.Client{Transport: &http.Transport{DialContext: s.dialer(sshgw.Meta{Kind: "relay"}),
		DisableKeepAlives: true, ResponseHeaderTimeout: wait}}
}

func (s *Server) logf(format string, args ...any) { log.Printf("fleet-relay: "+format, args...) }
