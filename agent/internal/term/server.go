package term

import (
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

const (
	MaxSessions = 32
	maxFrame    = 1 << 20
	pingEvery   = 25 * time.Second
)

var sessionID = regexp.MustCompile(`^[a-z0-9]{1,16}$`)

// Server serves /<machine>/ws (terminals), /status and /display, as fleet-web.py did.
type Server struct {
	System  func() any // the "system" part of /status
	Compute func() any // the "compute" part of /status (container modes), nil otherwise
	Offer   func() any // the "offer" part of /status: the slots this Mac offers; nil leaves it out
	Leases  func() any // the "leases" part of /status: this Mac's leases and their states; nil leaves it out
	Version string     // the "version" part of /status: this agent's version
	Update  func() any // the "update" part of /status: a newer Fleet waiting to start, the last install; nil leaves it out
	// OffloadStale is the "offload_stale" part of /status: this Mac's offload is from an earlier Fleet.
	OffloadStale func() bool
	// OffloadOther is the "offload_other" part: this Mac's offload isn't one Fleet installed.
	OffloadOther func() bool
	// OffloadShared is the "offload_shared" part: this Mac can be in a follower's pairs with several leaders.
	OffloadShared func() bool
	// OffloadNoReview is the "offload_no_review" part: this Mac can set up offload without Claude's review.
	OffloadNoReview bool
	// OffloadJobs is the "offload_jobs" part of /status: the jobs this Mac runs for its leader.
	OffloadJobs func() any
	// Jobs answers /jobs: the offload jobs running here and those that ended in the last 7 days. nil: not found.
	Jobs func() any
	// ClaudeAccounts answers /claude-accounts: the Claude accounts signed in here. nil: not found. They're kept out of
	// /status, which the relay reads for everyone.
	ClaudeAccounts func() any
	Display        http.Handler // /display; nil answers 404
	Fterm          *Fterm       // /ft/, and the "fterm" part of /status; nil answers 404

	mu       sync.Mutex
	sessions map[string]*Session
	pingers  map[*Viewer]func()
	upgrader websocket.Upgrader
}

func NewServer() *Server {
	s := &Server{sessions: map[string]*Session{}, pingers: map[*Viewer]func(){}}
	s.upgrader = websocket.Upgrader{
		CheckOrigin:     func(*http.Request) bool { return true }, // checked before upgrading
		ReadBufferSize:  32 * 1024,
		WriteBufferSize: 64 * 1024,
	}
	go s.housekeeping()
	return s
}

func (s *Server) housekeeping() {
	tick := 0
	for range time.Tick(time.Second) {
		tick++
		s.mu.Lock()
		sessions := make([]*Session, 0, len(s.sessions))
		for _, x := range s.sessions {
			sessions = append(sessions, x)
		}
		var pings []func()
		if tick%int(pingEvery/time.Second) == 0 {
			for _, p := range s.pingers {
				pings = append(pings, p)
			}
		}
		s.mu.Unlock()
		for _, x := range sessions {
			x.pollForeground()
		}
		for _, p := range pings {
			p()
		}
	}
}

type SessionInfo struct {
	ID      string `json:"id"`
	Title   string `json:"title"`
	Started int64  `json:"started"`
	Viewers int    `json:"viewers"`
}

func (s *Server) Sessions() []SessionInfo {
	s.mu.Lock()
	list := make([]*Session, 0, len(s.sessions))
	for _, x := range s.sessions {
		list = append(list, x)
	}
	s.mu.Unlock()
	out := make([]SessionInfo, 0, len(list))
	for _, x := range list {
		out = append(out, SessionInfo{ID: x.ID, Title: x.Title(), Started: x.Started.Unix(), Viewers: x.Viewers()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Started < out[j].Started })
	return out
}

// HangUpAll ends every session (agent shutdown).
func (s *Server) HangUpAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, x := range s.sessions {
		x.Kill()
	}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if _, tail, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/"); strings.HasPrefix(tail, "ft/") {
		if s.Fterm == nil {
			http.NotFound(w, r)
			return
		}
		s.Fterm.ServeHTTP(w, r)
		return
	}
	if !websocket.IsWebSocketUpgrade(r) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/status"):
			var system any
			if s.System != nil {
				system = s.System()
			}
			body := map[string]any{"system": system, "sessions": s.Sessions()}
			if s.Compute != nil {
				body["compute"] = s.Compute()
			}
			if s.Offer != nil {
				body["offer"] = s.Offer()
			}
			if s.Leases != nil {
				body["leases"] = s.Leases()
			}
			if s.Version != "" {
				body["version"] = s.Version
			}
			if s.OffloadJobs != nil {
				body["offload_jobs"] = s.OffloadJobs()
			}
			if s.OffloadStale != nil {
				body["offload_stale"] = s.OffloadStale()
			}
			if s.OffloadOther != nil {
				body["offload_other"] = s.OffloadOther()
			}
			if s.OffloadShared != nil {
				body["offload_shared"] = s.OffloadShared()
			}
			if s.OffloadNoReview {
				body["offload_no_review"] = true
			}
			if s.Update != nil {
				body["update"] = s.Update()
			}
			if s.Fterm != nil {
				if st := s.Fterm.Status(); st != nil {
					body["fterm"] = st
				}
			}
			writeJSON(w, http.StatusOK, body)
		case strings.HasSuffix(r.URL.Path, "/jobs") && s.Jobs != nil:
			writeJSON(w, http.StatusOK, s.Jobs())
		case strings.HasSuffix(r.URL.Path, "/claude-accounts") && s.ClaudeAccounts != nil:
			writeJSON(w, http.StatusOK, map[string]any{"accounts": s.ClaudeAccounts()})
		case strings.HasSuffix(r.URL.Path, "/display") && s.Display != nil:
			s.Display.ServeHTTP(w, r)
		default:
			w.Header().Set("Content-Type", "text/plain")
			w.Write([]byte("ok\n"))
		}
		return
	}

	if !SameOrigin(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	q := r.URL.Query()
	sid, action := q.Get("session"), q.Get("action")
	if action == "" {
		action = "attach"
	}
	if !strings.HasSuffix(r.URL.Path, "/ws") || !sessionID.MatchString(sid) || (action != "attach" && action != "kill") {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	conn, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	conn.SetReadLimit(maxFrame)
	closeFn := func(code int, reason string) {
		_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(code, reason), time.Now().Add(2*time.Second))
		_ = conn.Close()
	}
	v := newViewer(closeFn)
	go writer(conn, v)

	if action == "kill" {
		s.mu.Lock()
		x := s.sessions[sid]
		s.mu.Unlock()
		if x != nil {
			x.Kill()
		}
		v.Close(1000, "killed")
		return
	}

	s.mu.Lock()
	x := s.sessions[sid]
	if x == nil {
		// Only a client starting a new session may create one. A tab reconnecting to a session
		// that has since ended is told so, instead of silently getting a new shell under that id.
		switch {
		case q.Get("create") != "1":
			s.mu.Unlock()
			v.Close(1000, "session ended")
			return
		case len(s.sessions) >= MaxSessions:
			s.mu.Unlock()
			v.Close(4029, "too many sessions")
			return
		}
		x, err = startSession(sid, s.forget)
		if err != nil {
			s.mu.Unlock()
			v.Close(1011, "could not start a shell")
			return
		}
		s.sessions[sid] = x
	}
	s.pingers[v] = func() {
		_ = conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(5*time.Second))
	}
	s.mu.Unlock()
	x.Attach(v)

	needsRedraw := true
	defer func() {
		x.Detach(v)
		s.mu.Lock()
		delete(s.pingers, v)
		s.mu.Unlock()
		v.Close(1001, "going away")
	}()
	for {
		mt, data, err := conn.ReadMessage()
		if err != nil {
			return
		}
		switch mt {
		case websocket.BinaryMessage:
			x.Write(data)
		case websocket.TextMessage:
			var msg struct {
				Type string `json:"type"`
				Cols int    `json:"cols"`
				Rows int    `json:"rows"`
			}
			if json.Unmarshal(data, &msg) == nil && msg.Type == "resize" && msg.Cols > 0 && msg.Rows > 0 {
				x.Resize(msg.Cols, msg.Rows, needsRedraw)
				needsRedraw = false
			}
		}
	}
}

func (s *Server) forget(x *Session) {
	s.mu.Lock()
	if s.sessions[x.ID] == x {
		delete(s.sessions, x.ID)
	}
	s.mu.Unlock()
}

func writer(conn *websocket.Conn, v *Viewer) {
	for {
		select {
		case <-v.closed:
			return
		case m := <-v.out:
			mt := websocket.BinaryMessage
			if m.text {
				mt = websocket.TextMessage
			}
			_ = conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
			if err := conn.WriteMessage(mt, m.data); err != nil {
				v.Close(1011, "write failed")
				return
			}
		}
	}
}

// SameOrigin: the browser's Origin must be the host it connected to (CSRF protection; the relay
// already authenticated the user).
func SameOrigin(r *http.Request) bool {
	u, err := url.Parse(r.Header.Get("Origin"))
	return err == nil && u.Host != "" && u.Host == r.Host
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
