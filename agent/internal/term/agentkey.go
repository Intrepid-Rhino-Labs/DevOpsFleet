package term

import (
	"crypto/subtle"
	"net/http"
	"strings"

	"github.com/gorilla/websocket"
)

// AgentKeyHeader carries this Mac's agent key. The relay's Caddy and fleet-api add it to every
// request they send to the Mac's web port (Caddy replaces any value a browser sent), so a request
// without it came from somewhere else on the relay and is refused.
const AgentKeyHeader = "X-Fleet-Agent-Key"

// RequireAgentKey serves next only for requests carrying key. An empty key refuses everything.
func RequireAgentKey(key string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := r.Header.Get(AgentKeyHeader)
		if key == "" || subtle.ConstantTimeCompare([]byte(got), []byte(key)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		r.Header.Del(AgentKeyHeader)
		next.ServeHTTP(w, r)
	})
}

// FtermOnly serves only GET /<id>/status and Fleet Terminal's own routes from next.
func FtermOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, tail, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
		status := tail == "status" && r.Method == http.MethodGet && !websocket.IsWebSocketUpgrade(r)
		if !status && !strings.HasPrefix(tail, "ft/") {
			http.NotFound(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// StatusOnly serves only GET .../status from next: a container-only Mac offers the relay no
// terminals and no display control, whatever reaches its web port.
func StatusOnly(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || !strings.HasSuffix(r.URL.Path, "/status") || strings.Contains(r.URL.Path, "/ft/") || websocket.IsWebSocketUpgrade(r) {
			http.NotFound(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}
