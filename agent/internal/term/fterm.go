package term

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"strings"
	"time"

	"github.com/gorilla/websocket"
)

// Fterm is the way to Fleet Terminal, a Mac app whose terminals its owner can also use from a browser. While the app's
// user allows that, the app listens on a socket only they can open. This serves /<machine>/ft/ws, /ft/events and
// /ft/api/* from it. The relay has checked that the Mac's owner is asking.
type Fterm struct{ Sock string }

// FtermSock is where the app listens, under the user's home folder.
const FtermSock = "Library/Application Support/Fleet Terminal/fleet.sock"

// FtermSockEnv names another socket, for the agent that Fleet Terminal runs itself: its user can let browsers in through
// that one and not through Fleet's own app, or the other way round.
const FtermSockEnv = "FLEET_FTERM_SOCK"

func (f *Fterm) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", f.Sock)
}

// Status is the "fterm" part of /status: the interface the app speaks, or nil while it lets no browser in.
func (f *Fterm) Status() any {
	if _, err := os.Lstat(f.Sock); err != nil {
		return nil
	}
	c := &http.Client{Transport: &http.Transport{DialContext: f.dial, DisableKeepAlives: true}, Timeout: time.Second}
	res, err := c.Get("http://fterm/api/interface")
	if err != nil {
		return nil
	}
	defer res.Body.Close()
	var b struct{ Interface int }
	if res.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(res.Body, 1024)).Decode(&b) != nil || b.Interface < 1 {
		return nil
	}
	return map[string]int{"interface": b.Interface}
}

func (f *Fterm) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	_, path, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/ft/")
	socket := path == "ws" || path == "events"
	if socket != websocket.IsWebSocketUpgrade(r) || !socket && !strings.HasPrefix(path, "api/") {
		http.NotFound(w, r)
		return
	}
	// A browser names its page's origin on every socket and every change.
	if (socket || r.Method != http.MethodGet) && !SameOrigin(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	(&httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme, pr.Out.URL.Host, pr.Out.URL.Path, pr.Out.URL.RawPath = "http", "fterm", "/"+path, ""
			pr.Out.Header.Del(AgentKeyHeader)
		},
		Transport: &http.Transport{DialContext: f.dial, DisableKeepAlives: true, ResponseHeaderTimeout: 30 * time.Second},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "Fleet Terminal isn't open to Fleet on this Mac"})
		},
	}).ServeHTTP(w, r)
}
