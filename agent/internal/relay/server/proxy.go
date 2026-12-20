package server

import (
	"net/http"
	"net/http/httputil"
	"net/url"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/httpx"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/machines"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/sshgw"
	"github.com/gorilla/websocket"
)

// machineRoute serves /<id>/…. Whatever a Mac sends back is served on the dashboard's own origin, so a Mac
// must never be able to serve a page there: its web port is reached only by real WebSocket upgrades and by
// /display, whose replies are forced to JSON, sandboxed and cookie-free. Requests to the Mac carry its agent
// key, replacing any the browser sent, and never the browser's cookies. Each needs the Mac owner's permission.
func (s *Server) machineRoute(w http.ResponseWriter, r *http.Request, m *machines.Machine, tail string, bare bool) {
	if m.ModeOf() == machines.ModeContainer {
		http.NotFound(w, r) // a container-only Mac serves the dashboard nothing; the relay reads its /status
		return
	}
	if bare {
		http.Redirect(w, r, "/"+m.ID+"/", http.StatusMovedPermanently)
		return
	}
	use := machines.Screen
	if tail == "" || tail == "ws" {
		use = machines.Terminal
	}
	if !s.mayUse(w, r, m, use) {
		return
	}
	meta := sshgw.Meta{Kind: "web", From: s.clientIP(r), Person: s.person(r).ID, Use: use}
	switch {
	case tail == "" && r.Method == http.MethodGet:
		s.serveFile(w, r, "term.html")
	case tail == "screen" && r.Method == http.MethodGet:
		s.serveFile(w, r, "screen.html")
	case tail == "ws" && websocket.IsWebSocketUpgrade(r):
		s.proxy(w, r, m, meta, false)
	case tail == "display":
		s.proxy(w, r, m, meta, true)
	case tail == "vnc" && websocket.IsWebSocketUpgrade(r):
		s.vnc(w, r, m, meta)
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) proxy(w http.ResponseWriter, r *http.Request, m *machines.Machine, meta sshgw.Meta, display bool) {
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme, pr.Out.URL.Host = "http", portHost(m.Ports().Web)
			pr.Out.Host = pr.In.Host // the agent checks a socket's Origin against Host
			pr.Out.Header.Del("Cookie")
			pr.Out.Header.Set(agentKeyHeader, m.AgentKey)
		},
		Transport: &http.Transport{DialContext: s.dialer(meta),
			DisableKeepAlives: true, ResponseHeaderTimeout: 30 * time.Second},
		ModifyResponse: func(res *http.Response) error {
			res.Header.Del("Set-Cookie")
			if display {
				res.Header.Set("Content-Type", "application/json")
				res.Header.Set("Content-Security-Policy", "sandbox; default-src 'none'")
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			httpx.Reply(w, 502, map[string]string{"error": "the Mac isn't connected"})
		},
	}
	if display {
		w.Header().Del("Content-Security-Policy") // the reply's own sandbox policy replaces the dashboard's
	}
	rp.ServeHTTP(w, r)
}

func sameOrigin(r *http.Request) bool {
	u, err := url.Parse(r.Header.Get("Origin"))
	return err == nil && u.Host != "" && u.Host == r.Host
}

var vncUpgrader = websocket.Upgrader{
	CheckOrigin:     sameOrigin,
	Subprotocols:    []string{"binary"}, // noVNC may ask for it
	ReadBufferSize:  32 * 1024,
	WriteBufferSize: 32 * 1024,
}

// vnc bridges noVNC's WebSocket to the Mac's Screen Sharing, as websockify did: each binary message is bytes
// of the RFB stream. The stream is listed among the Mac's screens until either side closes it.
func (s *Server) vnc(w http.ResponseWriter, r *http.Request, m *machines.Machine, meta sshgw.Meta) {
	c, err := s.Gateway.Dial(m.Ports().VNC, meta)
	if err != nil {
		httpx.Reply(w, 502, map[string]string{"error": "the Mac isn't connected"})
		return
	}
	ws, err := vncUpgrader.Upgrade(w, r, nil)
	if err != nil {
		c.Close()
		return
	}
	done := make(chan struct{})
	go func() { // Mac to browser
		defer close(done)
		buf := make([]byte, 32*1024)
		for {
			n, err := c.Read(buf)
			if n > 0 {
				ws.SetWriteDeadline(time.Now().Add(30 * time.Second))
				if ws.WriteMessage(websocket.BinaryMessage, buf[:n]) != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	go func() { // browser to Mac
		for {
			_, b, err := ws.ReadMessage()
			if err != nil {
				break
			}
			if _, err := c.Write(b); err != nil {
				break
			}
		}
		c.Close()
	}()
	<-done
	c.Close()
	ws.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""),
		time.Now().Add(time.Second))
	ws.Close()
}
