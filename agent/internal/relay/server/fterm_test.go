//go:build darwin

package server

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/machines"
	"github.com/gorilla/websocket"
)

// ftermApp stands in for the Mac app: it answers on its socket, and notes what reached it.
type ftermApp struct {
	mu   sync.Mutex
	seen []*http.Request
}

func (a *ftermApp) last() *http.Request {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.seen) == 0 {
		return nil
	}
	return a.seen[len(a.seen)-1]
}

func (m *mac) openFterm(t *testing.T) *ftermApp {
	t.Helper()
	l, err := net.Listen("unix", m.fterm)
	if err != nil {
		t.Fatal(err)
	}
	a := &ftermApp{}
	up := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	mux := http.NewServeMux()
	echo := func(w http.ResponseWriter, r *http.Request) {
		c, err := up.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		for {
			k, b, err := c.ReadMessage()
			if err != nil {
				return
			}
			c.WriteMessage(k, append([]byte(r.URL.String()+" "), b...))
		}
	}
	mux.HandleFunc("GET /ws", echo)
	mux.HandleFunc("GET /events", echo)
	mux.HandleFunc("/api/away", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://example.com/", http.StatusFound)
	})
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "evil", Value: "1"})
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Clear-Site-Data", `"*"`)
		w.WriteHeader(http.StatusConflict)
		fmt.Fprint(w, `{"rev":2}`)
	})
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		a.seen = append(a.seen, r)
		a.mu.Unlock()
		mux.ServeHTTP(w, r)
	})}
	go srv.Serve(l)
	t.Cleanup(func() { srv.Close() })
	return a
}

func TestAMacsOwnerReachesItsFleetTerminal(t *testing.T) {
	p := newPeople(t)
	// Not open on the Mac yet, and no page published.
	if res, body := p.ann.do("GET", "/studio/ft/api/layout", nil); res.StatusCode != 502 {
		t.Errorf("while the app lets nobody in = %d %s", res.StatusCode, body)
	}
	if res, body := p.ann.do("GET", "/studio/ft/", nil); res.StatusCode != 404 || !strings.Contains(string(body), "no copy") {
		t.Errorf("with no page = %d %s", res.StatusCode, body)
	}
	app := p.m.openFterm(t)

	// The page is the relay's own copy.
	dir := p.rl.s.Dir.Path("release/fterm/assets")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(p.rl.s.Dir.Path("release/fterm/index.html"), []byte("the page"), 0o600)
	os.WriteFile(dir+"/a.js", []byte("js"), 0o600)
	os.WriteFile(p.rl.s.Dir.Path("release/fterm/other.txt"), []byte("x"), 0o600)
	for path, want := range map[string]string{"/studio/ft/": "the page", "/studio/ft/assets/a.js": "js"} {
		if res, body := p.ann.do("GET", path, nil); res.StatusCode != 200 || string(body) != want || !strings.Contains(res.Header.Get("Content-Security-Policy"), "script-src 'self'") {
			t.Errorf("%s = %d %s", path, res.StatusCode, body)
		}
	}
	if res, _ := p.ann.do("GET", "/studio/ft", nil); res.StatusCode != 301 || res.Header.Get("Location") != "/studio/ft/" {
		t.Errorf("/studio/ft = %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	for _, path := range []string{"/studio/ft/other.txt", "/studio/ft/ws", "/studio/ft/events", "/studio/ft/assets/", "/fterm/index.html", "/release/fterm/index.html"} {
		if res, body := p.ann.do("GET", path, nil); res.StatusCode != 404 {
			t.Errorf("GET %s = %d %s", path, res.StatusCode, body)
		}
	}
	if app.last() != nil {
		t.Errorf("a page or a plain GET reached the Mac: %s", app.last().URL)
	}

	// The Mac answers with JSON, whatever it says it is, and nothing that acts on the dashboard.
	origin := p.rl.http.URL
	res, body := p.ann.do("PUT", "/studio/ft/api/layout?a=b", map[string]int{"base": 1}, "Origin", origin, "X-Fleet-Agent-Key", "forged")
	if res.StatusCode != 409 || string(body) != `{"rev":2}` || res.Header.Get("Content-Type") != "application/json" || res.Header.Get("Set-Cookie") != "" ||
		res.Header.Get("Clear-Site-Data") != "" || strings.Join(res.Header.Values("Content-Security-Policy"), "|") != "sandbox; default-src 'none'" {
		t.Errorf("layout = %d %v %s", res.StatusCode, res.Header, body)
	}
	if r := app.last(); r == nil || r.URL.String() != "/api/layout?a=b" || r.Header.Get("Cookie") != "" || r.Header.Get("X-Fleet-Agent-Key") != "" {
		t.Errorf("the app was asked %+v", r)
	}
	if res, _ := p.ann.do("GET", "/studio/ft/api/away", nil); res.StatusCode != 502 || res.Header.Get("Location") != "" {
		t.Errorf("a redirect from a Mac = %d %v", res.StatusCode, res.Header)
	}
	for name, hdr := range map[string][]string{"another site": {"Origin", "https://evil.example"}, "no origin": {}, "no header": {"Origin", origin, "X-Fleet-Request", ""}} {
		before := app.last()
		if res, _ := p.ann.do("PUT", "/studio/ft/api/layout", map[string]int{}, hdr...); res.StatusCode != 403 || app.last() != before {
			t.Errorf("a change from %s = %d", name, res.StatusCode)
		}
	}

	// Sockets.
	for path, want := range map[string]string{"/studio/ft/ws?pane=a1": "/ws?pane=a1 hi", "/studio/ft/events": "/events hi"} {
		c, _, err := p.rl.dialWS(p.ann, path, origin)
		if err != nil {
			t.Fatal(path, err)
		}
		c.WriteMessage(websocket.TextMessage, []byte("hi"))
		if _, b, err := c.ReadMessage(); err != nil || string(b) != want {
			t.Errorf("%s said %q %v", path, b, err)
		}
		c.Close()
	}
	for _, from := range []string{"https://evil.example", ""} {
		if _, res, err := p.rl.dialWS(p.ann, "/studio/ft/ws?pane=a1", from); err == nil || res == nil || res.StatusCode != 403 {
			t.Errorf("a socket from origin %q: %v %v", from, res, err)
		}
	}
	if _, res, err := p.rl.dialWS(p.rl.browser(), "/studio/ft/ws", origin); err == nil || res == nil || res.StatusCode != 302 {
		t.Errorf("a socket from someone not signed in: %v %v", res, err)
	}
}

// Every permission on a Mac isn't enough, and giving the Mac away ends what its owner had open.
func TestFleetTerminalIsTheOwnersAlone(t *testing.T) {
	p := newPeople(t)
	p.m.openFterm(t)
	p.let(t, machines.Uses, p.max)
	origin := p.rl.http.URL
	for who, b := range map[string]*browser{"someone allowed": p.max, "an admin": p.admin, "the fleet's owner": p.owner} {
		for _, path := range []string{"/studio/ft/ws", "/studio/ft/events"} {
			if _, res, err := p.rl.dialWS(b, path, origin); err == nil || res == nil || res.StatusCode != 403 {
				t.Errorf("%s opened %s: %v %v", who, path, res, err)
			}
		}
	}
	p.m.says(map[string]any{"version": "1.4.0", "sessions": []any{}, "fterm": map[string]any{"interface": 1}})
	for who, b := range map[string]*browser{"the owner": p.ann, "someone allowed": p.max, "an admin": p.admin} {
		_, body := b.do("GET", "/api/machines", nil)
		var rows []map[string]any
		json.Unmarshal(body, &rows)
		if _, has := rows[0]["fterm"]; has != (who == "the owner") {
			t.Errorf("%s: told of Fleet Terminal = %v", who, has)
		}
	}
	c, _, err := p.rl.dialWS(p.ann, "/studio/ft/ws", origin)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if res, body := p.ann.do("POST", "/api/machines/studio/owner", map[string]string{"to": p.cy.id()}); res.StatusCode != 200 {
		t.Fatalf("giving it away = %d %s", res.StatusCode, body)
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, _, err = c.ReadMessage()
	if ne, ok := err.(net.Error); err == nil || ok && ne.Timeout() {
		t.Error("the former owner's terminal stayed open:", err)
	}
}
