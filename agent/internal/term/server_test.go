package term

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func init() { Shell = "/bin/sh" }

func dial(t *testing.T, ts *httptest.Server, query string, origin string) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	u := "ws" + strings.TrimPrefix(ts.URL, "http") + "/mini/ws?" + query
	h := http.Header{}
	if origin == "" {
		origin = ts.URL
	}
	h.Set("Origin", origin)
	return websocket.DefaultDialer.Dial(u, h)
}

// readUntil collects binary output until it contains want, and returns the title messages seen.
func readUntil(t *testing.T, c *websocket.Conn, want string) (string, []string) {
	t.Helper()
	var out strings.Builder
	var titles []string
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(out.String(), want) {
		c.SetReadDeadline(deadline)
		mt, data, err := c.ReadMessage()
		if err != nil {
			t.Fatalf("waiting for %q: %v (got %q)", want, err, out.String())
		}
		if mt == websocket.TextMessage {
			var m map[string]string
			json.Unmarshal(data, &m)
			titles = append(titles, m["title"])
			continue
		}
		out.Write(data)
	}
	return out.String(), titles
}

func closeCode(t *testing.T, c *websocket.Conn) (int, string) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		_, _, err := c.ReadMessage()
		if ce, ok := err.(*websocket.CloseError); ok {
			return ce.Code, ce.Text
		}
		if err != nil {
			t.Fatalf("expected a close frame, got %v", err)
		}
	}
}

func TestUnknownSessionWithoutCreateIsEnded(t *testing.T) {
	srv := NewServer()
	ts := httptest.NewServer(srv)
	defer ts.Close()
	c, _, err := dial(t, ts, "session=abc123", "")
	if err != nil {
		t.Fatal(err)
	}
	if code, text := closeCode(t, c); code != 1000 || text != "session ended" {
		t.Fatalf("got %d %q", code, text)
	}
	if n := len(srv.Sessions()); n != 0 {
		t.Fatalf("%d sessions created", n)
	}
}

func TestCreateTypeTitleStatusKill(t *testing.T) {
	srv := NewServer()
	ts := httptest.NewServer(srv)
	defer ts.Close()
	c, _, err := dial(t, ts, "session=s1&create=1", "")
	if err != nil {
		t.Fatal(err)
	}
	c.WriteMessage(websocket.TextMessage, []byte(`{"type":"resize","cols":100,"rows":30}`))
	c.WriteMessage(websocket.BinaryMessage, []byte("echo fleet-$((40+2))\n"))
	readUntil(t, c, "fleet-42")
	c.WriteMessage(websocket.BinaryMessage, []byte("printf '\\033]0;my title\\007'\n"))
	_, titles := readUntil(t, c, "$ ")
	deadline := time.Now().Add(3 * time.Second)
	for !contains(titles, "my title") && time.Now().Before(deadline) {
		c.SetReadDeadline(time.Now().Add(time.Second))
		if mt, data, err := c.ReadMessage(); err == nil && mt == websocket.TextMessage {
			var m map[string]string
			json.Unmarshal(data, &m)
			titles = append(titles, m["title"])
		}
	}
	if !contains(titles, "my title") {
		t.Fatalf("titles %v", titles)
	}

	// /status lists it; a second viewer gets the replay.
	res, err := http.Get(ts.URL + "/mini/status")
	if err != nil {
		t.Fatal(err)
	}
	var st struct {
		Sessions []SessionInfo `json:"sessions"`
	}
	json.NewDecoder(res.Body).Decode(&st)
	if len(st.Sessions) != 1 || st.Sessions[0].ID != "s1" || st.Sessions[0].Viewers != 1 || st.Sessions[0].Title != "my title" {
		t.Fatalf("status %+v", st.Sessions)
	}
	c2, _, err := dial(t, ts, "session=s1", "")
	if err != nil {
		t.Fatal(err)
	}
	readUntil(t, c2, "fleet-42")

	k, _, err := dial(t, ts, "session=s1&action=kill", "")
	if err != nil {
		t.Fatal(err)
	}
	if code, text := closeCode(t, k); code != 1000 || text != "killed" {
		t.Fatalf("kill reply %d %q", code, text)
	}
	if code, text := closeCode(t, c); code != 1000 || text != "session ended" {
		t.Fatalf("viewer got %d %q", code, text)
	}
	time.Sleep(100 * time.Millisecond)
	if n := len(srv.Sessions()); n != 0 {
		t.Fatalf("%d sessions left", n)
	}
}

func TestCrossOriginAndBadRequests(t *testing.T) {
	ts := httptest.NewServer(NewServer())
	defer ts.Close()
	if _, res, err := dial(t, ts, "session=s1&create=1", "https://evil.example"); err == nil || res.StatusCode != 403 {
		t.Fatalf("cross-origin: %v %v", err, res)
	}
	for _, q := range []string{"session=BAD", "session=s1&action=rm", "session="} {
		if _, res, err := dial(t, ts, q, ""); err == nil || res.StatusCode != 400 {
			t.Fatalf("%s: %v", q, err)
		}
	}
	res, _ := http.Get(ts.URL + "/mini/")
	if res.StatusCode != 200 {
		t.Fatalf("plain GET %d", res.StatusCode)
	}
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

func TestStatusCarriesOfferAndLeasesOnlyWhenSet(t *testing.T) {
	read := func(s *Server) map[string]json.RawMessage {
		ts := httptest.NewServer(s)
		defer ts.Close()
		res, err := http.Get(ts.URL + "/mini/status")
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var body map[string]json.RawMessage
		if err := json.NewDecoder(res.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		return body
	}
	bare := read(NewServer())
	if _, ok := bare["offer"]; ok {
		t.Fatalf("an agent with no slots says nothing of them: %s", bare["offer"])
	}
	if _, ok := bare["leases"]; ok {
		t.Fatalf("leases: %s", bare["leases"])
	}
	s := NewServer()
	s.Offer = func() any { return map[string]any{"kinds": map[string]any{}, "available": true} }
	s.Leases = func() any { return []map[string]string{{"id": "aaaaaaaaaaaaaaaa", "state": "starting"}} }
	body := read(s)
	if string(body["offer"]) != `{"available":true,"kinds":{}}` || string(body["leases"]) != `[{"id":"aaaaaaaaaaaaaaaa","state":"starting"}]` {
		t.Fatalf("offer %s, leases %s", body["offer"], body["leases"])
	}
}

func TestStatusSaysTheVersionAndUpdate(t *testing.T) {
	s := NewServer()
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest("GET", "/m/status", nil))
	var bare map[string]any
	json.Unmarshal(rec.Body.Bytes(), &bare)
	if _, ok := bare["version"]; ok {
		t.Fatal("a version with none set:", bare)
	}
	if _, ok := bare["update"]; ok {
		t.Fatal("an update with none set:", bare)
	}
	s.Version = "0.2.9"
	s.Update = func() any { return map[string]string{"waiting": "a terminal session is open"} }
	rec = httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest("GET", "/m/status", nil))
	var body struct {
		Version string            `json:"version"`
		Update  map[string]string `json:"update"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.Version != "0.2.9" || body.Update["waiting"] != "a terminal session is open" {
		t.Fatal(rec.Body.String(), err)
	}
}

func TestStatusSaysWhetherOffloadIsStale(t *testing.T) {
	s := NewServer()
	status := func() map[string]any {
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, httptest.NewRequest("GET", "/m/status", nil))
		var body map[string]any
		json.Unmarshal(rec.Body.Bytes(), &body)
		return body
	}
	if _, ok := status()["offload_stale"]; ok {
		t.Fatal("offload_stale with nothing to say it")
	}
	s.OffloadStale = func() bool { return true }
	if status()["offload_stale"] != true {
		t.Fatal(status())
	}
}

func TestStatusListsTheOffloadJobsRunningHere(t *testing.T) {
	s := NewServer()
	s.OffloadJobs = func() any { return []map[string]string{{"id": "aaaaaaaaaaaa"}} }
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest("GET", "/m/status", nil))
	var body struct {
		Jobs []map[string]string `json:"offload_jobs"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || len(body.Jobs) != 1 || body.Jobs[0]["id"] != "aaaaaaaaaaaa" {
		t.Fatal(rec.Body.String(), err)
	}
}

func TestJobsAnswersOnlyWhenSet(t *testing.T) {
	s := NewServer()
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest("GET", "/m/jobs", nil))
	if rec.Body.String() != "ok\n" {
		t.Fatal("an agent without job history answered:", rec.Body.String())
	}
	s.Jobs = func() any { return map[string][]string{"running": {}, "recent": {"x"}} }
	rec = httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest("GET", "/m/jobs", nil))
	if strings.TrimSpace(rec.Body.String()) != `{"recent":["x"],"running":[]}` {
		t.Fatal(rec.Body.String())
	}
}

func TestClaudeAccountsAreAnsweredApartFromTheStatus(t *testing.T) {
	s := NewServer()
	get := func(what string) string {
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, httptest.NewRequest("GET", "/m/"+what, nil))
		return strings.TrimSpace(rec.Body.String())
	}
	if got := get("claude-accounts"); got != "ok" {
		t.Fatal(got)
	}
	s.ClaudeAccounts = func() any { return []map[string]string{{"email": "me@example.com"}} }
	if got := get("claude-accounts"); got != `{"accounts":[{"email":"me@example.com"}]}` {
		t.Fatal(got)
	}
	if got := get("status"); strings.Contains(got, "example.com") {
		t.Fatal(got)
	}
}
