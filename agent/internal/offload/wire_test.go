package offload

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/term"
)

const initLine = `{"type":"system","subtype":"init"}`

func fine(Init) error { return nil }

func TestTheOutcomeIsHowClaudeEnded(t *testing.T) {
	out, err := Follow(strings.NewReader(initLine+"\n"+`{"type":"result","subtype":"success","is_error":false,"total_cost_usd":0.5}`), fine)
	if err != nil || !out.OK || out.Cost != 0.5 {
		t.Fatal(out, err)
	}
}

func TestARunWithoutAClearEndIsNotASuccess(t *testing.T) {
	for _, in := range []string{"", "text\n", `{"type":"result"`} {
		if _, err := Follow(strings.NewReader(initLine+"\n"+in), fine); err == nil {
			t.Errorf("%q ended cleanly", in)
		}
	}
	for _, in := range []string{`{"type":"result"}`, `{"type":"result","subtype":"success"}`, `{"type":"result","subtype":"success","is_error":true}`,
		`{"type":"result","subtype":"error_max_budget_usd","is_error":false}`} {
		if out, err := Follow(strings.NewReader(initLine+"\n"+in), fine); err != nil || out.OK {
			t.Errorf("%s: %+v, %v", in, out, err)
		}
	}
	if _, err := Follow(strings.NewReader(initLine+"\n"+strings.Repeat("x", maxLine+1)), fine); err == nil {
		t.Error("a line that's too long was accepted")
	}
	end := `{"type":"result","subtype":"success","is_error":false}`
	for _, in := range []string{end, `{"type":"assistant"}` + "\n" + initLine + "\n" + end, initLine + "\n" + initLine + "\n" + end,
		`{"type":"system","subtype":"init","tools":"all"}` + "\n" + end} {
		if _, err := Follow(strings.NewReader(in), fine); err == nil {
			t.Errorf("%q started cleanly", in)
		}
	}
}

func handler(f *fixture) *Handler {
	return &Handler{Gate: f.g}
}

func TestApproveAlwaysAnswersInClaudesForm(t *testing.T) {
	f := newFixture(t)
	h := handler(f)
	ask := func(raw string) (out struct {
		Behavior, Message string
		UpdatedInput      json.RawMessage
	}) {
		t.Helper()
		r := h.Handle(context.Background(), Call{"approve", json.RawMessage(raw)})
		if r.Error != "" || json.Unmarshal([]byte(r.Text), &out) != nil {
			t.Fatalf("%s: %+v", raw, r)
		}
		return out
	}
	for _, raw := range []string{``, `null`, `[]`, `{`, `{}`, `{"tool_name":"Bash","input":{"command":"x"}}`,
		`{"tool_name":"Bash","input":{"command":"x"},"tool_use_id":"toolu_1","more":1}`,
		`{"tool_name":1,"input":{},"tool_use_id":"toolu_1"}`, `{"tool_name":"Bash","input":{"command":"x"},"tool_use_id":"toolu_2"}`} {
		if got := ask(raw); got.Behavior != "deny" || got.Message == "" || got.UpdatedInput != nil {
			t.Errorf("%s: %+v", raw, got)
		}
	}
	put(t, f.at("code/x"), "x", 0o600)
	got := ask(`{"tool_name":"Read","input":{"z":1.0,"file_path":"` + f.at("code/x") + `"},"tool_use_id":"toolu_3"}`)
	if c, _ := Canonical(got.UpdatedInput); got.Behavior != "allow" || c != `{"file_path":"`+f.at("code/x")+`","z":1.0}` {
		t.Errorf("%+v %s", got, got.UpdatedInput)
	}
}

func TestClaudeSendsOnlyNotes(t *testing.T) {
	f := newFixture(t)
	f.g.Phase = Looking
	h := handler(f)
	var got []string
	h.Notes = func(n string) { got = append(got, n) }
	send := func(raw string) Reply {
		return h.Handle(context.Background(), Call{"submit_plan", json.RawMessage(raw)})
	}
	for _, raw := range []string{``, `{}`, `{"notes":""}`, `{"notes":"  "}`, `{"notes":1}`, `{"notes":"a","steps":[]}`,
		`{"notes":"a","notes":"b"}`, `{"notes":"` + strings.Repeat("x", maxNotes+1) + `"}`} {
		if r := send(raw); r.Error == "" || len(got) != 0 {
			t.Errorf("%.40s: %+v", raw, r)
		}
	}
	if r := send(`{"notes":"<b>fine</b>"}`); r.Error != "" || len(got) != 1 || got[0] != "<b>fine</b>" {
		t.Fatalf("%+v %v", r, got)
	}
}

func mcp(t *testing.T, pass func(Call) (Reply, error), lines ...string) []map[string]any {
	t.Helper()
	var out strings.Builder
	if err := ServeMCP(strings.NewReader(strings.Join(lines, "\n")), &out, pass); err != nil {
		t.Fatal(err)
	}
	var all []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatal(err, l)
		}
		all = append(all, m)
	}
	return all
}

func TestMCPFailuresAreErrors(t *testing.T) {
	call := `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"approve","arguments":{"a":1}}}`
	for name, pass := range map[string]func(Call) (Reply, error){
		"agent away":   func(Call) (Reply, error) { return Reply{Text: "x"}, errors.New("away") },
		"empty":        func(Call) (Reply, error) { return Reply{}, nil },
		"error":        func(Call) (Reply, error) { return Reply{Error: "no"}, nil },
		"error + text": func(Call) (Reply, error) { return Reply{Error: "no", Text: "yes"}, nil },
	} {
		r := mcp(t, pass, call)[0]["result"].(map[string]any)
		if r["isError"] != true {
			t.Errorf("%s: %v", name, r)
		}
	}
	var got Call
	out := mcp(t, func(c Call) (Reply, error) { got = c; return Reply{Text: "<ok>"}, nil },
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, call,
		`{"jsonrpc":"2.0","id":8,"method":"other"}`)
	if len(out) != 4 || got.Name != "approve" || string(got.Args) != `{"a":1}` || out[3]["error"] == nil {
		t.Fatalf("%v %+v", out, got)
	}
	if n := len(out[1]["result"].(map[string]any)["tools"].([]any)); n != 3 {
		t.Fatalf("%d tools", n)
	}
	if ServeMCP(strings.NewReader("not json\n"), io.Discard, nil) == nil {
		t.Error("a broken message was skipped")
	}
}

// socketDir is short, because macOS limits how long a socket's path can be.
func socketDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("/tmp", "fo")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func TestTheSocketIsPrivate(t *testing.T) {
	base := socketDir(t)
	l, path, err := Listen(filepath.Join(base, "run"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatal(st, err)
	}
	if _, _, err := Listen(filepath.Join(base, "run")); err == nil {
		t.Error("a second socket replaced the first")
	}
	open := filepath.Join(base, "open")
	if err := os.Mkdir(open, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(base, "run"), filepath.Join(base, "link")); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"open", "link"} {
		if _, _, err := Listen(filepath.Join(base, d)); err == nil {
			t.Errorf("listened in %s", d)
		}
	}
}

func TestCallsCrossTheSocketAndHangingUpCancels(t *testing.T) {
	l, path, err := Listen(filepath.Join(socketDir(t), "run"))
	if err != nil {
		t.Fatal(err)
	}
	cancelled := make(chan struct{})
	go Serve(context.Background(), l, func(ctx context.Context, c Call) Reply {
		if c.Name == "wait" {
			<-ctx.Done()
			close(cancelled)
			return Reply{Text: "too late"}
		}
		return Reply{Text: c.Name + string(c.Args)}
	})
	if r, err := Dial(path, 5*time.Second)(Call{"hi", json.RawMessage(`{"a":1}`)}); err != nil || r.Text != `hi{"a":1}` {
		t.Fatal(r, err)
	}
	if r, err := Dial(path, 100*time.Millisecond)(Call{"wait", json.RawMessage(`{}`)}); err == nil {
		t.Fatalf("a call that took too long gave %+v", r)
	}
	select {
	case <-cancelled:
	case <-time.After(5 * time.Second):
		t.Fatal("hanging up didn't cancel the call")
	}
	conn, err := net.Dial("unix", path) // a broken call doesn't stop the next one
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprint(conn, "junk\n")
	conn.Close()
	if _, err := Dial(path, 5*time.Second)(Call{"hi", json.RawMessage(`{}`)}); err != nil {
		t.Fatal(err)
	}
	l.Close()
	if _, err := Dial(path, time.Second)(Call{"hi", json.RawMessage(`{}`)}); err == nil {
		t.Fatal("answered after closing")
	}
}

func relay(t *testing.T, code int, reply string) (*Client, *map[string]any, *http.Header) {
	t.Helper()
	body, head := map[string]any{}, http.Header{}
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		head = r.Header.Clone()
		body = map[string]any{"path": r.URL.Path}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if code == http.StatusFound {
			w.Header().Set("Location", "/elsewhere")
		}
		w.WriteHeader(code)
		io.WriteString(w, reply)
	}))
	t.Cleanup(s.Close)
	c, err := newClient(s.URL+"/", "the-key", s.Client())
	if err != nil {
		t.Fatal(err)
	}
	return c, &body, &head
}

func TestTheRelayIsAskedWithTheKeyAndExactText(t *testing.T) {
	c, body, head := relay(t, 200, `{"status":"pending"}`)
	text := "<&> ‮ é \U0001f600"
	if s, err := (Run{c, "r1"}).Ask(context.Background(), "q", "action", text, "d"); err != nil || s != "pending" {
		t.Fatal(s, err)
	}
	b := *body
	if head.Get(term.AgentKeyHeader) != "the-key" || b["path"] != "/api/agent/offload" || b["op"] != "request" ||
		b["text"] != text || b["run"] != "r1" || len(b["boot"].(string)) != 32 {
		t.Fatalf("%v %v", b, head)
	}
	other, _, _ := relay(t, 200, `{}`)
	if other.boot == c.boot {
		t.Error("two starts share a boot id")
	}
}

func TestIdentifyWorksOnlyWhileTheRunIsGoing(t *testing.T) {
	for state, ok := range map[string]bool{"waiting": true, "looking": true, "checking": true, "failed": false, "cancelled": false, "": false} {
		c, body, _ := relay(t, 200, `{"state":"`+state+`"}`)
		err := (Run{c, "r1"}).Identify(context.Background(), "the-host-key", "me")
		if (err == nil) != ok || (*body)["op"] != "identify" || (*body)["key"] != "the-host-key" || (*body)["login"] != "me" || (*body)["run"] != "r1" {
			t.Errorf("%q: %v %v", state, err, *body)
		}
	}
	c, _, _ := relay(t, 200, `{"machine":"m","task":{"run":"r","follower_host":{"key":"k","login":"me"}}}`)
	if _, task, err := c.Task(context.Background()); err != nil || task.FollowerHost == nil || task.FollowerHost.Key != "k" || task.FollowerHost.Login != "me" {
		t.Error(task, err)
	}
}

func TestOnlyAClearAnswerFromTheRelayCounts(t *testing.T) {
	for _, c := range []struct {
		code  int
		reply string
	}{{302, `{"status":"approved"}`}, {401, `{"status":"approved"}`}, {500, `{"status":"approved"}`}, {201, `{"status":"approved"}`},
		{200, ``}, {200, `{}`}, {200, `[]`}, {200, `<html>`}, {200, `{"status":1}`}, {200, `{"status":"approved"}` + strings.Repeat(" ", maxReply)}} {
		client, body, _ := relay(t, c.code, c.reply)
		if s, err := (Run{client, "r"}).Take(context.Background(), "q", "d"); err == nil {
			t.Errorf("%d %.30q gave %q", c.code, c.reply, s)
		}
		if (*body)["path"] != "/api/agent/offload" {
			t.Errorf("%d: the key went to %v", c.code, (*body)["path"])
		}
	}
	for _, reply := range []string{`{}`, `{"machine":""}`, `{"machine":"m","task":{}}`, `{"machine":"m","task":1}`} {
		client, _, _ := relay(t, 200, reply)
		if _, task, err := client.Task(context.Background()); err == nil {
			t.Errorf("%s gave %+v", reply, task)
		}
	}
	client, _, _ := relay(t, 200, `{"machine":"m","task":null}`)
	if m, task, err := client.Task(context.Background()); err != nil || m != "m" || task != nil {
		t.Error(m, task, err)
	}
}

func TestTheRelayMustBeHTTPS(t *testing.T) {
	for _, c := range [][2]string{{"http://relay", "k"}, {"relay", "k"}, {"", "k"}, {"https://relay", ""}} {
		if _, err := NewClient(c[0], c[1]); err == nil {
			t.Errorf("%q was accepted", c)
		}
	}
	c, err := NewClient("https://127.0.0.1:1", "secret-key")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := c.Task(context.Background()); err == nil || strings.Contains(err.Error(), "secret-key") {
		t.Error(err)
	}
}

func TestAFailedRunKeepsClaudesOwnWords(t *testing.T) {
	out, err := Follow(strings.NewReader(initLine+"\n"+`{"type":"result","subtype":"success","is_error":true,"result":"Not logged in\n· Please run /login"}`), fine)
	if err != nil || out.OK || out.Said != "Not logged in · Please run /login" {
		t.Fatalf("%+v %v", out, err)
	}
	if got := stoppedEarly(out).Error(); got != "Claude Code isn't signed in on this Mac (Not logged in · Please run /login). Run claude there, sign in with /login, then start again, or start again with another account or without Claude's review" {
		t.Fatal(got)
	}
	out, _ = Follow(strings.NewReader(initLine+"\n"+`{"type":"result","subtype":"success","is_error":false,"result":"all fine"}`), fine)
	if !out.OK || out.Said != "" {
		t.Fatalf("%+v", out)
	}
	if got := stoppedEarly(Outcome{Why: "error_max_budget_usd"}).Error(); got != "Claude stopped early (error_max_budget_usd). You can start again with another Claude account, or without Claude's review" {
		t.Fatal(got)
	}
	if got := stoppedEarly(Outcome{Why: "success", Said: "API Error: 529 overloaded"}).Error(); got != "Claude stopped early: API Error: 529 overloaded. You can start again with another Claude account, or without Claude's review" {
		t.Fatal(got)
	}
	if got := oneLine(strings.Repeat("é", 400), 301); len(got) > 304 || !strings.HasSuffix(got, "…") || !utf8.ValidString(got) {
		t.Fatal(len(got), got[len(got)-8:])
	}
}
