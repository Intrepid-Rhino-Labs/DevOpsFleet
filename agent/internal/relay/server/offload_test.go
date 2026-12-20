//go:build darwin

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/machines"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/offloadrules"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/store"
	"golang.org/x/crypto/ssh"
)

// The offload API, as test_offload_api.py pinned it for fleet-api.py.

const (
	offHost   = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHH"
	offRID    = "aaaaaaaaaaaaaaaa"
	offAccess = "bbbbbbbbbbbbbbbb"
)

var offBoot = map[string]string{"lead": strings.Repeat("1", 32), "follow": strings.Repeat("2", 32), "other": strings.Repeat("3", 32), "boxes": strings.Repeat("4", 32)}

var offAction = map[string]any{"tool": "Bash", "input": map[string]any{"command": "ls"}, "cwd": "/Users/me", "reason": "look"}

type offWorld struct {
	t      *testing.T
	rl     *relay
	owner  *browser
	keys   map[string]string // agent keys
	pubs   map[string]string // tunnel keys
	pid    string
	run    string
	leader ssh.Signer // the pair key the leader asks relay access for
}

// newOffWorld seeds the registry with lead, follow, other (native) and boxes (containers). seed false leaves
// the registry to the caller (real Macs joining).
func newOffWorld(t *testing.T, seed bool) *offWorld {
	w := &offWorld{t: t, rl: newRelay(t), keys: map[string]string{}, pubs: map[string]string{}}
	w.owner = w.rl.owner()
	w.leader = newSigner(t)
	if !seed {
		return w
	}
	var reg []*machines.Machine
	for i, id := range []string{"lead", "follow", "other", "boxes"} {
		pub := bare(newSigner(t).PublicKey())
		w.keys[id], w.pubs[id] = fmt.Sprintf("%064x", i+1), pub
		mode := machines.ModeNative
		if id == "boxes" {
			mode = machines.ModeContainer
		}
		reg = append(reg, &machines.Machine{ID: id, Label: id, Index: i, Pubkey: pub, Status: "active", AgentKey: w.keys[id], Mode: mode, ApprovedBy: "Owner"})
	}
	if err := store.Save(w.rl.s.Dir.Path("machines.json"), reg, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := w.rl.s.AssignOwners(); err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *offWorld) call(method, path string, body any, hdr map[string]string) (int, map[string]any) {
	w.t.Helper()
	var r *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		r = bytes.NewReader(b)
	} else {
		r = bytes.NewReader(nil)
	}
	req, _ := http.NewRequest(method, w.rl.http.URL+path, r)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		w.t.Fatal(err)
	}
	defer res.Body.Close()
	var out map[string]any
	json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

func (w *offWorld) admin(action string, body map[string]any, code int) map[string]any {
	w.t.Helper()
	path := "/api/offload/pairs"
	if action != "" {
		path += "/" + w.pid + "/" + action
	}
	if body == nil {
		body = map[string]any{}
	}
	res, raw := w.owner.do("POST", path, body)
	var out map[string]any
	json.Unmarshal(raw, &out)
	if res.StatusCode != code {
		w.t.Fatalf("%s: %d %s, want %d", path, res.StatusCode, raw, code)
	}
	return out
}

func (w *offWorld) agent(mid, op string, code int, body map[string]any) map[string]any {
	w.t.Helper()
	all := map[string]any{"op": op, "boot": offBoot[mid]}
	for k, v := range body {
		all[k] = v
	}
	got, out := w.call("POST", "/api/agent/offload", all, map[string]string{agentKeyHeader: w.keys[mid]})
	if got != code {
		w.t.Fatalf("%s %s: %d %v, want %d", mid, op, got, out, code)
	}
	return out
}

func (w *offWorld) create() map[string]any {
	r := w.admin("", map[string]any{"leader": "lead", "follower": "follow", "folders": []string{"projects"}, "docker": false}, 200)
	w.pid, w.run = r["id"].(string), r["run"].(map[string]any)["id"].(string)
	return r
}

func (w *offWorld) identify(mid string, code int, host string) map[string]any {
	return w.agent(mid, "identify", code, map[string]any{"run": w.run, "key": host, "login": "me"})
}

func (w *offWorld) toSettingUp() {
	w.t.Helper()
	w.create()
	for _, m := range []string{"lead", "follow"} {
		w.agent(m, "task", 200, nil)
	}
	w.identify("follow", 200, offHost)
	text := `{"steps": [{"step": "install_entry", "input": {"path": "~/offload/entry.py"}, "why": "w"}], "claude_says": "fine"}`
	for _, m := range []string{"lead", "follow"} {
		w.agent(m, "plan", 200, map[string]any{"run": w.run, "text": text, "digest": offloadrules.Digest("plan", w.run, m, "", text)})
	}
	var r map[string]any
	for _, m := range []string{"lead", "follow"} {
		r = w.admin("plan", map[string]any{"run": w.run, "machine": m, "approve": true, "digest": offloadrules.Digest("plan", w.run, m, "", text)}, 200)
	}
	if r["run"].(map[string]any)["state"] != "setting-up" {
		w.t.Fatalf("run %v", r["run"])
	}
}

func (w *offWorld) ask(kind, rid string, value any, mid string, code int) string {
	w.t.Helper()
	b, _ := json.Marshal(value)
	d := offloadrules.Digest(kind, w.run, mid, rid, string(b))
	w.agent(mid, "request", code, map[string]any{"run": w.run, "request": rid, "kind": kind, "text": string(b), "digest": d})
	return d
}

func (w *offWorld) followerPort() int {
	m, _ := w.rl.s.Registry.Get("follow")
	return m.Ports().SSH
}

func (w *offWorld) askAccess() string {
	return w.ask("relay-access", offAccess, map[string]any{"key": bare(w.leader.PublicKey()), "port": w.followerPort()}, "lead", 200)
}

func (w *offWorld) decide(rid, d string, approve bool, code int) map[string]any {
	return w.admin("decide", map[string]any{"run": w.run, "request": rid, "digest": d, "approve": approve}, code)
}

func (w *offWorld) take(rid, d, mid string, code int) any {
	return w.agent(mid, "take", code, map[string]any{"run": w.run, "request": rid, "digest": d})["status"]
}

func (w *offWorld) opens() []offloadrules.Open { return w.rl.s.opens() }

func (w *offWorld) saved() string {
	b, _ := os.ReadFile(w.rl.s.Dir.Path("offload.json"))
	return string(b)
}

func TestOffloadAdminRoutesNeedSignInAdminAndTheHeader(t *testing.T) {
	w := newOffWorld(t, true)
	w.create()
	member := w.rl.member(w.owner)
	body := map[string]any{"leader": "lead", "follower": "other", "folders": []string{"x"}, "docker": false}
	paths := []string{"/api/offload/pairs"}
	for _, a := range []string{"cancel", "retry", "remove", "plan", "decide", "update", "forwarding", "primary", "auto-update", "delete"} {
		paths = append(paths, "/api/offload/pairs/"+w.pid+"/"+a)
	}
	for _, p := range paths {
		before := w.saved()
		if code, _ := w.call("POST", p, body, map[string]string{"X-Fleet-Request": "1"}); code != 401 {
			t.Fatalf("%s signed out: %d", p, code)
		}
		if code, _ := w.call("POST", p, body, map[string]string{agentKeyHeader: w.keys["lead"], "X-Fleet-Request": "1"}); code != 401 {
			t.Fatalf("%s with an agent key: %d", p, code)
		}
		want := 404 // a pair whose Macs aren't theirs isn't there for them
		if p == "/api/offload/pairs" {
			want = 403
		}
		if res, _ := member.do("POST", p, body); res.StatusCode != want {
			t.Fatalf("%s as a member: %d", p, res.StatusCode)
		}
		if res, _ := w.owner.do("POST", p, body, "X-Fleet-Request", ""); res.StatusCode != 403 {
			t.Fatalf("%s without the header: %d", p, res.StatusCode)
		}
		if w.saved() != before {
			t.Fatalf("%s changed the links", p)
		}
	}
	for _, p := range []string{"/api/offload", "/api/offload/audit"} {
		if code, _ := w.call("GET", p, nil, map[string]string{agentKeyHeader: w.keys["lead"]}); code != 401 {
			t.Fatalf("%s with an agent key: %d", p, code)
		}
		want := 200 // with no pairs in it
		if strings.HasSuffix(p, "audit") {
			want = 403
		}
		if res, body := member.do("GET", p, nil); res.StatusCode != want || strings.Contains(string(body), w.pid) {
			t.Fatalf("%s as a member: %d %s", p, res.StatusCode, body)
		}
	}
}

func TestTheFollowersHostKeyReachesThePairAndAChangeEndsAccess(t *testing.T) {
	w := newOffWorld(t, true)
	w.create()
	for _, m := range []string{"lead", "follow"} {
		if s := w.agent(m, "task", 200, nil)["task"].(map[string]any)["state"]; s != "waiting" {
			t.Fatal(s)
		}
	}
	w.identify("lead", 403, offHost)
	w.identify("other", 404, offHost)
	w.identify("follow", 400, "nope")
	if s := w.identify("follow", 200, offHost)["state"]; s != "looking" {
		t.Fatal(s)
	}
	for _, m := range []string{"lead", "follow"} {
		h := w.agent(m, "task", 200, nil)["task"].(map[string]any)["follower_host"].(map[string]any)
		if h["key"] != offHost || h["login"] != "me" {
			t.Fatal(h)
		}
	}
	if task := w.agent("other", "task", 200, nil)["task"]; task != nil {
		t.Fatal(task)
	}

	w2 := newOffWorld(t, true)
	w2.toSettingUp()
	d := w2.askAccess()
	w2.decide(offAccess, d, true, 200)
	if s := w2.take(offAccess, d, "lead", 200); s != "approved" {
		t.Fatal(s)
	}
	if len(w2.opens()) != 1 {
		t.Fatal("access isn't open")
	}
	if s := w2.identify("follow", 200, bare(w2.leader.PublicKey()))["state"]; s != "failed" {
		t.Fatal(s)
	}
	if len(w2.opens()) != 0 {
		t.Fatal("access stayed open after the follower's host key changed")
	}
	var st offloadrules.State
	json.Unmarshal([]byte(w2.saved()), &st)
	if st.AppliedGen != st.KeysGen || st.KeysGen == 0 {
		t.Fatalf("gens %d %d", st.KeysGen, st.AppliedGen)
	}
}

func TestOffloadAgentsNeedTheirOwnKey(t *testing.T) {
	w := newOffWorld(t, true)
	w.create()
	for _, key := range []string{"", "x", w.keys["lead"][:63], w.keys["lead"] + "x"} {
		if code, _ := w.call("POST", "/api/agent/offload", map[string]any{"op": "task", "boot": offBoot["lead"]}, map[string]string{agentKeyHeader: key}); code != 401 {
			t.Fatalf("key %q: %d", key, code)
		}
	}
	if res, _ := w.owner.do("POST", "/api/agent/offload", map[string]any{"op": "task", "boot": offBoot["lead"]}); res.StatusCode != 401 {
		t.Fatal("a signed-in person used the agent route")
	}
	w.agent("boxes", "task", 403, nil)
	if w.agent("other", "task", 200, nil)["task"] != nil {
		t.Fatal("another Mac got a task")
	}
	if r := w.agent("lead", "task", 200, nil)["task"].(map[string]any)["role"]; r != "leader" {
		t.Fatal(r)
	}
}

func TestOneMacCannotReachAnothersRequestsOrRun(t *testing.T) {
	w := newOffWorld(t, true)
	w.toSettingUp()
	d := w.ask("action", offRID, offAction, "lead", 200)
	w.decide(offRID, d, true, 200)
	for _, m := range []string{"follow", "other"} {
		w.take(offRID, d, m, 404)
	}
	w.agent("other", "report", 404, map[string]any{"run": w.run, "what": "failed", "text": ""})
	if a, b := w.take(offRID, d, "lead", 200), w.take(offRID, d, "lead", 200); a != "approved" || b != "used" {
		t.Fatal(a, b)
	}
}

func TestARemovedMacsKeyStopsWorkingAndItsPairEnds(t *testing.T) {
	w := newOffWorld(t, true)
	w.toSettingUp()
	d := w.askAccess()
	w.decide(offAccess, d, true, 200)
	if res, body := w.owner.do("POST", "/api/machines/follow/revoke", map[string]any{}); res.StatusCode != 200 {
		t.Fatalf("revoke %d %s", res.StatusCode, body)
	}
	w.agent("follow", "task", 401, nil)
	_, raw := w.owner.do("GET", "/api/offload", nil)
	var v struct{ Pairs []map[string]any }
	json.Unmarshal(raw, &v)
	if v.Pairs[0]["connected"] != false || v.Pairs[0]["run"].(map[string]any)["state"] != "failed" {
		t.Fatalf("%s", raw)
	}
	w.take(offAccess, d, "lead", 409)
}

func TestDamagedOffloadStateStopsEverythingAndIsNeverReplaced(t *testing.T) {
	w := newOffWorld(t, true)
	w.create()
	path := w.rl.s.Dir.Path("offload.json")
	for _, bad := range []string{"", "{", "[]", "{}", `{"version": 2, "pairs": {}, "keys_gen": 0, "applied_gen": 0}`,
		`{"version": 1, "pairs": []}`, `{"version": 1, "pairs": {}}`} {
		os.WriteFile(path, []byte(bad), 0o600)
		w.admin("", map[string]any{"leader": "lead", "follower": "follow", "folders": []string{"x"}, "docker": false}, 503)
		w.agent("lead", "task", 503, nil)
		if res, _ := w.owner.do("GET", "/api/offload", nil); res.StatusCode != 503 {
			t.Fatalf("%q: list %d", bad, res.StatusCode)
		}
		if got, _ := os.ReadFile(path); string(got) != bad {
			t.Fatalf("%q was replaced with %q", bad, got)
		}
		if w.opens() != nil {
			t.Fatal("damaged state opened access")
		}
	}
	// A Mac can still be removed.
	if res, body := w.owner.do("POST", "/api/machines/follow/revoke", map[string]any{}); res.StatusCode != 200 {
		t.Fatalf("revoke with damaged offload state: %d %s", res.StatusCode, body)
	}
}

func TestOffloadCallsAreLimitedForEachMac(t *testing.T) {
	w := newOffWorld(t, true)
	for range offloadPerMinute {
		w.agent("lead", "task", 200, nil)
	}
	w.agent("lead", "task", 429, nil)
	w.agent("follow", "task", 200, nil)
}

func TestOddOffloadRequestsAreRefused(t *testing.T) {
	w := newOffWorld(t, true)
	w.toSettingUp()
	for _, body := range []map[string]any{{"op": "shell"}, {"op": nil}, {"op": []string{"task"}}, {"op": "task", "boot": nil}, {"op": "task", "boot": map[string]any{}}} {
		all := map[string]any{}
		for k, v := range body {
			all[k] = v
		}
		if code, out := w.call("POST", "/api/agent/offload", all, map[string]string{agentKeyHeader: w.keys["lead"]}); code != 400 {
			t.Fatalf("%v: %d %v", body, code, out)
		}
	}
	for _, run := range []any{nil, []any{}, map[string]any{}, 1, "x"} {
		w.agent("lead", "take", 404, map[string]any{"run": run, "request": offRID, "digest": strings.Repeat("0", 64)})
		w.agent("lead", "report", 404, map[string]any{"run": run, "what": "note", "text": "x"})
	}
	for _, rid := range []any{nil, []any{}, map[string]any{}, 1} {
		w.agent("lead", "take", 404, map[string]any{"run": w.run, "request": rid, "digest": strings.Repeat("0", 64)})
		w.admin("decide", map[string]any{"run": w.run, "request": rid, "digest": strings.Repeat("0", 64), "approve": true}, 409)
	}
	for _, m := range []any{nil, []any{}, map[string]any{}, "other"} {
		w.admin("plan", map[string]any{"run": w.run, "machine": m, "digest": strings.Repeat("0", 64), "approve": true}, 409)
	}
	for _, m := range []any{nil, []any{}, map[string]any{}, "nope"} {
		w.admin("", map[string]any{"leader": m, "follower": "other", "folders": []string{"x"}, "docker": false}, 404)
	}
	w.agent("lead", "report", 409, map[string]any{"run": w.run, "what": []string{"x"}, "text": "x"})
}

func TestNothingChangesIfTheAuditLogCannotBeWritten(t *testing.T) {
	w := newOffWorld(t, true)
	w.toSettingUp()
	d := w.askAccess()
	before := w.saved()
	// This month's audit file can't be opened: a folder is in its place.
	audit := w.rl.s.Dir.Path(time.Now().UTC().Format("offload-audit-2006-01.jsonl"))
	os.Rename(audit, audit+".kept")
	os.Mkdir(audit, 0o700)
	w.decide(offAccess, d, true, 503)
	if w.saved() != before {
		t.Fatal("the state changed though the audit log couldn't be written")
	}
	os.Remove(audit)
	os.Rename(audit+".kept", audit)
	if s := w.take(offAccess, d, "lead", 200); s != "pending" {
		t.Fatal(s)
	}
}

func TestTheAuditLogHasTheExactTextAndWhoDecided(t *testing.T) {
	w := newOffWorld(t, true)
	w.toSettingUp()
	d := w.ask("action", offRID, offAction, "lead", 200)
	w.decide(offRID, d, true, 200)
	w.take(offRID, d, "lead", 200)
	_, raw := w.owner.do("GET", "/api/offload/audit", nil)
	var v struct{ Entries []map[string]any }
	json.Unmarshal(raw, &v)
	if v.Entries[0]["what"] != "used" || v.Entries[1]["what"] != "approved" || v.Entries[2]["what"] != "asked" {
		t.Fatalf("%s", raw)
	}
	want, _ := json.Marshal(offAction)
	if v.Entries[1]["by"] != "Owner" || v.Entries[2]["digest"] != d || v.Entries[2]["text"] != string(want) {
		t.Fatalf("%v %v", v.Entries[1], v.Entries[2])
	}
	entries, _ := os.ReadDir(string(w.rl.s.Dir))
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "offload") {
			if info, _ := e.Info(); info.Mode().Perm() != 0o600 {
				t.Fatalf("%s mode %v", e.Name(), info.Mode())
			}
		}
	}
}

func TestTheAuditLogIsOnlyAddedToAndOldFilesAreDeleted(t *testing.T) {
	o := &Offload{Dir: store.Dir(t.TempDir())}
	now := time.Now()
	o.writeAudit([]map[string]any{{"n": 1}}, now)
	path := o.Dir.Path(now.UTC().Format("offload-audit-2006-01.jsonl"))
	f, _ := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString(`{"cut off`)
	f.Close()
	old := o.Dir.Path("offload-audit-2020-01.jsonl")
	os.WriteFile(old, []byte(`{"n": 0}`+"\n"), 0o600)
	if got := fmt.Sprint(o.readAudit()); got != "[map[n:1] map[n:0]]" {
		t.Fatal(got)
	}
	os.Chtimes(old, time.Unix(1, 0), time.Unix(1, 0))
	o.writeAudit([]map[string]any{{"n": 2}}, now)
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatal("an old audit file stayed")
	}
	if got := fmt.Sprint(o.readAudit()); got != "[map[n:2] map[n:1]]" {
		t.Fatalf("%s: the new entry was joined onto the cut-off line", got)
	}
}

func TestDecidedRequestsDoNotSendTheirTextToTheDashboard(t *testing.T) {
	w := newOffWorld(t, true)
	w.toSettingUp()
	d := w.ask("action", offRID, offAction, "lead", 200)
	view := func() map[string]any {
		_, raw := w.owner.do("GET", "/api/offload", nil)
		var v struct{ Pairs []map[string]any }
		json.Unmarshal(raw, &v)
		return v.Pairs[0]["run"].(map[string]any)["requests"].([]any)[0].(map[string]any)
	}
	if view()["text"] == nil {
		t.Fatal("a pending request's text isn't shown")
	}
	w.decide(offRID, d, false, 200)
	if r := view(); r["text"] != nil || r["status"] != "denied" {
		t.Fatal(r)
	}
}

func TestTwoAdminsAtOnceMakeOneDecisionAndTwoTakesTakeItOnce(t *testing.T) {
	w := newOffWorld(t, true)
	w.toSettingUp()
	d := w.ask("action", offRID, offAction, "lead", 200)
	var mu sync.Mutex
	var codes []int
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, _ := w.owner.do("POST", "/api/offload/pairs/"+w.pid+"/decide", map[string]any{"run": w.run, "request": offRID, "digest": d, "approve": i%2 == 0})
			mu.Lock()
			codes = append(codes, res.StatusCode)
			mu.Unlock()
		}()
	}
	wg.Wait()
	sort.Ints(codes)
	if fmt.Sprint(codes) != "[200 409 409 409 409 409 409 409]" {
		t.Fatal(codes)
	}

	d2 := w.ask("action", "cccccccccccccccc", offAction, "lead", 200)
	w.decide("cccccccccccccccc", d2, true, 200)
	var got []string
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, out := w.call("POST", "/api/agent/offload", map[string]any{"op": "take", "boot": offBoot["lead"], "run": w.run, "request": "cccccccccccccccc", "digest": d2},
				map[string]string{agentKeyHeader: w.keys["lead"]})
			mu.Lock()
			got = append(got, fmt.Sprint(out["status"]))
			mu.Unlock()
		}()
	}
	wg.Wait()
	sort.Strings(got)
	if fmt.Sprint(got) != "[approved used used used used used used used]" {
		t.Fatal(got)
	}
}

func TestAFailedRunClosesItsAccess(t *testing.T) {
	w := newOffWorld(t, true)
	w.toSettingUp()
	w.decide(offAccess, w.askAccess(), true, 200)
	if len(w.opens()) != 1 {
		t.Fatal("not open")
	}
	w.agent("follow", "report", 200, map[string]any{"run": w.run, "what": "failed", "text": "no space"})
	if len(w.opens()) != 0 {
		t.Fatal("a failed run's access stayed open")
	}
}

func TestTheSwitchTheLeadersAskAndTheView(t *testing.T) {
	w := newOffWorld(t, true)
	w.create()
	if a := w.admin("forwarding", map[string]any{"on": true, "only": []int{54329}}, 200)["allow_forwards"]; fmt.Sprint(a) != "map[on:true only:[54329]]" {
		t.Fatal(a)
	}
	w.admin("forwarding", map[string]any{"on": "yes"}, 400)
	if s := w.agent("lead", "ask-forward", 200, map[string]any{"follower": "follow", "port": 54329})["state"]; s != "refused" {
		t.Fatal(s)
	}
	w.agent("follow", "ask-forward", 404, map[string]any{"follower": "lead", "port": 54329})
	if s := w.agent("lead", "forward-status", 200, map[string]any{"follower": "follow", "port": 54329})["state"]; s != "none" {
		t.Fatal(s)
	}
	w.agent("lead", "ask-forward", 400, map[string]any{"follower": "follow", "port": "54329"})
	_, raw := w.owner.do("GET", "/api/offload", nil)
	if !strings.Contains(string(raw), `"allow_forwards":{"on":true,"only":[54329]}`) || !strings.Contains(string(raw), `"forward_origins":{}`) || !strings.Contains(string(raw), `"asked":`) {
		t.Fatalf("%s", raw)
	}
}

// The offload login, through real tunnels: the leader's approved key opens its follower's SSH port and nothing
// else, and only while the pair may connect; removing the pair closes the login at once.
func TestTheOffloadLoginOpensOnlyTheFollowersSSHWhileThePairMayConnect(t *testing.T) {
	w := newOffWorld(t, false)
	for _, id := range []string{"lead", "follow"} {
		m := w.rl.join(w.owner, id)
		w.keys[id] = m.cfg.AgentKey
	}
	login := func() (*ssh.Client, error) {
		return ssh.Dial("tcp", w.rl.sshAddr, &ssh.ClientConfig{User: "offload", Auth: []ssh.AuthMethod{ssh.PublicKeys(w.leader)},
			HostKeyCallback: ssh.FixedHostKey(w.rl.host.PublicKey()), Timeout: 5 * time.Second})
	}
	w.toSettingUp()
	d := w.askAccess()
	if _, err := login(); err == nil {
		t.Fatal("logged in before access was approved")
	}
	w.decide(offAccess, d, true, 200)
	if s := w.take(offAccess, d, "lead", 200); s != "approved" {
		t.Fatal(s)
	}
	client, err := login()
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	c, err := client.Dial("tcp", fmt.Sprintf("localhost:%d", w.followerPort()))
	if err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 11)
	if _, err := c.Read(buf); err != nil || string(buf) != "SSH-2.0-mac" {
		t.Fatalf("follower said %q %v", buf, err)
	}
	lead, _ := w.rl.s.Registry.Get("lead")
	for _, p := range []int{lead.Ports().SSH, lead.Ports().VNC, lead.Ports().Web} {
		if _, err := client.Dial("tcp", fmt.Sprintf("localhost:%d", p)); err == nil {
			t.Fatalf("the offload login opened port %d", p)
		}
	}
	w.admin("remove", nil, 200)
	done := make(chan error, 1)
	go func() { done <- client.Wait() }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the offload login outlived its link")
	}
	if _, err := login(); err == nil {
		t.Fatal("logged in after the link was removed")
	}
}

func TestOffloadJobsAreCheckedAndASecretIsHidden(t *testing.T) {
	w := newOffWorld(t, true)
	run := map[string]any{"id": "aaaaaaaaaaaa", "repo": "projects/app", "command": "npm test", "agent": false, "started": 100.0, "timeout": 1800.0}
	done := map[string]any{"id": "bbbbbbbbbbbb", "repo": "projects/app", "command": "npm test", "agent": false, "started": 100.0,
		"timeout": 1800.0, "state": "failed", "exit": 1.0, "ended": 160.0, "note": "2 tests failed"}
	odd := map[string]any{"id": "cccccccccccc", "command": "x", "state": "exploded", "exit": "1", "note": "token ghp_" + strings.Repeat("a", 36)}
	recent := []any{done, odd, map[string]any{"id": "nope"}}
	for range 250 {
		recent = append(recent, done)
	}
	var reply map[string]any
	w.rl.s.JobsOf = func(*machines.Machine) map[string]any { return reply }
	reply = map[string]any{"running": []any{run}, "recent": recent}
	res, raw := w.owner.do("GET", "/api/machines/lead/jobs", nil)
	var got struct {
		Available bool
		Running   []map[string]any
		Recent    []map[string]any
	}
	json.Unmarshal(raw, &got)
	if res.StatusCode != 200 || !got.Available || len(got.Running) != 1 || got.Recent[0]["note"] != "2 tests failed" || got.Recent[0]["exit"] != 1.0 {
		t.Fatalf("%s", raw)
	}
	if o := got.Recent[1]; o["state"] != "unknown" || o["exit"] != nil || o["note"] != hidden {
		t.Fatal(o)
	}
	if len(got.Recent) != 199 { // the first 200 sent, less one that isn't a job
		t.Fatal(len(got.Recent))
	}
	for _, offline := range []map[string]any{nil, {"running": "x"}, {"recent": []any{}}} {
		reply = offline
		if _, raw := w.owner.do("GET", "/api/machines/lead/jobs", nil); string(raw) != `{"available":false,"recent":[],"running":[]}` {
			t.Fatalf("%v: %s", offline, raw)
		}
	}
	if res, _ := w.owner.do("GET", "/api/machines/nope/jobs", nil); res.StatusCode != 404 {
		t.Fatal(res.StatusCode)
	}
	secret := map[string]any{"id": "dddddddddddd", "command": "curl -H 'x: ghp_" + strings.Repeat("a", 36) + "'"}
	jobs := offloadJobs(map[string]any{"offload_jobs": []any{secret, "junk", run}}, "offload_jobs", offloadJobsMax)
	if len(jobs) != 2 || jobs[0]["command"] != hidden {
		t.Fatal(jobs)
	}
}

func TestTheRelayUpdatesByItselfOnlyWhenBothMacsSayWhatTheirOffloadIs(t *testing.T) {
	mac := func(version string, stale, other any) map[string]any {
		m := map[string]any{"version": version, "offload_stale": stale}
		if other != nil {
			m["offload_other"] = other
		}
		return m
	}
	for _, c := range []struct {
		what             string
		leader, follower map[string]any
		want             string
	}{
		{"the leader's is from an earlier Fleet", mac("0.2.31", true, false), mac("0.2.30", false, false), "0.2.31/0.2.30"},
		{"the follower's entry is", mac("0.2.31", false, false), mac("0.2.31", true, false), "0.2.31/0.2.31"},
		{"the leader's isn't Fleet's, and the follower's entry is old", mac("0.2.31", false, true), mac("0.2.31", true, false), "0.2.31/0.2.31"},
		{"neither is", mac("0.2.31", false, false), mac("0.2.31", false, false), ""},
		{"the leader's isn't Fleet's", mac("0.2.31", false, true), mac("0.2.31", false, false), ""},
		{"a Fleet too old to say", mac("0.2.30", true, nil), mac("0.2.31", false, false), ""},
		{"a Mac that's offline", mac("0.2.31", true, false), nil, ""},
		{"a version that isn't one", mac("<script>", true, false), mac("0.2.31", false, false), ""},
		{"stale said some other way", mac("0.2.31", "yes", false), mac("0.2.31", false, false), ""},
	} {
		if got := autoVersions(c.leader, c.follower); got != c.want {
			t.Fatalf("%s: %q, want %q", c.what, got, c.want)
		}
	}
}

func TestASecondLeaderNeedsEveryMacToSayItCanShare(t *testing.T) {
	w := newOffWorld(t, true)
	old := map[string]bool{"follow": true}
	w.rl.s.StatusOf = func(_ context.Context, m *machines.Machine) map[string]any {
		if m.ID == "lead" {
			return nil // offline
		}
		return map[string]any{"offload_shared": !old[m.ID]}
	}
	if w.create()["shared"] != false { // a first leader needs nothing
		t.Fatal("the first leader isn't primary")
	}
	w.admin("cancel", nil, 200)
	second := map[string]any{"leader": "other", "follower": "follow", "folders": []string{"projects"}, "docker": false}
	if e := w.admin("", second, 409)["error"]; !strings.Contains(fmt.Sprint(e), "follow must be online") {
		t.Fatal(e)
	}
	old["follow"] = false
	if e := w.admin("", second, 409)["error"]; !strings.Contains(fmt.Sprint(e), "lead must be online") {
		t.Fatal(e)
	}
	w.rl.s.StatusOf = func(context.Context, *machines.Machine) map[string]any { return map[string]any{"offload_shared": true} }
	r := w.admin("", second, 200)
	if r["shared"] != true {
		t.Fatal(r)
	}
	w.pid = r["id"].(string)
	w.admin("cancel", nil, 200)
	if e := w.admin("primary", nil, 409)["error"]; !strings.Contains(fmt.Sprint(e), "set up") {
		t.Fatal(e)
	}
}

func TestAJobSaysWhichLeaderSentIt(t *testing.T) {
	job := func(leader any) map[string]any { return map[string]any{"id": "0123456789ab", "leader": leader} }
	got := offloadJobs(map[string]any{"j": []any{job("lead"), job("a b"), job(1), job(nil)}}, "j", 9)
	if got[0]["leader"] != "lead" || len(got) != 4 {
		t.Fatal(got)
	}
	for _, j := range got[1:] {
		if _, there := j["leader"]; there {
			t.Fatal(j)
		}
	}
}

func TestSettingUpWithoutAReviewNeedsALeaderThatKnowsIt(t *testing.T) {
	w := newOffWorld(t, true)
	knows := false
	w.rl.s.StatusOf = func(context.Context, *machines.Machine) map[string]any {
		return map[string]any{"offload_no_review": knows}
	}
	link := map[string]any{"leader": "lead", "follower": "follow", "folders": []string{"projects"}, "docker": false, "review": "none"}
	if e := w.admin("", link, 409)["error"]; !strings.Contains(fmt.Sprint(e), "lead must be online with the newest Fleet") {
		t.Fatal(e)
	}
	knows = true
	r := w.admin("", link, 200) // the refused one left no link behind
	if r["run"].(map[string]any)["review"] != "none" {
		t.Fatal(r)
	}
	w.pid = r["id"].(string)
	w.admin("cancel", nil, 200)
	if r = w.admin("retry", nil, 200); r["run"].(map[string]any)["review"] != "" {
		t.Fatal(r)
	}
	w.admin("cancel", nil, 200)
	if r = w.admin("retry", map[string]any{"review": "none"}, 200); r["run"].(map[string]any)["review"] != "none" {
		t.Fatal(r)
	}
}

func TestOnlyTheOwnersSeeWhatAFollowerNeeds(t *testing.T) {
	st := offloadrules.Empty()
	p := &offloadrules.Pair{ID: "p", Leader: "lead", Follower: "follow",
		Run: &offloadrules.Run{ID: "r", Kind: "update", State: "ready", Needs: "xcode", Macs: map[string]*offloadrules.Mac{}}}
	for _, c := range []struct {
		rights pairRights
		want   string
	}{{pairRights{leads: true}, "xcode"}, {pairRights{follows: true}, "xcode"}, {pairRights{admin: true}, ""}} {
		if got := offloadView(st, p, c.rights)["run"].(map[string]any)["needs"]; got != c.want {
			t.Errorf("%+v sees %q, want %q", c.rights, got, c.want)
		}
	}
}

func TestOnlyItsOwnerSeesAndChoosesALeadersClaudeAccounts(t *testing.T) {
	w := newOffWorld(t, true)
	const work = "0123456789abcdef"
	var asked []string
	reply := map[string]any{"accounts": []any{
		map[string]any{"id": "", "email": "me@example.com", "plan": "max", "secret": "x"}, map[string]any{"id": work, "email": "work@example.com"},
		map[string]any{"id": "../x", "email": "bad@example.com"}, map[string]any{"email": "bad@example.com"}, "junk", map[string]any{"id": work, "email": ""}}}
	w.rl.s.AccountsOf = func(m *machines.Machine) map[string]any { asked = append(asked, m.ID); return reply }
	w.rl.s.StatusOf = func(context.Context, *machines.Machine) map[string]any { return nil }
	see := func(want string) {
		t.Helper()
		if res, raw := w.owner.do("GET", "/api/machines/lead/claude-accounts", nil); res.StatusCode != 200 || strings.TrimSpace(string(raw)) != want {
			t.Fatalf("%d %s", res.StatusCode, raw)
		}
	}
	see(`{"accounts":[{"id":"","email":"me@example.com","plan":"max"},{"id":"0123456789abcdef","email":"work@example.com","plan":""}],"available":true}`)
	member := w.rl.invited(w.owner, "admin", "Ada")
	if res, raw := member.do("GET", "/api/machines/lead/claude-accounts", nil); res.StatusCode != 403 || strings.Contains(string(raw), "example.com") {
		t.Fatalf("an admin who doesn't own it: %d %s", res.StatusCode, raw)
	}

	link := map[string]any{"leader": "lead", "follower": "follow", "folders": []string{"projects"}, "docker": false, "review": "ffffffffffffffff"}
	if e := w.admin("", link, 409)["error"]; !strings.Contains(fmt.Sprint(e), "doesn't have that Claude account") {
		t.Fatal(e)
	}
	link["review"], asked = work, nil
	r := w.admin("", link, 200)
	if r["run"].(map[string]any)["review"] != work || strings.Join(asked, " ") != "lead" {
		t.Fatal(r, asked)
	}
	w.pid, w.run = r["id"].(string), r["run"].(map[string]any)["id"].(string)
	w.admin("cancel", nil, 200)
	asked = nil
	if r = w.admin("retry", map[string]any{"review": work}, 200); r["run"].(map[string]any)["review"] != work || strings.Join(asked, " ") != "lead" {
		t.Fatal(r, asked)
	}
	w.admin("cancel", nil, 200)
	reply = nil // it's offline, or its Fleet is too old to say
	see(`{"accounts":[],"available":false}`)
	w.admin("retry", map[string]any{"review": work}, 409)
	// The follower's owner may start it again, and doesn't get to name or learn of the leader's accounts.
	ann := w.rl.invited(w.owner, "contributor", "Ann")
	if res, raw := w.owner.do("POST", "/api/machines/lead/owner", map[string]string{"to": ann.id()}); res.StatusCode != 200 {
		t.Fatalf("%d %s", res.StatusCode, raw)
	}
	asked = nil
	if e := w.admin("retry", map[string]any{"review": work}, 403)["error"]; !strings.Contains(fmt.Sprint(e), "only the leader's owner") || asked != nil {
		t.Fatal(e, asked)
	}
	for _, e := range w.rl.s.Offload.readAudit() {
		if b, _ := json.Marshal(e); strings.Contains(string(b), "example.com") {
			t.Fatalf("an email is in the audit log: %s", b)
		}
	}
}
