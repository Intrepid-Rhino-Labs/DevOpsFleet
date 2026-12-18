//go:build darwin

package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/store"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/update"
)

func (rl *relay) release(v string) {
	fs := rl.s.Static.(fstest.MapFS)
	if v == "" {
		delete(fs, "release.json")
		return
	}
	fs["release.json"] = &fstest.MapFile{Data: []byte(`{"version":"` + v + `","url":"https://relay/x.zip"}`)}
}

func TestUpdatesWithTheAgentsOwnClient(t *testing.T) {
	rl := newRelay(t)
	owner := rl.owner()
	m := rl.join(owner, "studio")
	rl.join(owner, "air")
	member := rl.member(owner)

	if res, _ := owner.do("POST", "/api/machines/studio/update", nil); res.StatusCode != 503 {
		t.Fatalf("no release = %d", res.StatusCode)
	}
	rl.release("latest")
	if res, _ := owner.do("POST", "/api/machines/studio/update", nil); res.StatusCode != 503 {
		t.Fatalf("a release that isn't a version = %d", res.StatusCode)
	}
	rl.release("0.2.9")
	if res, _ := member.do("POST", "/api/machines/studio/update", nil); res.StatusCode != 403 {
		t.Fatalf("a member asks = %d", res.StatusCode)
	}
	if res, _ := owner.do("POST", "/api/machines/nope/update", nil); res.StatusCode != 404 {
		t.Fatalf("unknown Mac = %d", res.StatusCode)
	}
	res, body := owner.do("POST", "/api/machines/studio/update", nil)
	var asked struct{ Request UpdateRequest }
	json.Unmarshal(body, &asked)
	if res.StatusCode != 200 || asked.Request.Version != "0.2.9" || asked.Request.By != "Owner" {
		t.Fatalf("ask = %d %s", res.StatusCode, body)
	}
	if info, _ := os.Stat(rl.s.Dir.Path("updates.json")); info.Mode().Perm() != 0o600 {
		t.Fatalf("updates.json mode %v", info.Mode())
	}

	// The agent's own client, as it runs on the Mac: no X-Fleet-Request, only its agent key.
	agent := update.HTTPRelay{Dashboard: rl.http.URL, AgentKey: m.cfg.AgentKey, Header: agentKeyHeader, Client: http.DefaultClient}
	ctx := context.Background()
	got, err := agent.Requested(ctx, "0.2.8")
	if err != nil || got == nil || got.ID != asked.Request.ID || got.Version != "0.2.9" {
		t.Fatalf("requested = %+v %v", got, err)
	}
	airKey, _ := rl.s.Registry.Get("air")
	other := update.HTTPRelay{Dashboard: rl.http.URL, AgentKey: airKey.AgentKey, Header: agentKeyHeader, Client: http.DefaultClient}
	if got, err := other.Requested(ctx, "0.2.8"); err != nil || got != nil {
		t.Fatalf("another Mac sees %+v %v", got, err)
	}
	if err := other.Report(ctx, asked.Request.ID, true, "x"); err == nil {
		t.Fatal("another Mac reported on this one's request")
	}
	if err := agent.Report(ctx, asked.Request.ID, false, strings.Repeat("m", 2000)); err != nil {
		t.Fatal(err)
	}
	r, _ := rl.s.Updates.For("studio", "0.2.8")
	if r.Result == nil || r.Result.OK || len(r.Result.Message) != updateMessageMax {
		t.Fatalf("recorded = %+v", r.Result)
	}
	if got, _ := agent.Requested(ctx, "0.2.8"); got != nil {
		t.Fatal("a request with a result is sent again")
	}
	// Running the version drops the request.
	owner.do("POST", "/api/machines/studio/update", nil)
	if got, _ := agent.Requested(ctx, "0.2.9"); got != nil {
		t.Fatal("asked to install what it runs")
	}
	if r, _ := rl.s.Updates.For("studio", ""); r != nil {
		t.Fatalf("request kept after the Mac reached it: %+v", r)
	}
	if err := (update.HTTPRelay{Dashboard: rl.http.URL, AgentKey: "x", Header: agentKeyHeader, Client: http.DefaultClient}).Report(ctx, "a", true, ""); err == nil {
		t.Fatal("a wrong agent key was heard")
	}
}

func TestAnAgentCantFloodAndBadCalls(t *testing.T) {
	rl := newRelay(t)
	owner := rl.owner()
	m := rl.join(owner, "studio")
	rl.join(owner, "air")
	air, _ := rl.s.Registry.Get("air")
	call := func(key string, body string, ctype string) int {
		req, _ := http.NewRequest("POST", rl.http.URL+"/api/agent/update", strings.NewReader(body))
		req.Header.Set("Content-Type", ctype)
		req.Header.Set(agentKeyHeader, key)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	if c := call(m.cfg.AgentKey, `{"op":"install"}`, "application/json"); c != 400 {
		t.Fatalf("bad op = %d", c)
	}
	if c := call(m.cfg.AgentKey, `{"op":"get"}`, "text/plain"); c != 415 {
		t.Fatalf("not JSON = %d", c)
	}
	if c := call(m.cfg.AgentKey, `{"op":"result","id":"x","ok":"yes","message":"x"}`, "application/json"); c != 400 {
		t.Fatalf("ok not a bool = %d", c)
	}
	last := 0
	for range updatePerMinute + 2 {
		last = call(m.cfg.AgentKey, `{"op":"get"}`, "application/json")
	}
	if last != 429 {
		t.Fatalf("flood = %d", last)
	}
	if c := call(air.AgentKey, `{"op":"get"}`, "application/json"); c != 200 {
		t.Fatalf("the limit is per Mac, but another got %d", c)
	}
}

func TestUpdateFieldsReadOnlyWhatTheAgentMayClaim(t *testing.T) {
	rl := newRelay(t)
	rl.release("0.2.9")
	owner := rl.owner()
	rl.join(owner, "studio")
	m, _ := rl.s.Registry.Get("studio")
	f := rl.s.updateFields(m, map[string]any{"version": "0.2.10", "update": map[string]any{
		"waiting": "Fleet 0.2.11 starts once its terminal sessions end", "installed": "0.2.11",
		"blocked_by": []any{"sessions", "<script>", "leases", 7.0}}, "offload_stale": true})
	if f["update_installed"] != "0.2.11" || fmt.Sprint(f["update_blocked_by"]) != "[sessions leases]" ||
		f["latest"] != "0.2.9" || f["offload_stale"] != true || f["version"] != "0.2.10" {
		t.Fatalf("fields = %v", f)
	}
	for _, odd := range []map[string]any{nil, {"version": "<script>", "update": "junk", "offload_stale": "yes"},
		{"update": map[string]any{"installed": "soon", "blocked_by": []any{"sessions"}}}} {
		f := rl.s.updateFields(m, odd)
		if f["version"] != nil || f["update_installed"] != nil || len(f["update_blocked_by"].([]string)) != 0 ||
			f["update_waiting"] != "" || f["offload_stale"] != false {
			t.Fatalf("%v gave %v", odd, f)
		}
	}
}

func TestTheVaultKeepsOnlyCiphertextPerPerson(t *testing.T) {
	rl := newRelay(t)
	owner := rl.owner()
	rl.join(owner, "studio")
	member := rl.member(owner)
	b64 := func(n int) string { return strings.Repeat("A", (n*8+5)/6) }
	blob := map[string]any{"passkey": "cGFzc2tleQ", "salt": b64(32), "iv": b64(12), "ct": b64(40)}

	if res, _ := owner.do("PUT", "/api/vault/studio", blob); res.StatusCode != 409 {
		t.Fatalf("saving before registering the passkey = %d", res.StatusCode)
	}
	if res, _ := owner.do("PUT", "/api/vault/passkey", map[string]string{"id": "not base64!"}); res.StatusCode != 400 {
		t.Fatalf("bad passkey id = %d", res.StatusCode)
	}
	if res, _ := owner.do("PUT", "/api/vault/passkey", map[string]string{"id": "cGFzc2tleQ"}); res.StatusCode != 200 {
		t.Fatalf("passkey = %d", res.StatusCode)
	}
	for k, bad := range map[string]string{"salt": b64(31), "iv": b64(13), "ct": b64(16)} {
		b := map[string]any{}
		for kk, vv := range blob {
			b[kk] = vv
		}
		b[k] = bad
		if res, _ := owner.do("PUT", "/api/vault/studio", b); res.StatusCode != 400 {
			t.Fatalf("bad %s = %d", k, res.StatusCode)
		}
	}
	if res, _ := owner.do("PUT", "/api/vault/nope", blob); res.StatusCode != 404 {
		t.Fatalf("unknown Mac = %d", res.StatusCode)
	}
	if res, body := owner.do("PUT", "/api/vault/studio", blob); res.StatusCode != 204 {
		t.Fatalf("save = %d %s", res.StatusCode, body)
	}
	_, body := owner.do("GET", "/api/vault", nil)
	if !strings.Contains(string(body), `"studio":{"saved_at":`) || strings.Contains(string(body), blob["ct"].(string)) {
		t.Fatalf("index = %s", body)
	}
	if res, body := owner.do("GET", "/api/vault/studio", nil); res.StatusCode != 200 || !strings.Contains(string(body), `"iv":"`+blob["iv"].(string)) {
		t.Fatalf("read = %d %s", res.StatusCode, body)
	}
	// Someone else's vault is their own.
	if res, _ := member.do("GET", "/api/vault/studio", nil); res.StatusCode != 404 {
		t.Fatalf("another person reads it = %d", res.StatusCode)
	}
	// A new passkey empties the vault: blobs from another passkey can't be opened.
	owner.do("PUT", "/api/vault/passkey", map[string]string{"id": "b3RoZXI"})
	if res, _ := owner.do("GET", "/api/vault/studio", nil); res.StatusCode != 404 {
		t.Fatalf("after a new passkey = %d", res.StatusCode)
	}
	if res, _ := owner.do("DELETE", "/api/vault/studio", nil); res.StatusCode != 204 {
		t.Fatalf("delete = %d", res.StatusCode)
	}
	if res, _ := rl.browser().do("GET", "/api/vault", nil); res.StatusCode != 401 {
		t.Fatalf("signed out = %d", res.StatusCode)
	}
}

func TestAVaultFromTheOldRelayMovesToItsPerson(t *testing.T) {
	rl := newRelay(t)
	if err := rl.s.People.Import([]string{"OldOwner"}); err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(rl.s.Dir.Path("vault"), 0o700)
	store.Save(rl.s.Dir.Path("vault", "oldowner.json"), map[string]any{"passkey": map[string]string{"id": "cGs"},
		"saved": map[string]any{"studio": map[string]any{"passkey": "cGs", "salt": "s", "iv": "i", "ct": "c", "saved_at": 5}}}, 0o600)
	ps, _ := rl.s.People.List()
	tok, _ := rl.s.People.NewSession(ps[0].ID)
	b := rl.browser()
	u, _ := http.NewRequest("GET", rl.http.URL, nil)
	b.Jar.SetCookies(u.URL, []*http.Cookie{{Name: "fleet_session", Value: tok}})
	_, body := b.do("GET", "/api/vault", nil)
	if !strings.Contains(string(body), `"saved":{"studio":{"saved_at":5}}`) {
		t.Fatalf("vault = %s", body)
	}
	if _, body := b.do("GET", "/api/me", nil); !strings.Contains(string(body), `"user":"OldOwner"`) {
		t.Fatalf("me = %s: the dashboard seals with this name, so it must stay the login", body)
	}
}

func TestLayoutsLiveApartFromTheRegistry(t *testing.T) {
	rl := newRelay(t)
	owner := rl.owner()
	rl.join(owner, "studio")
	os.WriteFile(rl.s.Dir.Path("studio.json"), []byte(`{"panes":2}`), 0o600)
	if _, body := owner.do("GET", "/api/layout/studio", nil); string(body) != `{"panes":2}` {
		t.Fatalf("old layout = %s", body)
	}
	if _, err := os.Stat(rl.s.Dir.Path("studio.json")); !os.IsNotExist(err) {
		t.Fatal("the old file stayed")
	}
	if res, _ := owner.do("PUT", "/api/layout/studio", []int{1}); res.StatusCode != 400 {
		t.Fatalf("not an object = %d", res.StatusCode)
	}
	if res, _ := owner.do("PUT", "/api/layout/studio", map[string]any{"panes": 3}); res.StatusCode != 204 {
		t.Fatalf("put = %d", res.StatusCode)
	}
	if _, body := owner.do("GET", "/api/layout/studio", nil); string(body) != `{"panes":3}` {
		t.Fatalf("layout = %s", body)
	}
	if res, _ := owner.do("PUT", "/api/layout/studio", map[string]any{"panes": 3}, "X-Fleet-Request", ""); res.StatusCode != 403 {
		t.Fatalf("put without X-Fleet-Request = %d (the old relay had no check here)", res.StatusCode)
	}
	if res, _ := owner.do("GET", "/api/layout/nope", nil); res.StatusCode != 404 {
		t.Fatalf("unknown Mac = %d", res.StatusCode)
	}
	if _, err := os.Stat(rl.s.Dir.Path("machines.json")); err != nil {
		t.Fatal("the registry is gone")
	}
}

// The release the operator published into the data folder is what Macs are offered and download; the
// dashboard's own files are only the fallback.
func TestThePublishedReleaseComesFromTheDataFolder(t *testing.T) {
	rl := newRelay(t)
	anyone := rl.browser()
	rl.release("0.8.0")
	if res, body := anyone.do("GET", "/release.json", nil); res.StatusCode != 200 || !strings.Contains(string(body), "0.8.0") {
		t.Fatalf("built-in release = %d %s", res.StatusCode, body)
	}
	if res, _ := anyone.do("GET", "/download/Fleet-0.9.0.zip", nil); res.StatusCode != 404 {
		t.Fatalf("download before publishing = %d", res.StatusCode)
	}
	rel := rl.s.Dir.Path("release")
	os.MkdirAll(filepath.Join(rel, "download"), 0o700)
	os.WriteFile(filepath.Join(rel, "release.json"), []byte(`{"version":"0.9.0","url":"https://relay/download/Fleet-0.9.0.zip"}`), 0o600)
	os.WriteFile(filepath.Join(rel, "join.sh"), []byte("#!/bin/sh\necho published\n"), 0o600)
	os.WriteFile(filepath.Join(rel, "download", "Fleet-0.9.0.zip"), []byte("zip bytes"), 0o600)
	os.WriteFile(filepath.Join(rel, "secret.txt"), []byte("not published"), 0o600)

	if res, body := anyone.do("GET", "/release.json", nil); res.StatusCode != 200 || !strings.Contains(string(body), "0.9.0") {
		t.Fatalf("published release = %d %s", res.StatusCode, body)
	}
	if res, body := anyone.do("GET", "/join.sh", nil); res.StatusCode != 200 || string(body) != "#!/bin/sh\necho published\n" ||
		!strings.HasPrefix(res.Header.Get("Content-Type"), "text/plain") {
		t.Fatalf("join.sh = %d %q %s", res.StatusCode, body, res.Header.Get("Content-Type"))
	}
	if res, body := anyone.do("GET", "/download/Fleet-0.9.0.zip", nil); res.StatusCode != 200 || string(body) != "zip bytes" {
		t.Fatalf("download = %d %q", res.StatusCode, body)
	}
	for _, p := range []string{"/secret.txt", "/download/../secret.txt", "/download/%2e%2e/secret.txt", "/release/secret.txt"} {
		if res, body := anyone.do("GET", p, nil); strings.Contains(string(body), "not published") {
			t.Fatalf("%s = %d %q", p, res.StatusCode, body)
		}
	}
	if v := rl.s.releaseVersion(); v != "0.9.0" {
		t.Fatalf("update offers %q", v)
	}
}

// A relay moved from TunnelKit keeps its GitHub app, whose callback is the old /oauth2/callback.
func TestTheOldGitHubCallbackIsTheSameRoute(t *testing.T) {
	rl := newRelay(t)
	anyone := rl.browser()
	resNew, bodyNew := anyone.do("GET", "/auth/github/callback?state=x&code=y", nil)
	resOld, bodyOld := anyone.do("GET", "/oauth2/callback?state=x&code=y", nil)
	if resOld.StatusCode != resNew.StatusCode || string(bodyOld) != string(bodyNew) || resOld.Header.Get("Location") != resNew.Header.Get("Location") {
		t.Fatalf("old %d %q %s, new %d %q %s", resOld.StatusCode, bodyOld, resOld.Header.Get("Location"), resNew.StatusCode, bodyNew, resNew.Header.Get("Location"))
	}
}
