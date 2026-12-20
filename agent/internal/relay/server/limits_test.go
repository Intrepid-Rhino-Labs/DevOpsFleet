//go:build darwin

package server

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/machines"
)

type limitsView struct {
	Others, Mine         machines.JobLimits
	Received, Understood bool
}

func (w *offWorld) limits(b *browser, mid string, body any, code int) limitsView {
	w.t.Helper()
	method := "GET"
	if body != nil {
		method = "PUT"
	}
	res, out := b.do(method, "/api/machines/"+mid+"/limits", body)
	if res.StatusCode != code {
		w.t.Fatalf("%s limits of %s = %d %s, want %d", method, mid, res.StatusCode, out, code)
	}
	var v limitsView
	json.Unmarshal(out, &v)
	return v
}

// poll is a Mac's agent asking for its task, having the limits with this id. It returns the ones it's given.
func (w *offWorld) poll(mid, has string, heeds bool) map[string]any {
	w.t.Helper()
	out := w.agent(mid, "task", 200, map[string]any{"limits": has, "heeds_limits": heeds})
	l, _ := out["limits"].(map[string]any)
	return l
}

func TestAMacIsGivenItsOwnersLimits(t *testing.T) {
	w := newOffWorld(t, true)
	if v := w.limits(w.owner, "follow", nil, 200); v.Others.Any() || v.Mine.Any() || v.Received || v.Understood {
		t.Fatalf("to begin with: %+v", v)
	}
	none := w.poll("follow", "", false)
	if none["set"] != false || none["id"] == "" {
		t.Fatalf("no limits are sent as %v", none)
	}
	set := map[string]any{"others": map[string]any{"away_min": 15, "cpu": 50, "hours": []any{map[string]any{"days": []string{"fri"}, "from": "22:00", "to": "06:00"}}},
		"mine": map[string]any{"one_job": true}}
	if v := w.limits(w.owner, "follow", set, 200); v.Others.AwayMin != 15 || len(v.Others.Hours) != 1 || !v.Mine.OneJob || v.Received {
		t.Fatalf("after saving: %+v", v)
	}
	sent := w.poll("follow", none["id"].(string), true)
	if sent["set"] != true || sent["id"] == none["id"] || sent["others"].(map[string]any)["cpu"] != 50.0 || len(sent["leaders"].([]any)) != 3 {
		t.Fatalf("sent %v", sent)
	}
	if v := w.limits(w.owner, "follow", nil, 200); v.Received || !v.Understood {
		t.Fatalf("it has only the last ones: %+v", v)
	}
	w.poll("follow", sent["id"].(string), true)
	if v := w.limits(w.owner, "follow", nil, 200); !v.Received {
		t.Fatalf("it has them: %+v", v)
	}
	if other := w.poll("other", "", true); other["set"] != false {
		t.Fatalf("another Mac is sent them: %v", other)
	}
	// A file that can't be read leaves what the Mac has alone.
	if err := os.WriteFile(w.rl.s.Dir.Path("limits.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if l := w.poll("follow", "x", true); l != nil {
		t.Fatalf("sent from a damaged file: %v", l)
	}
}

func TestLimitsThatMakeNoSenseAreRefused(t *testing.T) {
	w := newOffWorld(t, true)
	for _, bad := range []map[string]any{{"away_min": 4}, {"away_min": 241}, {"away_min": -5}, {"cpu": 9}, {"cpu": 96}, {"memory": 100},
		{"hours": []any{map[string]any{"days": []string{}, "from": "09:00", "to": "17:00"}}},
		{"hours": []any{map[string]any{"days": []string{"fri"}, "from": "9", "to": "17:00"}}}} {
		w.limits(w.owner, "follow", map[string]any{"others": bad}, 400)
		w.limits(w.owner, "follow", map[string]any{"mine": bad}, 400)
	}
	if v := w.limits(w.owner, "follow", nil, 200); v.Others.Any() || v.Mine.Any() {
		t.Fatalf("kept %+v", v)
	}
}

func TestLimitsAreTheOwnersAndEndWithThem(t *testing.T) {
	w := newOffWorld(t, true)
	ann, admin := w.rl.invited(w.owner, "contributor", "Ann"), w.rl.invited(w.owner, "admin", "Ada")
	away := map[string]any{"others": map[string]any{"away_min": 15}}
	w.limits(w.owner, "follow", away, 200)
	for _, b := range []*browser{ann, admin} {
		w.limits(b, "follow", nil, 403)
		w.limits(b, "follow", away, 403)
	}
	give := func(from, to *browser) {
		t.Helper()
		if res, body := from.do("POST", "/api/machines/follow/owner", map[string]string{"to": to.id()}); res.StatusCode != http.StatusOK {
			t.Fatalf("%d %s", res.StatusCode, body)
		}
	}
	give(w.owner, ann)
	if v := w.limits(ann, "follow", nil, 200); v.Others.Any() {
		t.Fatalf("the last owner's limits stayed: %+v", v)
	}
	if sent := w.poll("follow", "", true); len(sent["leaders"].([]any)) != 0 {
		t.Fatalf("the last owner's Macs count as Ann's: %v", sent)
	}
	give(ann, w.owner)
	if v := w.limits(w.owner, "follow", nil, 200); v.Others.Any() {
		t.Fatalf("they came back with the Mac: %+v", v)
	}
}

func TestAnothersPairIsClosedUntilBothMacsHeedLimits(t *testing.T) {
	w := newOffWorld(t, true)
	ann := w.rl.invited(w.owner, "contributor", "Ann")
	w.toSettingUp()
	w.decide(offAccess, w.askAccess(), true, 200)
	away := map[string]any{"others": map[string]any{"away_min": 15}, "mine": map[string]any{"away_min": 15}}
	w.limits(w.owner, "follow", away, 200)
	st, err := w.rl.s.Offload.load()
	if err != nil {
		t.Fatal(err)
	}
	st.Pairs[w.pid].Run.State = "ready"
	b, _ := json.Marshal(st)
	if err := os.WriteFile(w.rl.s.Dir.Path("offload.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if len(w.opens()) != 1 {
		t.Fatal("the owner's own pair closed")
	}
	if res, body := w.owner.do("POST", "/api/machines/follow/owner", map[string]string{"to": ann.id()}); res.StatusCode != 200 {
		t.Fatalf("%d %s", res.StatusCode, body)
	}
	if res, body := ann.do("PUT", "/api/machines/follow/access", map[string]any{"everyone": []string{machines.Offload}, "people": map[string]any{}}); res.StatusCode != 200 {
		t.Fatalf("%d %s", res.StatusCode, body)
	}
	expect := func(what, held string) {
		t.Helper()
		want := 1
		if held != "" {
			want = 0
		}
		if got := len(w.opens()); got != want {
			t.Errorf("%s: %d open, want %d", what, got, want)
		}
		if _, body := w.owner.do("GET", "/api/offload", nil); !strings.Contains(string(body), `"held_for":"`+held+`"`) {
			t.Errorf("%s: %s", what, body)
		}
	}
	expect("no limits for others", "")
	w.limits(ann, "follow", map[string]any{"mine": map[string]any{"away_min": 15}}, 200)
	expect("limits only on Ann's own", "")
	w.limits(ann, "follow", away, 200)
	expect("neither Mac has said", "follow")
	w.poll("follow", "some", false)
	expect("the leader's offload is too old", "lead")
	w.poll("lead", "some", true)
	expect("both know limits", "")
	w.poll("lead", "some", false)
	expect("the leader went back to an old one", "lead")
	st.Pairs[w.pid].Run.State, st.Pairs[w.pid].Run.Kind = "setting-up", "update"
	b, _ = json.Marshal(st)
	os.WriteFile(w.rl.s.Dir.Path("offload.json"), b, 0o600)
	expect("it's being updated", "")
	os.WriteFile(w.rl.s.Dir.Path("limits.json"), []byte("{"), 0o600)
	st.Pairs[w.pid].Run.State = "ready"
	b, _ = json.Marshal(st)
	os.WriteFile(w.rl.s.Dir.Path("offload.json"), b, 0o600)
	if len(w.opens()) != 0 {
		t.Error("it's open though nobody can tell what the limits are")
	}
}
