package offload

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const runID, mac = "0123456789abcdef", "lead"

// admin stands in for the relay and the person approving.
type admin struct {
	mu      sync.Mutex
	asked   []Action
	texts   []string
	answer  string // what Take says: "approved", "denied", "pending" and so on
	first   string // what Ask says
	err     error
	onTake  func()
	digests map[string]string
}

func (a *admin) Ask(_ context.Context, request, kind, text, digest string) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	act := Action{Tool: kind}
	if kind == "action" {
		if err := json.Unmarshal([]byte(text), &act); err != nil {
			return "", err
		}
	}
	if (kind != "action" && kind != "relay-access") || digest != Digest(kind, runID, mac, request, text) {
		return "", errors.New("bad digest")
	}
	if a.digests == nil {
		a.digests = map[string]string{}
	}
	a.digests[request] = digest
	a.asked, a.texts = append(a.asked, act), append(a.texts, text)
	if a.first != "" {
		return a.first, a.err
	}
	return "pending", a.err
}

func (a *admin) Take(_ context.Context, request, digest string) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.digests[request] != digest {
		return "", errors.New("another request")
	}
	if a.onTake != nil {
		a.onTake()
	}
	return a.answer, nil
}

type fixture struct {
	*testing.T
	g    *Gate
	a    *admin
	home string
	n    int
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"code/app", "offload", ".ssh", ".claude", "Library/LaunchAgents"} {
		if err := os.MkdirAll(filepath.Join(home, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	a := &admin{answer: "denied"}
	g := &Gate{Run: runID, Machine: mac, Home: home, Cwd: home, Roots: []string{filepath.Join(home, "code")},
		Phase: Looking, Asker: a, Poll: time.Millisecond, Wait: 200 * time.Millisecond}
	return &fixture{t, g, a, home, 0}
}

func (f *fixture) at(p string) string { return filepath.Join(f.home, p) }

func obj(pairs ...any) string {
	m := map[string]any{}
	for i := 0; i < len(pairs); i += 2 {
		m[pairs[i].(string)] = pairs[i+1]
	}
	b, _ := json.Marshal(m)
	return string(b)
}

// try makes a new tool use, and returns its id and the decision.
func (f *fixture) try(tool, input string) (string, error) {
	f.n++
	use := fmt.Sprintf("toolu_%d", f.n)
	return use, f.g.Decide(context.Background(), use, tool, []byte(input))
}

func (f *fixture) want(tool, input string, allowed bool, asks int) string {
	f.Helper()
	before := len(f.a.asked)
	use, err := f.try(tool, input)
	if (err == nil) != allowed || len(f.a.asked)-before != asks {
		f.Fatalf("%s %s: err %v, asked %d times; want allowed %v, asked %d", tool, input, err, len(f.a.asked)-before, allowed, asks)
	}
	return use
}

func TestDigestsMatchTheRelays(t *testing.T) {
	raw, err := os.ReadFile("testdata/digests.json") // made by web/offload_setup.py
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Parts  []string
		Digest string
	}
	if err := json.Unmarshal(raw, &cases); err != nil || len(cases) < 5 {
		t.Fatal(err, len(cases))
	}
	for _, c := range cases {
		if got := Digest(c.Parts[0], c.Parts[1], c.Parts[2], c.Parts[3], c.Parts[4]); got != c.Digest {
			t.Errorf("%q: %s, want %s", c.Parts, got, c.Digest)
		}
	}
}

func TestCanonical(t *testing.T) {
	for in, want := range map[string]string{
		`{"b":1,"a":{"d":[1,"x"],"c":null}}`: `{"a":{"c":null,"d":[1,"x"]},"b":1}`,
		" {\n} ":                             `{}`,
		`{"a":"<&>"}`:                        `{"a":"<&>"}`,
		`{"a":1.0}`:                          `{"a":1.0}`,
		`{"a":12345678901234567890}`:         `{"a":12345678901234567890}`,
		`{"a":"é😀"}`:                         `{"a":"é😀"}`,
		`{"a":"\\ud800"}`:                    `{"a":"\\ud800"}`, // a backslash and letters, not an escape
	} {
		if got, err := Canonical([]byte(in)); err != nil || got != want {
			t.Errorf("%s: %s, %v; want %s", in, got, err, want)
		}
	}
	for _, in := range []string{``, `null`, `[]`, `"x"`, `1`, `{`, `{}{}`, `{} x`, `{"a":1,"a":2}`, `{"a":1,"a":2}`,
		`{"x":{"a":1,"a":1}}`, `{"a":"\ud800"}`, `{"a":"\udc00"}`, `{"a":"\ud800\ud800"}`, `{"a":"\ud800x"}`,
		"{\"a\":\"\xff\"}", `{"a":` + strings.Repeat("[", 50) + strings.Repeat("]", 50) + `}`, strings.Repeat(`{"a":`, 100000)} {
		if got, err := Canonical([]byte(in)); err == nil {
			t.Errorf("%.40q was accepted as %s", in, got)
		}
	}
}

func TestLookingAllowsOnlySafeReads(t *testing.T) {
	f := newFixture(t)
	f.g.Phase, f.a.answer = Looking, "approved"
	for _, tool := range []string{"Bash", "Edit", "Write", "Task", "WebFetch", "mcp__fleet__approve", "mcp__other__x", "read", ""} {
		f.want(tool, obj("file_path", f.at("code/x"), "command", "true"), false, 0)
	}
	f.want("mcp__fleet__inventory", `{}`, true, 0)
	f.want("mcp__fleet__inventory", `{"x":1}`, false, 0)
	f.want("Read", obj("file_path", f.at("code/app/main.go")), true, 0)
	f.want("Read", obj("file_path", f.at("code/app/.env.example")), true, 0)
	f.want("Grep", obj("path", f.at("code/app"), "pattern", "../x"), true, 0) // what Grep looks for isn't a path
	for _, p := range []string{f.at(".ssh/id"), f.at(".claude/x"), f.at("codex/x"), f.home, "/etc/passwd", "/", "code/x", "~/code/x",
		f.at("code") + "/../.ssh/x", f.at("code/app/.env"), f.at("code/app/.ENV.local"), f.at("code/app/prod.env"),
		f.at("code/app/x.pem"), f.at("code/app/ID_RSA"), f.at("code/credentials/x"), f.at("code/app/terraform.tfstate.backup")} {
		f.want("Read", obj("file_path", p), false, 0)
	}
	for _, in := range []string{obj("pattern", "x"), obj("pattern", "x", "path", f.home), obj("pattern", "x", "path", "/"),
		obj("pattern", "x", "path", f.at("code"), "glob", "../../**"), obj("pattern", "x", "path", f.at("code"), "glob", "/etc/*")} {
		f.want("Grep", in, false, 0)
	}
	for _, pattern := range []string{"../*", "/etc/*", "~/*", "a/../../x"} {
		f.want("Glob", obj("pattern", pattern, "path", f.at("code")), false, 0)
	}
	f.g.Roots = []string{f.home, "/"} // a root that holds the whole home folder gives nothing
	f.want("Read", obj("file_path", f.at("code/app/main.go")), false, 0)
}

// ask is how Fleet's steps ask an admin.
func (f *fixture) ask(text string) error {
	return decision(context.Background(), f.a, f.g, "action", text)
}

func TestOnlyAnApprovalGivenOutInTimeAllowsAStep(t *testing.T) {
	text := `{"tool":"fleet:allow_pair_key","input":{"line":"<b>&‮"},"cwd":"/Users/x","reason":"r"}`
	f := newFixture(t)
	f.a.answer = "approved"
	if err := f.ask(text); err != nil || f.a.texts[0] != text {
		t.Fatal(err, f.a.texts)
	}
	for _, answer := range []string{"denied", "expired", "used", "", "Approved", "approved ", "yes", "pending"} {
		f := newFixture(t)
		f.a.answer = answer
		if f.ask(text) == nil {
			t.Errorf("%q allowed it", answer)
		}
	}
	for _, first := range []string{"approved", "used", "denied", "x"} { // only Take gives out an approval
		f := newFixture(t)
		f.a.answer, f.a.first = "approved", first
		if f.ask(text) == nil {
			t.Errorf("Ask's %q allowed it", first)
		}
	}
	f = newFixture(t)
	f.a.answer, f.a.err = "approved", errors.New("relay away")
	if f.ask(text) == nil {
		t.Error("allowed with the relay away")
	}
	f = newFixture(t) // an approval that comes after the time is up
	f.a.answer = "approved"
	f.a.onTake = func() { time.Sleep(300 * time.Millisecond) }
	if f.ask(text) == nil {
		t.Error("allowed too late")
	}
	f = newFixture(t)
	f.a.answer = "approved"
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if decision(ctx, f.a, f.g, "action", text) == nil {
		t.Error("allowed after the run was cancelled")
	}
}

func TestAToolUseIsDecidedOnce(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	for _, use := range []string{"", "a b", "a\n", strings.Repeat("x", 101)} {
		if f.g.Decide(ctx, use, "mcp__fleet__inventory", []byte(`{}`)) == nil {
			t.Errorf("%q was allowed", use)
		}
	}
	if err := f.g.Decide(ctx, "toolu_1", "mcp__fleet__inventory", []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	if f.g.Decide(ctx, "toolu_1", "mcp__fleet__inventory", []byte(`{}`)) == nil {
		t.Fatal("the same tool use was allowed twice")
	}
}

func TestLinksAreNeverRead(t *testing.T) {
	f := newFixture(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.WriteFile(f.at(".ssh/authorized_keys"), []byte("x"), 0o600))
	must(os.Symlink(f.at(".ssh"), f.at("code/dir")))
	must(os.Symlink(f.at(".ssh/authorized_keys"), f.at("code/file")))
	must(os.Symlink(f.at("missing"), f.at("code/broken")))
	must(os.Link(f.at(".ssh/authorized_keys"), f.at("code/hard")))
	for _, p := range []string{"code/dir/authorized_keys", "code/file", "code/broken", "code/hard"} {
		f.want("Read", obj("file_path", f.at(p)), false, 0)
		f.want("Grep", obj("pattern", "x", "path", f.at(p)), false, 0)
	}
}

func TestOddInputsAreRefusedWithoutAsking(t *testing.T) {
	f := newFixture(t)
	put(t, f.at("code/x"), "x", 0o600)
	f.want("Read", obj("file_path", f.at("code/x")), true, 0)
	for _, c := range [][2]string{
		{"Read", `{}`}, {"Read", `{"file_path":null}`}, {"Read", `{"file_path":1}`}, {"Read", `[]`}, {"Read", ``},
		{"Read", obj("file_path", f.at("code/x"), "File_Path", f.at(".ssh/x"))}, {"Read", `{"file_path":"a","file_path":"b"}`},
		{"Read", obj("file_path", f.at("code")+"//x")}, {"Read", obj("file_path", f.at("code")+"/./x")}, {"Read", obj("file_path", "")},
		{"Read", obj("file_path", "relative")}, {"Read", `{"file_path":"\ud800"}`}, {"Read", obj("file_path", f.at("code/x\u0000"))},
		{"Write", obj("file_path", f.at("code/x"), "content", "x")}, {"Edit", obj("file_path", f.at("code/x"))},
		{"Bash", `{"command":"true"}`}, {"NotebookEdit", obj("file_path", f.at("code/x"))},
	} {
		f.want(c[0], c[1], false, 0)
	}
}

func TestProtectedPlaces(t *testing.T) {
	f := newFixture(t)
	for _, p := range []string{"/etc/hosts", "/usr/local/bin/x", filepath.Dir(f.home) + "/x", f.home, f.at(".config"), f.at("Library"),
		f.at(".ssh/authorized_keys"), f.at(".claude/settings.json"), f.at(".zshrc")} {
		if !Protected(f.home, p) {
			t.Errorf("%s isn't protected", p)
		}
	}
	for _, p := range []string{f.at("offload/x"), f.at("code/app/x"), f.at(".sshx/y"), f.at("Librarys/x")} {
		if Protected(f.home, p) {
			t.Errorf("%s is protected", p)
		}
	}
}
