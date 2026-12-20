package offload

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// accountsHome has a claude that answers from who.json in the settings folder it's given, and records what it got.
func accountsHome(t *testing.T) (string, *Accounts) {
	t.Helper()
	h := home(t)
	claude := filepath.Join(h, "bin", "claude")
	put(t, claude, `#!/bin/sh
echo "$HOME|$USER|${CLAUDE_CONFIG_DIR-unset}|$SECRET|$*" >> "$HOME/ran"
exec /bin/cat "${CLAUDE_CONFIG_DIR:-$HOME/.claude}/who.json"
`, 0o700)
	t.Setenv("SECRET", "leak")
	return h, &Accounts{Home: h, User: "me", Find: func(context.Context) (Claude, error) {
		return Claude{claude, "9.9.9"}, errors.New("not tested with setup") // it can still say who is signed in
	}}
}

func account(t *testing.T, dir, who string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(dir, ".claude.json"), "{}", 0o600)
	put(t, filepath.Join(dir, "who.json"), who, 0o600)
}

func who(email, org string) string {
	return `{"loggedIn":true,"email":"` + email + `","orgId":"` + org + `","subscriptionType":"max","later":[1]}`
}

func TestItFindsEachAccountSignedInHere(t *testing.T) {
	h, a := accountsHome(t)
	in := func(p string) string { return filepath.Join(h, p) }
	account(t, in(".claude"), who("me@example.com", "1"))
	account(t, in(".claude-work"), who("work@example.com", "2"))
	account(t, in(".config/Claude2"), who("two@example.com", "3"))
	account(t, in(".claude-again"), who("me@example.com", "1")) // the same account again
	account(t, in(".claude-out"), `{"loggedIn":false}`)
	account(t, in(".claude-odd"), who(`x\nme@example.com`, "4"))
	account(t, in(".claude-broken"), "{")
	account(t, in("other"), who("other@example.com", "5"))
	account(t, in(".claude-open"), who("open@example.com", "6"))
	if err := os.Chmod(in(".claude-open"), 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(in("other"), in(".claude-link")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(in("claude-notes"), 0o700); err != nil { // never Claude's, so Claude mustn't write there
		t.Fatal(err)
	}
	want := []Account{{"", "me@example.com", "max"}, {accountID(in(".claude-work")), "work@example.com", "max"},
		{accountID(in(".config/Claude2")), "two@example.com", "max"}}
	if got := a.List(context.Background()); !slices.Equal(got, want) {
		t.Fatalf("%+v", got)
	}
	ran, _ := os.ReadFile(in("ran"))
	if !strings.Contains(string(ran), h+"|me|unset||auth status --json\n") || strings.Contains(string(ran), "leak") ||
		strings.Contains(string(ran), "notes") || strings.Contains(string(ran), "link") || strings.Contains(string(ran), "open") {
		t.Fatal(string(ran))
	}
	os.Remove(in("ran"))
	a.List(context.Background())
	if _, err := os.Stat(in("ran")); err == nil {
		t.Fatal("it asked again at once")
	}
	a.at = time.Now().Add(-accountsKept)
	put(t, in(".claude/who.json"), `{"loggedIn":false}`, 0o600)
	// Signed out of the usual one, its other folder is how that account can still be chosen.
	if got := a.List(context.Background()); len(got) != 3 || got[0].ID != accountID(in(".claude-again")) {
		t.Fatalf("%+v", got)
	}
}

func TestWithoutClaudeThereAreNoAccounts(t *testing.T) {
	_, a := accountsHome(t)
	a.Find = func(context.Context) (Claude, error) { return Claude{}, errNoClaude }
	if got := a.List(context.Background()); got == nil || len(got) != 0 {
		t.Fatal(got)
	}
}

func TestAnAccountIsOneOfTheFoldersThisMacFinds(t *testing.T) {
	h := home(t)
	dir := filepath.Join(h, ".claude-work")
	account(t, dir, "")
	if got, err := accountFolder(h, accountID(dir)); got != dir || err != nil {
		t.Fatal(got, err)
	}
	for _, id := range []string{"", "none", dir, accountID(filepath.Join(h, ".claude")), strings.Repeat("0", 16)} {
		if got, err := accountFolder(h, id); got != "" || !errors.Is(err, errAccount) {
			t.Fatal(id, got, err)
		}
	}
	for n := range 20 {
		account(t, filepath.Join(h, ".claude-"+strings.Repeat("x", n+1)), "")
	}
	if got := accountFolders(h); len(got) != maxAccounts-1 {
		t.Fatal(len(got))
	}
}

func TestTheReviewRunsAsTheChosenAccount(t *testing.T) {
	f, r, calls, what, task := runner(t)
	*what = "sends-plan"
	dir := filepath.Join(f.home, ".claude-work")
	account(t, dir, "")
	task.Review = accountID(dir)
	if err := r.Look(context.Background(), mac, task); err != nil || !strings.Contains(calls.text, "Nothing here gets in the way") {
		t.Fatal(err, calls.text)
	}
	l := Launch{Home: f.home, Socket: "/s/gate.sock", Phase: Looking, Config: dir}
	if !slices.Contains(l.env("me"), "CLAUDE_CONFIG_DIR="+dir) {
		t.Fatal(l.env("me"))
	}
	fs := l.settings()["sandbox"].(map[string]any)["filesystem"].(map[string]any)
	if !slices.Contains(fs["denyWrite"].([]string), dir) {
		t.Fatal(fs)
	}
	l.Config = ""
	if strings.Contains(strings.Join(l.env("me"), " "), "CLAUDE_CONFIG_DIR") {
		t.Fatal("the usual account's folder was named")
	}
	// An account that's gone stops the run before it waits for the follower, and never falls back to another.
	calls.text, task.FollowerPlan = "", ""
	os.Remove(filepath.Join(dir, ".claude.json"))
	r.Find = func(context.Context) (Claude, error) { t.Error("Claude was looked for"); return Claude{}, errNoClaude }
	if err := r.Look(context.Background(), mac, task); !errors.Is(err, errAccount) || calls.text != "" {
		t.Fatal(err, calls.text)
	}
}
