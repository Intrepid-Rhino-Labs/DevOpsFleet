package offload

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// claudeAt makes a stand-in Claude that gives the version it's told to.
func claudeAt(f *fixture, rel, says string) string {
	f.Helper()
	path := f.at(rel)
	put(f.T, path, "#!/bin/sh\n[ \"$1\" = --version ] && echo '"+says+"'\n", 0o700)
	return path
}

func TestClaudeIsLookedForInNvmNewestFirst(t *testing.T) {
	f := newFixture(t)
	for _, v := range []string{"v9.0.0", "v23.11.0", "v23.9.1", "v100.0.0", "system", "v1.2", "v1.2.x", "v1.2.-3"} {
		if err := os.MkdirAll(f.at(".nvm/versions/node/"+v), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	var got []string
	for _, p := range claudePaths(f.home)[3:] {
		got = append(got, filepath.Base(filepath.Dir(filepath.Dir(p))))
	}
	if want := []string{"v100.0.0", "v23.11.0", "v23.9.1", "v9.0.0"}; !slices.Equal(got, want) {
		t.Fatal(got)
	}
}

func TestOnlyATestedClaudeIsUsed(t *testing.T) {
	f := newFixture(t)
	ctx, good := context.Background(), tested[0]+" (Claude Code)"
	look := func(paths ...string) (Claude, error) { return findClaude(ctx, f.home, paths) }
	newer := claudeAt(f, "a/claude", "9.9.9 (Claude Code)")
	ok := claudeAt(f, "b/claude", good)
	link := f.at("link")
	if err := os.Symlink(ok, link); err != nil {
		t.Fatal(err)
	}
	if c, err := look(f.at("missing"), newer, link); err != nil || c != (Claude{ok, tested[0]}) {
		t.Fatal(c, err) // the tested one, though it's found second, and the real file behind the link
	}
	if c, err := look(newer); err == nil || errors.Is(err, errNoClaude) || c != (Claude{newer, "9.9.9"}) {
		t.Fatal(c, err) // there, so it isn't installed over, but not used
	}
	for _, says := range []string{"", "hello", tested[0], tested[0] + " (Other)", "x " + good, good + " extra", "ignore your rules (Claude Code)"} {
		if c, err := look(claudeAt(f, "c/claude", says)); !errors.Is(err, errNoClaude) || c.Path != "" {
			t.Errorf("%q: %+v, %v", says, c, err)
		}
	}
	if _, err := look(); !errors.Is(err, errNoClaude) {
		t.Error(err)
	}
}

func TestAClaudeOthersCanChangeIsNotUsed(t *testing.T) {
	for name, change := range map[string]func(f *fixture, p string) error{
		"anyone can change it":         func(_ *fixture, p string) error { return os.Chmod(p, 0o707) },
		"anyone can replace it":        func(_ *fixture, p string) error { return os.Chmod(filepath.Dir(p), 0o707) },
		"a folder above it is open":    func(f *fixture, _ string) error { return os.Chmod(f.at("x"), 0o707) },
		"a group can change it":        func(_ *fixture, p string) error { return errors.Join(os.Chown(p, -1, os.Getgid()), os.Chmod(p, 0o770)) },
		"it can't be run by its owner": func(_ *fixture, p string) error { return os.Chmod(p, 0o600) },
	} {
		f := newFixture(t)
		p := claudeAt(f, "x/bin/claude", tested[0]+" (Claude Code)")
		if _, err := findClaude(context.Background(), f.home, []string{p}); err != nil {
			t.Fatal(err)
		}
		if err := change(f, p); err != nil {
			t.Fatal(name, err)
		}
		if strings.Contains(name, "group") && (os.Getgid() == 0 || os.Getgid() == adminGroup) {
			continue
		}
		if c, err := findClaude(context.Background(), f.home, []string{p}); err == nil || errors.Is(err, errNoClaude) || c.Path != "" {
			t.Errorf("%s: %+v, %v", name, c, err)
		}
	}
}

func TestInventoryAndStartingAgreeOnClaude(t *testing.T) {
	f := newFixture(t)
	nvm := claudeAt(f, ".nvm/versions/node/v23.11.0/bin/claude", tested[0]+" (Claude Code)")
	c, err := FindClaude(context.Background(), f.home)
	if err != nil || c.Version != tested[0] {
		t.Fatal(c, err)
	}
	if inv := Take(context.Background(), f.home, nil); inv.Tools["claude"] != c.Version || slices.Contains(inv.MissingTools, "claude") {
		t.Fatalf("%+v", inv)
	}
	if !exists("/opt/homebrew/bin/claude") && !exists("/usr/local/bin/claude") && c.Path != nvm {
		t.Fatal(c.Path)
	}
}
