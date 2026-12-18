package offload

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

// Claude is an installed Claude Code: the program itself, with every link followed.
type Claude struct{ Path, Version string }

var errNoClaude = errors.New("Claude Code isn't installed")

// claudePaths are where Claude Code may be. It's a program of its own however it was installed, so one in
// nvm's folder runs without Node.
func claudePaths(home string) []string {
	paths := []string{filepath.Join(home, ".local/bin/claude"), "/opt/homebrew/bin/claude", "/usr/local/bin/claude"}
	nvm := filepath.Join(home, ".nvm/versions/node")
	entries, _ := os.ReadDir(nvm)
	type found struct {
		v    []int
		path string
	}
	var all []found
	for _, e := range entries {
		if v := numbers(e.Name()); v != nil && e.IsDir() {
			all = append(all, found{v, filepath.Join(nvm, e.Name(), "bin/claude")})
		}
	}
	slices.SortFunc(all, func(a, b found) int { return slices.Compare(b.v, a.v) }) // newest first
	for _, f := range all {
		paths = append(paths, f.path)
	}
	return paths
}

// numbers reads a Node version's folder name, such as v23.11.0.
func numbers(name string) []int {
	rest, ok := strings.CutPrefix(name, "v")
	parts := strings.Split(rest, ".")
	if !ok || len(parts) != 3 {
		return nil
	}
	var out []int
	for _, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return nil
		}
		out = append(out, n)
	}
	return out
}

// FindClaude gives the first Claude Code whose version has been tested with setup. If there are only
// others, it gives the first of those with an error that says so, so setup doesn't install over it.
//
// Fleet's own copy comes first. It's used only if it still has its pinned size and hash.
func FindClaude(ctx context.Context, home string) (Claude, error) {
	var own []string
	for i := len(tested) - 1; i >= 0; i-- {
		p := OwnClaudePath(home, tested[i])
		if _, err := os.Lstat(p); err != nil {
			continue
		}
		if err := matches(p, pinned[tested[i]][Chip(ctx)]); err != nil {
			return Claude{}, fmt.Errorf("Fleet's copy of Claude Code %s isn't used: %w (%v)", tested[i], errChanged, err)
		}
		own = append(own, p)
	}
	return findClaude(ctx, home, append(own, claudePaths(home)...))
}

func findClaude(ctx context.Context, home string, paths []string) (Claude, error) {
	var other Claude
	var unsafe error
	for _, p := range paths {
		real, err := filepath.EvalSymlinks(p)
		if err != nil {
			continue
		}
		if err := ownProgram(real); err != nil {
			unsafe = err
			continue
		}
		out, err := run(ctx, home, real, "--version")
		version, isClaude := strings.CutSuffix(strings.TrimSpace(out), " (Claude Code)")
		if err != nil || !isClaude || versionNumber.FindString(version) != version {
			continue
		}
		c := Claude{real, version}
		if slices.Contains(tested, version) {
			return c, nil
		}
		if other.Path == "" {
			other = c
		}
	}
	switch {
	case other.Path != "":
		return other, fmt.Errorf("Claude Code %s hasn't been tested with setup (tested: %s)", other.Version, strings.Join(tested, ", "))
	case unsafe != nil:
		return Claude{}, unsafe
	}
	return Claude{}, errNoClaude
}

// ownProgram refuses a program that someone other than this user or root owns or could change or replace.
func ownProgram(path string) error {
	for at := path; ; at = filepath.Dir(at) {
		st, err := os.Lstat(at)
		if err != nil {
			return errors.New("Claude Code's files can't be checked")
		}
		own, ok := st.Sys().(*syscall.Stat_t)
		if !ok || (own.Uid != 0 && int(own.Uid) != os.Getuid()) {
			return fmt.Errorf("%s belongs to another user", at)
		}
		if at == path && (!st.Mode().IsRegular() || st.Mode().Perm()&0o100 == 0) {
			return fmt.Errorf("%s isn't a program", at)
		}
		// Homebrew's folders can be changed by the admin group, who could change any program here anyway.
		// In a sticky folder, such as /tmp, only a file's owner can replace it.
		others := st.Mode().Perm()&0o002 != 0 && st.Mode()&os.ModeSticky == 0
		group := st.Mode().Perm()&0o020 != 0 && own.Gid != adminGroup && own.Gid != 0
		if others || group {
			return fmt.Errorf("%s can be changed by other users", at)
		}
		if at == filepath.Dir(at) {
			return nil
		}
	}
}

const adminGroup = 80 // macOS's admin group
