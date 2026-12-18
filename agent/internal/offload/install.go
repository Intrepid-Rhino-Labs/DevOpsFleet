package offload

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// build is one Claude Code program Fleet may download: its size and SHA-256, pinned here so a changed
// download is refused. Claude Code's own installer reads them from the release's manifest.json.
type build struct {
	Size int64
	SHA  string
}

// pinned are the tested versions' builds for each Mac chip, from
// https://downloads.claude.ai/claude-code-releases/VERSION/manifest.json. For 2.1.333, the arm64 build was also
// checked against a copy Claude Code installed itself, and the x64 one by downloading it (2026-12-02).
var pinned = map[string]map[string]build{
	"2.1.333": {
		"arm64": {398428160, "f6e6e83714cb7d73c65e2235e1df6a008f44e4668b3cfecc1dea9631c8159d12"},
		"x64":   {412479696, "af29ea4396d01a149c6ac30353f7921a6768615c9193f0ece89cf43238334d0b"},
	},
}

// errChanged means Fleet's own copy no longer matches its pin. It's never replaced: something changed it.
var errChanged = errors.New("it has changed")

// releases is where Claude Code's own installer downloads from.
var releases = "https://downloads.claude.ai/claude-code-releases"

// OwnClaudePath is where Fleet keeps its own copy of a version, used only for setup. Nothing updates it,
// and the user's own Claude Code is never changed.
func OwnClaudePath(home, version string) string {
	return filepath.Join(home, "Library", "Application Support", "Fleet", "claude", version, "claude")
}

// Chip is this Mac's chip as Claude Code's downloads name it, even if the agent runs under Rosetta.
func Chip(ctx context.Context) string {
	out, err := exec.CommandContext(ctx, "/usr/sbin/sysctl", "-n", "hw.optional.arm64").Output()
	if err == nil && strings.TrimSpace(string(out)) == "1" {
		return "arm64"
	}
	return "x64"
}

// InstallClaude puts the newest tested version of Claude Code in Fleet's own folder, if it isn't there
// already. The download must have the pinned size and hash before it's made runnable, and it must then
// say it's that version. A copy already there that no longer matches is refused, not replaced: something
// changed it. get is http.Get with a context, or a stand-in in tests.
func InstallClaude(ctx context.Context, home, chip string, get func(context.Context, string) (io.ReadCloser, error)) (Claude, error) {
	version := tested[len(tested)-1]
	b, ok := pinned[version][chip]
	if !ok {
		return Claude{}, fmt.Errorf("Fleet has no Claude Code %s for %s Macs", version, chip)
	}
	path := OwnClaudePath(home, version)
	if _, err := os.Lstat(path); err == nil {
		if err := matches(path, b); err != nil {
			return Claude{}, fmt.Errorf("Fleet's copy of Claude Code %s isn't used: %w (%v)", version, errChanged, err)
		}
		return checkVersion(ctx, home, path, version)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Claude{}, err
	}
	if err := os.Chmod(filepath.Dir(dir), 0o700); err != nil { // the claude folder: Fleet's alone
		return Claude{}, err
	}
	tmp, err := os.CreateTemp(dir, ".download-*")
	if err != nil {
		return Claude{}, err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	body, err := get(ctx, fmt.Sprintf("%s/%s/darwin-%s/claude", releases, version, chip))
	if err != nil {
		return Claude{}, fmt.Errorf("Claude Code couldn't be downloaded: %w", err)
	}
	defer body.Close()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(body, b.Size+1))
	switch {
	case err != nil:
		return Claude{}, fmt.Errorf("Claude Code couldn't be downloaded: %w", err)
	case n != b.Size || hex.EncodeToString(h.Sum(nil)) != b.SHA:
		return Claude{}, errors.New("the Claude Code download isn't the build Fleet expects, so it wasn't kept")
	}
	if err := tmp.Chmod(0o700); err != nil {
		return Claude{}, err
	}
	if err := tmp.Close(); err != nil {
		return Claude{}, err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return Claude{}, err
	}
	return checkVersion(ctx, home, path, version)
}

// matches checks a file's size and hash.
func matches(path string, b build) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, b.Size+1))
	if err != nil || n != b.Size || hex.EncodeToString(h.Sum(nil)) != b.SHA {
		return errors.New("its size or hash is different")
	}
	return nil
}

// checkVersion runs the new program once. Its first run can be slow while macOS checks it.
func checkVersion(ctx context.Context, home, path, version string) (Claude, error) {
	if err := ownProgram(path); err != nil {
		return Claude{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "--version")
	cmd.Env, cmd.Dir, cmd.WaitDelay = append(probeEnv(home), "DISABLE_AUTOUPDATER=1"), "/", time.Second
	out, err := cmd.Output()
	if err != nil || strings.TrimSpace(string(out)) != version+" (Claude Code)" {
		return Claude{}, fmt.Errorf("Fleet's copy of Claude Code didn't say it's %s", version)
	}
	return Claude{path, version}, nil
}

// HTTPGet downloads over HTTPS only, with a time limit for the whole download.
func HTTPGet(limit time.Duration) func(context.Context, string) (io.ReadCloser, error) {
	return func(ctx context.Context, url string) (io.ReadCloser, error) {
		if !strings.HasPrefix(url, "https://") {
			return nil, errors.New("only https downloads are used")
		}
		ctx, cancel := context.WithTimeout(ctx, limit)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			cancel()
			return nil, err
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			cancel()
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			cancel()
			return nil, fmt.Errorf("the server said %s", resp.Status)
		}
		return cancelBody{resp.Body, cancel}, nil
	}
}

type cancelBody struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (c cancelBody) Close() error { err := c.ReadCloser.Close(); c.cancel(); return err }
