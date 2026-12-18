package offload

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeBuild pins a small script that says it's the tested version, in place of the real program.
func fakeBuild(t *testing.T) []byte {
	t.Helper()
	v := tested[len(tested)-1]
	prog := []byte("#!/bin/sh\necho '" + v + " (Claude Code)'\n")
	sum := sha256.Sum256(prog)
	old := pinned
	pinned = map[string]map[string]build{v: {"arm64": {int64(len(prog)), hex.EncodeToString(sum[:])}}}
	t.Cleanup(func() { pinned = old })
	return prog
}

type getter struct {
	urls []string
	body []byte
}

func (g *getter) get(_ context.Context, url string) (io.ReadCloser, error) {
	g.urls = append(g.urls, url)
	return io.NopCloser(bytes.NewReader(g.body)), nil
}

func TestInstallClaudeKeepsOnlyThePinnedBuild(t *testing.T) {
	h, prog := home(t), fakeBuild(t)
	g := &getter{body: prog}
	c, err := InstallClaude(context.Background(), h, "arm64", g.get)
	v := tested[len(tested)-1]
	if err != nil || c.Path != OwnClaudePath(h, v) || c.Version != v {
		t.Fatal(c, err)
	}
	if want := releases + "/" + v + "/darwin-arm64/claude"; len(g.urls) != 1 || g.urls[0] != want {
		t.Fatal(g.urls)
	}
	st, _ := os.Stat(c.Path)
	dir, _ := os.Stat(filepath.Dir(filepath.Dir(c.Path)))
	if st.Mode().Perm() != 0o700 || dir.Mode().Perm() != 0o700 {
		t.Fatal(st.Mode(), dir.Mode())
	}
	// Already there: used without downloading again.
	if c2, err := InstallClaude(context.Background(), h, "arm64", g.get); err != nil || c2 != c || len(g.urls) != 1 {
		t.Fatal(c2, err, g.urls)
	}
}

func TestInstallClaudeRefusesOtherDownloads(t *testing.T) {
	prog := fakeBuild(t)
	for name, body := range map[string][]byte{
		"longer":                    append(append([]byte{}, prog...), '\n'),
		"shorter":                   prog[:len(prog)-1],
		"changed and the same size": bytes.Replace(prog, []byte("echo"), []byte("eval"), 1),
	} {
		t.Run(name, func(t *testing.T) {
			h := home(t)
			_, err := InstallClaude(context.Background(), h, "arm64", (&getter{body: body}).get)
			if err == nil || !strings.Contains(err.Error(), "isn't the build Fleet expects") {
				t.Fatal(err)
			}
			left, _ := os.ReadDir(filepath.Dir(OwnClaudePath(h, tested[len(tested)-1])))
			if len(left) != 0 {
				t.Fatalf("left behind: %v", left)
			}
		})
	}
	h := home(t)
	if _, err := InstallClaude(context.Background(), h, "x64", (&getter{body: prog}).get); err == nil {
		t.Fatal("installed a chip Fleet has no build for")
	}
	fail := func(context.Context, string) (io.ReadCloser, error) { return nil, errors.New("offline") }
	if _, err := InstallClaude(context.Background(), h, "arm64", fail); err == nil || !strings.Contains(err.Error(), "offline") {
		t.Fatal(err)
	}
}

func TestAChangedCopyIsNeitherUsedNorReplaced(t *testing.T) {
	h, prog := home(t), fakeBuild(t)
	g := &getter{body: prog}
	c, err := InstallClaude(context.Background(), h, "arm64", g.get)
	if err != nil {
		t.Fatal(err)
	}
	put(t, c.Path, string(prog)+"# more\n", 0o700)
	if _, err := InstallClaude(context.Background(), h, "arm64", g.get); err == nil || !strings.Contains(err.Error(), "has changed") || len(g.urls) != 1 {
		t.Fatal(err, g.urls)
	}
	if Chip(context.Background()) == "arm64" {
		if _, err := FindClaude(context.Background(), h); err == nil || !strings.Contains(err.Error(), "has changed") {
			t.Fatal(err)
		}
	}
}

func TestFindClaudePrefersFleetsCopy(t *testing.T) {
	if Chip(context.Background()) != "arm64" {
		t.Skip("the stand-in build is pinned for arm64")
	}
	h, prog := home(t), fakeBuild(t)
	put(t, filepath.Join(h, ".local", "bin", "claude"), "#!/bin/sh\necho '9.9.9 (Claude Code)'\n", 0o755)
	if _, err := InstallClaude(context.Background(), h, "arm64", (&getter{body: prog}).get); err != nil {
		t.Fatal(err)
	}
	c, err := FindClaude(context.Background(), h)
	if err != nil || c.Path != OwnClaudePath(h, tested[len(tested)-1]) {
		t.Fatal(c, err)
	}
}

func TestPinnedBuildsCoverBothChipsForEveryTestedVersion(t *testing.T) {
	for _, v := range tested {
		for _, chip := range []string{"arm64", "x64"} {
			b, ok := pinned[v][chip]
			if !ok || b.Size < 1<<20 || len(b.SHA) != 64 {
				t.Errorf("%s %s: %+v", v, chip, b)
			}
		}
	}
}

func TestOnlyHTTPS(t *testing.T) {
	if _, err := HTTPGet(0)(context.Background(), "http://downloads.claude.ai/x"); err == nil {
		t.Fatal("downloaded over http")
	}
}
