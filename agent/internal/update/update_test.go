package update

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{{"0.2.9", "0.2.8", true}, {"0.10.0", "0.9.9", true}, {"1.0.0", "0.99.99", true}, {"0.2.8", "0.2.8", false},
		{"0.2.7", "0.2.8", false}, {"0.2.10", "0.2.9", true}} {
		if got, err := Newer(c.a, c.b); err != nil || got != c.want {
			t.Errorf("Newer(%s, %s) = %v, %v", c.a, c.b, got, err)
		}
	}
	for _, bad := range []string{"dev", "0.2", "0.2.8-beta", "v0.2.8", "", "0.2.8 "} {
		if _, err := Newer(bad, "0.2.8"); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestAppOf(t *testing.T) {
	if app, err := AppOf("/Applications/Fleet.app/Contents/MacOS/fleet-agent"); err != nil || app != "/Applications/Fleet.app" {
		t.Fatal(app, err)
	}
	for _, bad := range []string{"/usr/local/bin/fleet-agent", "/tmp/x/Contents/MacOS/fleet-agent"} {
		if _, err := AppOf(bad); err == nil {
			t.Fatal("accepted", bad)
		}
	}
}

// fakeApp makes a Fleet.app with an Info.plist, under dir.
func fakeApp(t *testing.T, dir, id, version, marker string) string {
	t.Helper()
	app := filepath.Join(dir, "Fleet.app")
	if err := os.MkdirAll(filepath.Join(app, "Contents", "MacOS"), 0o755); err != nil {
		t.Fatal(err)
	}
	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>%s</string>
<key>CFBundleShortVersionString</key><string>%s</string>
</dict></plist>`, id, version)
	os.WriteFile(filepath.Join(app, "Contents", "Info.plist"), []byte(plist), 0o644)
	os.WriteFile(filepath.Join(app, "Contents", "MacOS", "fleet-agent"), []byte(marker), 0o755)
	return app
}

func zipOf(t *testing.T, app string) []byte {
	t.Helper()
	out := filepath.Join(t.TempDir(), "Fleet.zip")
	if b, err := exec.Command("/usr/bin/ditto", "-c", "-k", "--keepParent", app, out).CombinedOutput(); err != nil {
		t.Fatal(string(b), err)
	}
	data, _ := os.ReadFile(out)
	return data
}

// The installed app's identity in these tests; the installer reads it from the app, never from a constant.
const (
	BundleID = "dev.example.fleet"
	Team     = "ABCDE12345"
)

type world struct {
	t        *testing.T
	srv      *httptest.Server
	zip      []byte
	release  Release
	app      string // the installed app
	in       *Installer
	team     string // the release's
	mine     string // the installed app's
	mineOK   bool   // the installed app's signature verifies
	signOK   bool
	notaryOK bool
	calls    []string
	mu       sync.Mutex
}

func newWorld(t *testing.T, newVersion string) *world {
	w := &world{t: t, team: Team, mine: Team, mineOK: true, signOK: true, notaryOK: true}
	w.zip = zipOf(t, fakeApp(t, t.TempDir(), BundleID, newVersion, "new"))
	w.srv = httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/release.json":
			json.NewEncoder(rw).Encode(w.release)
		case "/download/Fleet.zip":
			rw.Write(w.zip)
		default:
			http.NotFound(rw, r)
		}
	}))
	t.Cleanup(w.srv.Close)
	sum := sha256.Sum256(w.zip)
	w.release = Release{Version: newVersion, URL: w.srv.URL + "/download/Fleet.zip", SHA256: hex.EncodeToString(sum[:])}
	w.app = fakeApp(t, filepath.Join(t.TempDir(), "Applications"), BundleID, "0.2.8", "old")
	w.in = &Installer{Dashboard: w.srv.URL + "/", Current: "0.2.8", App: w.app, Dir: t.TempDir(), Exec: w.exec,
		Client: w.srv.Client()}
	return w
}

// exec runs ditto and plutil for real, and fakes codesign and spctl.
func (w *world) exec(ctx context.Context, name string, args ...string) (string, string, int) {
	w.mu.Lock()
	w.calls = append(w.calls, filepath.Base(name)+" "+strings.Join(args, " "))
	w.mu.Unlock()
	switch filepath.Base(name) {
	case "codesign":
		path := args[len(args)-1]
		if args[0] == "-dv" {
			team := w.team
			if path == w.in.App {
				team = w.mine
			}
			return "", "Identifier=x\nTeamIdentifier=" + team + "\n", 0
		}
		if path == w.in.App {
			if w.mineOK {
				return "", "", 0
			}
			return "", "modified", 1
		}
		if w.signOK {
			return "", "", 0
		}
		return "", "invalid signature", 1
	case "spctl":
		if w.notaryOK {
			return "", "", 0
		}
		return "", "rejected", 3
	}
	var out, errs bytes.Buffer
	c := exec.CommandContext(ctx, name, args...)
	c.Stdout, c.Stderr = &out, &errs
	if err := c.Run(); err != nil {
		code := 1
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		}
		return out.String(), errs.String(), code
	}
	return out.String(), errs.String(), 0
}

func (w *world) installed() string {
	b, _ := os.ReadFile(filepath.Join(w.app, "Contents", "MacOS", "fleet-agent"))
	return string(b)
}

// leftovers are files next to the app other than the app itself.
func (w *world) leftovers() []string {
	entries, _ := os.ReadDir(filepath.Dir(w.app))
	var out []string
	for _, e := range entries {
		if e.Name() != "Fleet.app" {
			out = append(out, e.Name())
		}
	}
	return out
}

func TestCheckSaysWhetherTheRelayHasANewerRelease(t *testing.T) {
	w := newWorld(t, "0.2.9")
	if s, err := w.in.Check(context.Background()); err != nil || s != (Status{Current: "0.2.8", Latest: "0.2.9", Newer: true}) {
		t.Fatal(s, err)
	}
	w.in.Current = "0.2.9"
	if s, _ := w.in.Check(context.Background()); s.Newer {
		t.Fatal("the same version counted as newer")
	}
}

func TestANewerSignedNotarizedReleaseReplacesTheApp(t *testing.T) {
	w := newWorld(t, "0.2.9")
	got, err := w.in.Install(context.Background(), "0.2.9")
	if err != nil || !strings.Contains(got, "Installed Fleet 0.2.9") {
		t.Fatal(got, err)
	}
	if w.installed() != "new" {
		t.Fatal("the app wasn't replaced")
	}
	if l := w.leftovers(); len(l) != 0 {
		t.Fatal("left behind:", l)
	}
	joined := strings.Join(w.calls, "\n")
	for _, want := range []string{"codesign --verify --deep --strict", "codesign -dv", "spctl --assess --type execute"} {
		if !strings.Contains(joined, want) {
			t.Fatal("never ran", want, joined)
		}
	}
}

func TestNothingIsInstalledUnlessEveryCheckPasses(t *testing.T) {
	cases := map[string]struct {
		change func(w *world)
		says   string
	}{
		"older":             {func(w *world) { w.in.Current = "0.3.0" }, "isn't newer"},
		"same":              {func(w *world) { w.in.Current = "0.2.9" }, "isn't newer"},
		"not the one asked": {func(w *world) {}, "not 0.2.10"},
		"checksum":          {func(w *world) { w.release.SHA256 = strings.Repeat("0", 64) }, "checksum"},
		"no checksum":       {func(w *world) { w.release.SHA256 = "x" }, "SHA-256"},
		"bad version":       {func(w *world) { w.release.Version = "latest" }, "isn't a version"},
		"zip elsewhere":     {func(w *world) { w.release.URL = "https://example.com/Fleet.zip" }, "served by the relay"},
		"zip over http":     {func(w *world) { w.release.URL = strings.Replace(w.release.URL, "https:", "http:", 1) }, "served by the relay"},
		"relay over http":   {func(w *world) { w.in.Dashboard = strings.Replace(w.in.Dashboard, "https:", "http:", 1) }, "https"},
		"signature":         {func(w *world) { w.signOK = false }, "signature is broken"},
		"team":              {func(w *world) { w.team = "AAAAAAAAAA" }, "not this Fleet's (ABCDE12345)"},
		"unsigned release":  {func(w *world) { w.team = "not set" }, "not this Fleet's"},
		"unsigned app":      {func(w *world) { w.mine = "not set" }, "isn't signed by a developer team"},
		"broken app":        {func(w *world) { w.mineOK = false }, "installed Fleet's signature is broken"},
		"notarization":      {func(w *world) { w.notaryOK = false }, "notarization"},
		"bundle id": {func(w *world) {
			w.zip = zipOf(w.t, fakeApp(w.t, w.t.TempDir(), "com.example.other", "0.2.9", "evil"))
			sum := sha256.Sum256(w.zip)
			w.release.SHA256 = hex.EncodeToString(sum[:])
		}, "CFBundleIdentifier"},
		"app's own version": {func(w *world) {
			w.zip = zipOf(w.t, fakeApp(w.t, w.t.TempDir(), BundleID, "0.2.7", "old build"))
			sum := sha256.Sum256(w.zip)
			w.release.SHA256 = hex.EncodeToString(sum[:])
		}, "CFBundleShortVersionString"},
		"translocated": {func(w *world) { w.in.App = "/private/var/folders/x/AppTranslocation/y/d/Fleet.app" }, "join.sh"},
		"unwritable": {func(w *world) {
			os.Chmod(filepath.Dir(w.app), 0o555)
			w.t.Cleanup(func() { os.Chmod(filepath.Dir(w.app), 0o755) })
		}, "can't replace Fleet"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, "0.2.9")
			c.change(w)
			want := "0.2.9"
			if name == "not the one asked" {
				want = "0.2.10"
			}
			got, err := w.in.Install(context.Background(), want)
			if err == nil || !strings.Contains(err.Error(), c.says) {
				t.Fatalf("got %q, %v; want an error saying %q", got, err, c.says)
			}
			if w.installed() != "old" {
				t.Fatal("the app was replaced")
			}
			if l := w.leftovers(); len(l) != 0 {
				t.Fatal("left behind:", l)
			}
		})
	}
}

func TestOneInstallAtATime(t *testing.T) {
	w := newWorld(t, "0.2.9")
	unlock, err := w.in.lock()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.in.Install(context.Background(), ""); err == nil || !strings.Contains(err.Error(), "already running") {
		t.Fatal(err)
	}
	unlock()
	if _, err := w.in.Install(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
}

func TestATooLargeDownloadIsRefused(t *testing.T) {
	w := newWorld(t, "0.2.9")
	big := filepath.Join(t.TempDir(), "big")
	in := *w.in
	srv := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		chunk := make([]byte, 1<<20)
		for i := 0; i <= MaxZip>>20; i++ {
			if _, err := rw.Write(chunk); err != nil {
				return
			}
		}
	}))
	defer srv.Close()
	in.Client = srv.Client()
	if err := in.download(context.Background(), srv.URL, big, strings.Repeat("0", 64)); err == nil || !strings.Contains(err.Error(), "larger") {
		t.Fatal(err)
	}
}

func TestASwapThatFailsPutsTheOldAppBack(t *testing.T) {
	w := newWorld(t, "0.2.9")
	w.in.Now = func() time.Time { return time.Unix(0, 1) }
	if err := w.in.swap(filepath.Join(t.TempDir(), "missing.app")); err == nil {
		t.Fatal("swapped in a missing app")
	}
	if w.installed() != "old" || len(w.leftovers()) != 0 {
		t.Fatal("the old app wasn't put back", w.leftovers())
	}
}

func TestAForkUpdatesFromItsOwnTeam(t *testing.T) {
	w := newWorld(t, "0.2.9")
	w.mine, w.team = "FORK000001", "FORK000001"
	if _, err := w.in.Install(context.Background(), "0.2.9"); err != nil || w.installed() != "new" {
		t.Fatal(err, w.installed())
	}
}
