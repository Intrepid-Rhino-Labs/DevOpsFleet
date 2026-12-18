// Package update installs a newer Fleet.app from the relay, in place of the one this agent runs from.
//
// The relay says which release is current (release.json). The relay alone can't make a Mac install
// anything: the build must be newer than this one, match the release's checksum, have the installed app's
// bundle id, be signed by the same team as the installed app, and be notarized by Apple, as join.sh checks.
// The team and bundle id come from the installed app itself, so nothing about who builds Fleet is fixed
// here, and nothing the relay or a config file says can change them. Nothing is restarted here: once the bundle is swapped,
// the agent's update watch restarts it when this Mac is idle, and Fleet.app relaunches itself.
package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	// MaxZip caps the download; a release is about 30 MB.
	MaxZip = 300 << 20
)

// Exec runs one program, never through a shell, and gives back what it printed and its exit code.
type Exec func(ctx context.Context, name string, args ...string) (stdout, stderr string, code int)

// Release is the relay's release.json.
type Release struct {
	Version string `json:"version"`
	URL     string `json:"url"`
	SHA256  string `json:"sha256"`
}

// Status is what `fleet-agent update check` prints.
type Status struct {
	Current string `json:"current"`
	Latest  string `json:"latest"`
	Newer   bool   `json:"newer"`
}

// Installer finds and installs a newer Fleet.app.
type Installer struct {
	Dashboard string // the relay's base URL, from the agent's config
	Current   string // this agent's version
	App       string // the Fleet.app bundle this agent runs from
	Dir       string // the agent's support folder, for the lock
	Exec      Exec
	Client    *http.Client
	Now       func() time.Time
}

var (
	semver = regexp.MustCompile(`\A(\d{1,6})\.(\d{1,6})\.(\d{1,6})\z`)
	hexSum = regexp.MustCompile(`\A[0-9a-f]{64}\z`)
)

// Newer says whether version a is newer than b. Both must look like 1.2.3.
func Newer(a, b string) (bool, error) {
	pa, err := parse(a)
	if err != nil {
		return false, err
	}
	pb, err := parse(b)
	if err != nil {
		return false, err
	}
	for i := range pa {
		if pa[i] != pb[i] {
			return pa[i] > pb[i], nil
		}
	}
	return false, nil
}

func parse(v string) ([3]int, error) {
	var out [3]int
	m := semver.FindStringSubmatch(v)
	if m == nil {
		return out, fmt.Errorf("%q isn't a version like 1.2.3", v)
	}
	for i := range out {
		out[i], _ = strconv.Atoi(m[i+1])
	}
	return out, nil
}

// AppOf is the Fleet.app bundle an agent at path runs from, or an error if it isn't in one.
func AppOf(path string) (string, error) {
	app := filepath.Dir(filepath.Dir(filepath.Dir(path)))
	if filepath.Base(filepath.Dir(path)) != "MacOS" || filepath.Ext(app) != ".app" {
		return "", errors.New("this agent isn't running from Fleet.app")
	}
	return app, nil
}

func (in *Installer) client() *http.Client {
	if in.Client != nil {
		return in.Client
	}
	return &http.Client{Timeout: 10 * time.Minute}
}

// release fetches release.json from the relay and checks its form.
func (in *Installer) release(ctx context.Context) (Release, *url.URL, error) {
	var r Release
	base, err := url.Parse(in.Dashboard)
	if err != nil || base.Scheme != "https" || base.Host == "" {
		return r, nil, errors.New("the relay's address in this agent's config isn't an https URL")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base.ResolveReference(&url.URL{Path: "/release.json"}).String(), nil)
	if err != nil {
		return r, nil, err
	}
	res, err := in.client().Do(req)
	if err != nil {
		return r, nil, fmt.Errorf("the relay didn't answer: %v", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return r, nil, fmt.Errorf("the relay has no release (HTTP %d)", res.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(&r); err != nil {
		return r, nil, errors.New("the relay's release.json isn't valid")
	}
	if _, err := parse(r.Version); err != nil {
		return r, nil, fmt.Errorf("the relay's release: %v", err)
	}
	if !hexSum.MatchString(r.SHA256) {
		return r, nil, errors.New("the relay's release has no valid SHA-256")
	}
	// The zip comes from the relay itself, over https, never from somewhere release.json points.
	zip, err := url.Parse(r.URL)
	if err != nil || zip.Scheme != "https" || zip.Host != base.Host {
		return r, nil, errors.New("the relay's release isn't served by the relay over https")
	}
	return r, zip, nil
}

// Check says whether the relay has a newer release than this one.
func (in *Installer) Check(ctx context.Context) (Status, error) {
	s := Status{Current: in.Current}
	r, _, err := in.release(ctx)
	if err != nil {
		return s, err
	}
	s.Latest = r.Version
	s.Newer, err = Newer(r.Version, in.Current)
	return s, err
}

// Install installs the relay's release in place of App, if it's want (when want isn't "") and newer than
// this one. It gives back what it did.
func (in *Installer) Install(ctx context.Context, want string) (string, error) {
	unlock, err := in.lock()
	if err != nil {
		return "", err
	}
	defer unlock()
	r, zipURL, err := in.release(ctx)
	if err != nil {
		return "", err
	}
	if want != "" && r.Version != want {
		return "", fmt.Errorf("the relay's release is %s, not %s", r.Version, want)
	}
	newer, err := Newer(r.Version, in.Current)
	if err != nil {
		return "", fmt.Errorf("this Fleet's version: %v", err)
	}
	if !newer {
		return "", fmt.Errorf("Fleet %s isn't newer than this one (%s)", r.Version, in.Current)
	}
	parent, err := in.checkApp()
	if err != nil {
		return "", err
	}
	me, err := in.own(ctx)
	if err != nil {
		return "", err
	}
	// On the app's own volume, so the swap is two renames.
	tmp, err := os.MkdirTemp(parent, ".Fleet-update-")
	if err != nil {
		return "", fmt.Errorf("can't write next to %s: %v", in.App, err)
	}
	defer os.RemoveAll(tmp)
	zip := filepath.Join(tmp, "Fleet.zip")
	if err := in.download(ctx, zipURL.String(), zip, r.SHA256); err != nil {
		return "", err
	}
	out := filepath.Join(tmp, "x")
	if _, errs, code := in.Exec(ctx, "/usr/bin/ditto", "-x", "-k", zip, out); code != 0 {
		return "", fmt.Errorf("the release couldn't be unpacked: %s", strings.TrimSpace(errs))
	}
	app := filepath.Join(out, "Fleet.app")
	if err := in.verify(ctx, app, r.Version, me); err != nil {
		return "", err
	}
	if err := in.swap(app); err != nil {
		return "", err
	}
	return fmt.Sprintf("Installed Fleet %s. Its agent starts once this Mac is idle.", r.Version), nil
}

// checkApp refuses an app that can't be replaced in place, and gives back its folder.
func (in *Installer) checkApp() (string, error) {
	if in.App == "" {
		return "", errors.New("this agent isn't running from Fleet.app, so there's no app to update")
	}
	if filepath.Ext(in.App) != ".app" || strings.Contains(in.App, "/AppTranslocation/") {
		return "", fmt.Errorf("Fleet at %s can't update itself; install it again with join.sh", in.App)
	}
	st, err := os.Lstat(in.App)
	if err != nil || !st.IsDir() {
		return "", fmt.Errorf("Fleet isn't at %s", in.App)
	}
	parent := filepath.Dir(in.App)
	if syscall.Access(parent, 2 /* W_OK */) != nil {
		return "", fmt.Errorf("this user can't replace Fleet in %s; install it again with join.sh", parent)
	}
	return parent, nil
}

func (in *Installer) download(ctx context.Context, from, to, sum string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, from, nil)
	if err != nil {
		return err
	}
	res, err := in.client().Do(req)
	if err != nil {
		return fmt.Errorf("the download failed: %v", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("the download failed (HTTP %d)", res.StatusCode)
	}
	f, err := os.OpenFile(to, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(res.Body, MaxZip+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("the download failed: %v", err)
	}
	if n > MaxZip {
		return errors.New("the download is larger than any Fleet release")
	}
	if hex.EncodeToString(h.Sum(nil)) != sum {
		return errors.New("the download doesn't match the release's checksum; nothing was installed")
	}
	return nil
}

// identity is what an update must share with the installed app.
type identity struct {
	bundleID, team string
}

// own reads the installed app's bundle id and, from its valid signature, its team.
func (in *Installer) own(ctx context.Context) (identity, error) {
	id := in.plistValue(ctx, in.App, "CFBundleIdentifier")
	if id == "" {
		return identity{}, errors.New("the installed Fleet has no bundle id; install it again with join.sh")
	}
	if _, _, code := in.Exec(ctx, "/usr/bin/codesign", "--verify", "--deep", "--strict", in.App); code != 0 {
		return identity{}, errors.New("the installed Fleet's signature is broken; install it again with join.sh")
	}
	team := in.teamOf(ctx, in.App)
	if team == "" {
		return identity{}, errors.New("this Fleet isn't signed by a developer team, so it can't check an update; install releases with join.sh")
	}
	return identity{bundleID: id, team: team}, nil
}

func (in *Installer) plistValue(ctx context.Context, app, key string) string {
	got, _, code := in.Exec(ctx, "/usr/bin/plutil", "-extract", key, "raw", "-o", "-", filepath.Join(app, "Contents", "Info.plist"))
	if code != 0 {
		return ""
	}
	return strings.TrimSpace(got)
}

// teamOf is the team that signed app, "" if none.
func (in *Installer) teamOf(ctx context.Context, app string) string {
	_, info, _ := in.Exec(ctx, "/usr/bin/codesign", "-dv", app)
	for _, line := range strings.Split(info, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "TeamIdentifier="); ok && v != "not set" {
			return v
		}
	}
	return ""
}

// verify checks the unpacked app: the installed app's bundle id, the release's version, a valid signature
// from the installed app's team, and Apple's notarization.
func (in *Installer) verify(ctx context.Context, app, version string, me identity) error {
	if st, err := os.Lstat(app); err != nil || !st.IsDir() {
		return errors.New("the release has no Fleet.app")
	}
	for key, want := range map[string]string{"CFBundleIdentifier": me.bundleID, "CFBundleShortVersionString": version} {
		if got := in.plistValue(ctx, app, key); got != want {
			return fmt.Errorf("the release's %s isn't %s", key, want)
		}
	}
	if _, _, code := in.Exec(ctx, "/usr/bin/codesign", "--verify", "--deep", "--strict", app); code != 0 {
		return errors.New("the release's signature is broken; nothing was installed")
	}
	if team := in.teamOf(ctx, app); team != me.team {
		return fmt.Errorf("the release is signed by team %q, not this Fleet's (%s); nothing was installed", team, me.team)
	}
	if _, _, code := in.Exec(ctx, "/usr/sbin/spctl", "--assess", "--type", "execute", app); code != 0 {
		return errors.New("macOS didn't accept the release's notarization; nothing was installed")
	}
	return nil
}

// swap puts app in place of in.App: the old one is moved aside, then deleted.
func (in *Installer) swap(app string) error {
	now := time.Now
	if in.Now != nil {
		now = in.Now
	}
	old := fmt.Sprintf("%s.old-%d", in.App, now().UnixNano())
	if err := os.Rename(in.App, old); err != nil {
		return fmt.Errorf("couldn't move the old Fleet aside: %v", err)
	}
	if err := os.Rename(app, in.App); err != nil {
		if back := os.Rename(old, in.App); back != nil {
			return fmt.Errorf("couldn't put the new Fleet in place (%v), nor the old one back (%v): install it again with join.sh", err, back)
		}
		return fmt.Errorf("couldn't put the new Fleet in place: %v", err)
	}
	_ = os.RemoveAll(old) // the running agent keeps its open program; launchd starts the new one
	return nil
}

// lock lets one install run at a time on this Mac.
func (in *Installer) lock() (func(), error) {
	if err := os.MkdirAll(in.Dir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(filepath.Join(in.Dir, "update.lock"), os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, errors.New("an update is already running")
	}
	return func() { f.Close() }, nil
}
