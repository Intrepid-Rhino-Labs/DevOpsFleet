package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/store"
)

// Fleet Terminal's page, as its makers publish it with each release of the app: an archive, and a signature of it made
// with the key that also signs the app's updates. A relay that others run gets it with `fleet-relay fterm-page`, and from
// then on looks for a newer one every day. One that its operator put there in another way is left alone.

const (
	PageFrom    = "https://github.com/Intrepid-Rhino-Labs/FleetTerminal/releases/latest/download/"
	pageArchive = "FleetTerminal-page.tar.gz"
	pageKey     = "MPgS1GLOdAaWCcARp6YLUNKZVPivNq7+fMOyDs45/Hc=" // the app's own, for its updates (SUPublicEDKey)
	pageMost    = 64 << 20
	pageOld     = 30 * 24 * time.Hour // how long a page that is open may still ask for its older files
	pageEvery   = 24 * time.Hour
)

var (
	pageFile    = regexp.MustCompile(`^(index\.html|page\.json|assets/[A-Za-z0-9_][A-Za-z0-9._-]*)$`)
	pageVersion = regexp.MustCompile(`^\d{1,6}\.\d{1,6}\.\d{1,9}$`)
)

// Page is where a relay's copy of Fleet Terminal's page comes from and goes.
type Page struct {
	Dir  store.Dir
	From string            // PageFrom unless set
	Key  ed25519.PublicKey // pageKey's unless set
	HTTP *http.Client
}

type pageAbout struct {
	Version string `json:"version"`
}

func (p *Page) at(parts ...string) string {
	return p.Dir.Path(append([]string{"release", "fterm"}, parts...)...)
}

// Have is the version that was downloaded, or "" when there is no page, or one from elsewhere.
func (p *Page) Have() string {
	var a pageAbout
	if _, err := store.Load(p.at("page.json"), &a); err != nil || !pageVersion.MatchString(a.Version) {
		return ""
	}
	return a.Version
}

// Update gets the newest page, unless it is here already. It says which version is here now.
func (p *Page) Update(ctx context.Context) (version string, changed bool, err error) {
	from := p.From
	if from == "" {
		from = PageFrom
	}
	sig, err := p.get(ctx, from+pageArchive+".sig", 1024)
	if err != nil {
		return "", false, err
	}
	blob, err := p.get(ctx, from+pageArchive, pageMost)
	if err != nil {
		return "", false, err
	}
	key := p.Key
	if key == nil {
		key, _ = base64.StdEncoding.DecodeString(pageKey)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sig)))
	if err != nil || !ed25519.Verify(key, blob, raw) {
		return "", false, errors.New("the page isn't signed by Fleet Terminal's makers; nothing was changed")
	}
	files, err := unpackPage(blob)
	if err != nil {
		return "", false, err
	}
	var a pageAbout
	if json.Unmarshal(files["page.json"], &a) != nil || !pageVersion.MatchString(a.Version) || len(files["index.html"]) == 0 {
		return "", false, errors.New("the page's archive isn't complete")
	}
	// An older one is signed too, and may have a fault that was mended since.
	if have := p.Have(); have != "" && !newerPage(a.Version, have) {
		return have, false, nil
	}
	return a.Version, true, p.put(files)
}

func (p *Page) get(ctx context.Context, url string, most int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	c := p.HTTP
	if c == nil {
		c = &http.Client{Timeout: 5 * time.Minute, CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if r.URL.Scheme != "https" || len(via) > 5 {
				return errors.New("sent on to an address that isn't https")
			}
			return nil
		}}
	}
	res, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: HTTP %d", url, res.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, most+1))
	if err == nil && int64(len(b)) > most {
		err = fmt.Errorf("%s is too large", url)
	}
	return b, err
}

func unpackPage(blob []byte) (map[string][]byte, error) {
	z, err := gzip.NewReader(bytes.NewReader(blob))
	if err != nil {
		return nil, err
	}
	files, left := map[string][]byte{}, int64(pageMost)
	for t := tar.NewReader(z); ; {
		h, err := t.Next()
		if err == io.EOF {
			return files, nil
		}
		if err != nil {
			return nil, err
		}
		if h.Typeflag == tar.TypeDir {
			continue
		}
		if h.Typeflag != tar.TypeReg || !pageFile.MatchString(h.Name) || h.Size > left {
			return nil, fmt.Errorf("the page's archive has something that doesn't belong in it: %q", h.Name)
		}
		b, err := io.ReadAll(t)
		if err != nil {
			return nil, err
		}
		left -= int64(len(b))
		files[h.Name] = b
	}
}

// put writes the files the page asks for before the page itself, so that it is never there without them.
func (p *Page) put(files map[string][]byte) error {
	if err := os.MkdirAll(p.at("assets"), 0o700); err != nil {
		return err
	}
	for name, b := range files {
		if strings.HasPrefix(name, "assets/") {
			if err := replaceFile(p.at(filepath.FromSlash(name)), b); err != nil {
				return err
			}
		}
	}
	for _, name := range []string{"index.html", "page.json"} {
		if err := replaceFile(p.at(name), files[name]); err != nil {
			return err
		}
	}
	old, _ := os.ReadDir(p.at("assets"))
	for _, f := range old {
		if i, err := f.Info(); err == nil && files["assets/"+f.Name()] == nil && time.Since(i.ModTime()) > pageOld {
			os.Remove(p.at("assets", f.Name()))
		}
	}
	return nil
}

func replaceFile(path string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".new-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

func newerPage(a, b string) bool {
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	for i := range x {
		m, _ := strconv.Atoi(x[i])
		n, _ := strconv.Atoi(y[i])
		if m != n {
			return m > n
		}
	}
	return false
}

// Keep looks for a newer page every day, once one was downloaded here.
func (p *Page) Keep(ctx context.Context, logf func(string, ...any)) {
	for wait := time.Minute; ; wait = pageEvery {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		if p.Have() == "" {
			continue
		}
		if v, changed, err := p.Update(ctx); err != nil {
			logf("fleet-relay: Fleet Terminal's page: %v", err)
		} else if changed {
			logf("fleet-relay: Fleet Terminal's page is now %s", v)
		}
	}
}
