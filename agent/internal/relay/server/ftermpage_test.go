//go:build darwin

package server

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/store"
)

type entry struct {
	name, body string
	kind       byte
}

func archive(entries ...entry) []byte {
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	t := tar.NewWriter(z)
	for _, e := range entries {
		if e.kind == 0 {
			e.kind = tar.TypeReg
		}
		h := &tar.Header{Name: e.name, Typeflag: e.kind, Mode: 0o644, Size: int64(len(e.body))}
		if e.kind == tar.TypeSymlink {
			h.Size, h.Linkname, e.body = 0, e.body, ""
		}
		t.WriteHeader(h)
		t.Write([]byte(e.body))
	}
	t.Close()
	z.Close()
	return b.Bytes()
}

func pageOf(version, asset string) []byte {
	return archive(entry{"index.html", "page " + version, 0}, entry{"page.json", `{"version":"` + version + `"}`, 0}, entry{"assets/", "", tar.TypeDir}, entry{"assets/" + asset, "js", 0})
}

func TestTheSignedPageOfFleetTerminal(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	_, other, _ := ed25519.GenerateKey(nil)
	var blob, sig []byte
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".sig") {
			w.Write([]byte(base64.StdEncoding.EncodeToString(sig) + "\n"))
			return
		}
		w.Write(blob)
	}))
	defer ts.Close()
	p := &Page{Dir: store.Dir(t.TempDir()), From: ts.URL + "/", Key: pub}
	offer := func(b []byte, by ed25519.PrivateKey) (string, bool, error) {
		blob, sig = b, ed25519.Sign(by, b)
		return p.Update(context.Background())
	}
	page := func() string { b, _ := os.ReadFile(p.at("index.html")); return string(b) }

	if _, _, err := offer(pageOf("0.1.46", "a-1.js"), other); err == nil || page() != "" {
		t.Fatalf("one signed with another key was taken: %v", err)
	}
	if v, changed, err := offer(pageOf("0.1.46", "a-1.js"), priv); err != nil || !changed || v != "0.1.46" || page() != "page 0.1.46" || p.Have() != "0.1.46" {
		t.Fatalf("update = %q %v %v, page %q", v, changed, err, page())
	}
	if v, changed, err := offer(pageOf("0.1.9", "a-0.js"), priv); err != nil || changed || v != "0.1.46" || page() != "page 0.1.46" {
		t.Fatalf("an older one was taken: %q %v %v", v, changed, err)
	}
	if _, changed, err := offer(pageOf("0.1.100", "a-2.js"), priv); err != nil || !changed || page() != "page 0.1.100" {
		t.Fatalf("the newer one wasn't: %v %v", changed, err)
	}
	if _, err := os.Stat(p.at("assets", "a-1.js")); err != nil {
		t.Error("a page that is open lost its files")
	}
	long := time.Now().Add(-2 * pageOld)
	os.Chtimes(p.at("assets", "a-1.js"), long, long)
	os.Chtimes(p.at("assets", "a-2.js"), long, long)
	if _, _, err := offer(pageOf("0.1.101", "a-3.js"), priv); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p.at("assets", "a-1.js")); err == nil {
		t.Error("old files are never removed")
	}

	about := entry{"page.json", `{"version":"0.2.0"}`, 0}
	index := entry{"index.html", "x", 0}
	for what, bad := range map[string][]byte{
		"outside":      archive(index, about, entry{"../relay.json", "x", 0}),
		"absolute":     archive(index, about, entry{"/etc/x", "x", 0}),
		"nested":       archive(index, about, entry{"assets/../../x", "x", 0}),
		"hidden":       archive(index, about, entry{"assets/.x", "x", 0}),
		"link":         archive(index, about, entry{"assets/x", "/etc/passwd", tar.TypeSymlink}),
		"no page":      archive(about),
		"no version":   archive(index),
		"no archive":   []byte("PK\x03\x04"),
		"odd version":  archive(index, entry{"page.json", `{"version":"latest"}`, 0}),
		"other binary": {},
	} {
		if _, changed, err := offer(bad, priv); err == nil || changed || page() != "page 0.1.101" {
			t.Errorf("%s: %v %v, page %q", what, changed, err, page())
		}
	}
}

func TestThePagesKeyAndVersions(t *testing.T) {
	if k, err := base64.StdEncoding.DecodeString(pageKey); err != nil || len(k) != ed25519.PublicKeySize {
		t.Fatal("the key isn't one")
	}
	for _, c := range []struct {
		a, b string
		want bool
	}{{"0.1.46", "0.1.45", true}, {"0.1.46", "0.1.46", false}, {"0.1.100", "0.1.99", true}, {"0.2.0", "0.1.999", true}, {"0.1.9", "0.1.10", false}} {
		if newerPage(c.a, c.b) != c.want {
			t.Errorf("%s newer than %s: want %v", c.a, c.b, c.want)
		}
	}
}
