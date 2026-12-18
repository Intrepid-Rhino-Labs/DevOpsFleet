package term

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRequireAgentKey(t *testing.T) {
	var seen string
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Get(AgentKeyHeader)
		w.Write([]byte("ok"))
	})
	for _, c := range []struct {
		name, key, sent string
		want            int
	}{
		{"right key", "k3y", "k3y", 200},
		{"no key sent", "k3y", "", 401},
		{"wrong key", "k3y", "k3x", 401},
		{"prefix of the key", "k3y", "k3", 401},
		{"agent without a key", "", "", 401},
	} {
		req := httptest.NewRequest("GET", "/m/status", nil)
		if c.sent != "" {
			req.Header.Set(AgentKeyHeader, c.sent)
		}
		rec := httptest.NewRecorder()
		RequireAgentKey(c.key, next).ServeHTTP(rec, req)
		if rec.Code != c.want {
			t.Errorf("%s: got %d, want %d", c.name, rec.Code, c.want)
		}
	}
	if seen != "" {
		t.Errorf("the key reached the handler: %q", seen)
	}
}

func TestStatusOnly(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	for path, want := range map[string]int{"/m/status": 200, "/m/ws": 404, "/m/display": 404, "/m/": 404} {
		rec := httptest.NewRecorder()
		StatusOnly(next).ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		if rec.Code != want {
			t.Errorf("GET %s: %d, want %d", path, rec.Code, want)
		}
	}
	rec := httptest.NewRecorder()
	StatusOnly(next).ServeHTTP(rec, httptest.NewRequest("POST", "/m/status", nil))
	if rec.Code != 404 {
		t.Errorf("POST status: %d", rec.Code)
	}
	req := httptest.NewRequest("GET", "/m/status", nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	rec = httptest.NewRecorder()
	StatusOnly(next).ServeHTTP(rec, req)
	if rec.Code != 404 {
		t.Errorf("upgrade on status: %d", rec.Code)
	}
}
