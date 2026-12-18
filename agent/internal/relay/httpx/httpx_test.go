package httpx

import (
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestReadJSON(t *testing.T) {
	var v struct{ Name string }
	cases := []struct {
		ctype, body string
		code        int
	}{
		{"application/json", `{"name":"a"}`, 0},
		{"application/json; charset=utf-8", `{"name":"a"}`, 0},
		{"text/plain", `{"name":"a"}`, 415},
		{"application/json", ``, 413},
		{"application/json", `{"name":"` + strings.Repeat("x", 100) + `"}`, 413},
		{"application/json", `[1]`, 400},
		{"application/json", `{"name":1}`, 400},
		{"application/json", `{`, 400},
	}
	for _, c := range cases {
		r := httptest.NewRequest("POST", "/", strings.NewReader(c.body))
		r.Header.Set("Content-Type", c.ctype)
		err := ReadJSON(r, 64, &v)
		var p *Problem
		got := 0
		if errors.As(err, &p) {
			got = p.Code
		} else if err != nil {
			got = -1
		}
		if got != c.code {
			t.Errorf("%s %q: %d, want %d (%v)", c.ctype, c.body, got, c.code, err)
		}
	}
}

func TestErrorHidesInternalDetail(t *testing.T) {
	w := httptest.NewRecorder()
	Error(w, errors.New("open /var/lib/fleet/x: permission denied"))
	if w.Code != 500 || strings.Contains(w.Body.String(), "/var/lib") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	w = httptest.NewRecorder()
	Error(w, Fail(409, "taken"))
	if w.Code != 409 || w.Body.String() != `{"error":"taken"}` {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
}
