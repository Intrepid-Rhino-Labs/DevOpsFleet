package term

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestFtermOnly(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	for ask, want := range map[string]int{
		"GET /m/status": 200, "GET /m/ft/api/layout": 200, "PUT /m/ft/api/layout": 200, "GET /m/ft/ws": 200,
		"POST /m/status": 404, "GET /m/": 404, "GET /m": 404, "GET /": 404, "GET /m/ws": 404, "GET /m/display": 404, "POST /m/display": 404,
		"GET /m/jobs": 404, "GET /m/claude-accounts": 404, "GET /m/ft": 404, "GET /m/x/ft/ws": 404, "GET /m/x/status": 404, "GET /status": 404,
	} {
		var method, path string
		for i := range ask {
			if ask[i] == ' ' {
				method, path = ask[:i], ask[i+1:]
			}
		}
		rec := httptest.NewRecorder()
		FtermOnly(next).ServeHTTP(rec, httptest.NewRequest(method, path, nil))
		if rec.Code != want {
			t.Errorf("%s = %d, want %d", ask, rec.Code, want)
		}
	}
	req := httptest.NewRequest("GET", "/m/status", nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	rec := httptest.NewRecorder()
	FtermOnly(next).ServeHTTP(rec, req)
	if rec.Code != 404 {
		t.Errorf("a socket at status = %d", rec.Code)
	}
}
