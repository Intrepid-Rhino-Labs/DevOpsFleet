package term

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

func TestStatusSaysWhetherFleetTerminalLetsItsOwnerIn(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "ft")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	s := NewServer()
	s.Fterm = &Fterm{Sock: dir + "/fleet.sock"}
	status := func() any {
		w := httptest.NewRecorder()
		s.ServeHTTP(w, httptest.NewRequest("GET", "/mini/status", nil))
		var b map[string]any
		json.Unmarshal(w.Body.Bytes(), &b)
		return b["fterm"]
	}
	if got := status(); got != nil {
		t.Errorf("with no socket: %v", got)
	}
	l, err := net.Listen("unix", s.Fterm.Sock)
	if err != nil {
		t.Fatal(err)
	}
	answer := `{"interface":3,"secret":"x"}`
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, answer) })}
	go srv.Serve(l)
	defer srv.Close()
	if got := fmt.Sprint(status()); got != "map[interface:3]" {
		t.Errorf("allowed: %v", got)
	}
	answer = "junk"
	if got := status(); got != nil {
		t.Errorf("an answer that isn't one: %v", got)
	}
}

func TestWithoutFleetTerminalItsRoutesAreNotFound(t *testing.T) {
	s := NewServer()
	for _, h := range []http.Handler{s, StatusOnly(s)} {
		for _, path := range []string{"/mini/ft/api/panes", "/mini/ft/api/status", "/mini/ft/ws"} {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
			if w.Code != 404 {
				t.Errorf("%s = %d", path, w.Code)
			}
		}
	}
}
