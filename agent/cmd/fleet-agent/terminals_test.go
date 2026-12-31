package main

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/term"
)

func TestAMacThatSharesOnlyItsTerminalsAnswersNothingElse(t *testing.T) {
	home, err := os.MkdirTemp("/tmp", "ft") // a socket's path has to be short
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(home)
	h := terminalsHandler(home, func() any { return map[string]int{"cpu": 1} })
	get := func(path string) (int, map[string]any) {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		var b map[string]any
		json.Unmarshal(rec.Body.Bytes(), &b)
		return rec.Code, b
	}
	if c, b := get("/m/status"); c != 200 || b["fterm"] != nil || b["system"] == nil || b["version"] == nil {
		t.Errorf("status with the app closed = %d %v", c, b)
	}
	sock := filepath.Join(home, term.FtermSock)
	os.MkdirAll(filepath.Dir(sock), 0o700)
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"interface": 2}`)) }))
	_, b := get("/m/status")
	if f, _ := b["fterm"].(map[string]any); f["interface"] != 2.0 {
		t.Errorf("status with the app open = %v", b)
	}
	for _, k := range []string{"offer", "leases", "compute", "offload_jobs", "offload_no_review", "update"} {
		if _, has := b[k]; has {
			t.Errorf("status says %s", k)
		}
	}
	if c, b := get("/m/ft/api/interface"); c != 200 || b["interface"] != 2.0 {
		t.Errorf("Fleet Terminal = %d %v", c, b)
	}
	for _, p := range []string{"/m/", "/m/ws", "/m/display", "/m/jobs", "/m/claude-accounts"} {
		if c, _ := get(p); c != 404 {
			t.Errorf("%s = %d", p, c)
		}
	}
}

// Fleet Terminal's own agent is let in through a socket of its own, and never through the one for Fleet's app.
func TestTheAgentOfFleetTerminalUsesItsOwnSocket(t *testing.T) {
	home, err := os.MkdirTemp("/tmp", "ft")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(home)
	for sock, answer := range map[string]string{filepath.Join(home, term.FtermSock): `{"interface": 7}`, filepath.Join(home, "own.sock"): `{"interface": 2}`} {
		os.MkdirAll(filepath.Dir(sock), 0o700)
		l, err := net.Listen("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		go http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(answer)) }))
	}
	for env, want := range map[string]float64{filepath.Join(home, "own.sock"): 2, "": 7} {
		t.Setenv(term.FtermSockEnv, env)
		rec := httptest.NewRecorder()
		terminalsHandler(home, func() any { return nil }).ServeHTTP(rec, httptest.NewRequest("GET", "/m/ft/api/interface", nil))
		var b map[string]float64
		if json.Unmarshal(rec.Body.Bytes(), &b); b["interface"] != want {
			t.Errorf("with %q: %s", env, rec.Body)
		}
	}
}
