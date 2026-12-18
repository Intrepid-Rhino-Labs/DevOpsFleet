package display

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os/exec"
	"strings"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/term"
)

const maxBody = 1024

// Handler: GET /display, or POST /display {"mode": "<id>" | "original"} (same-origin, with the
// X-Fleet-Request header).
func (c *Control) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	reply := func(code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	switch r.Method {
	case http.MethodGet:
		st, err := c.State()
		if err != nil {
			reply(http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		reply(http.StatusOK, st)
	case http.MethodPost:
		if r.Header.Get("X-Fleet-Request") != "1" || !term.SameOrigin(r) {
			reply(http.StatusForbidden, map[string]string{"error": "cross-site request"})
			return
		}
		var body struct {
			Mode *string `json:"mode"`
		}
		b, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
		if err != nil || len(b) == 0 || len(b) > maxBody || json.Unmarshal(b, &body) != nil || body.Mode == nil || len(*body.Mode) > 64 {
			reply(http.StatusBadRequest, map[string]string{"error": `expected {"mode": "<id>" or "original"}`})
			return
		}
		st, err := c.Switch(*body.Mode)
		switch {
		case errors.Is(err, ErrNoSuchMode):
			reply(http.StatusNotFound, map[string]string{"error": "no such mode"})
		case err != nil:
			reply(http.StatusInternalServerError, map[string]string{"error": err.Error()})
		default:
			reply(http.StatusOK, st)
		}
	default:
		reply(http.StatusMethodNotAllowed, map[string]string{"error": "GET or POST"})
	}
}

// ParseShareActive: `netstat -an -p tcp` shows something connected to the local VNC server.
func ParseShareActive(netstat string) bool {
	for _, line := range strings.Split(netstat, "\n") {
		f := strings.Fields(line)
		if len(f) >= 6 && strings.HasPrefix(f[0], "tcp") && f[5] == "ESTABLISHED" && strings.HasSuffix(f[3], ".5900") {
			return true
		}
	}
	return false
}

// ScreenShareActive reports true when unsure, so a restore never happens on a guess.
func ScreenShareActive() bool {
	out, err := exec.Command("/usr/sbin/netstat", "-an", "-p", "tcp").Output()
	if err != nil {
		return true
	}
	return ParseShareActive(string(out))
}
