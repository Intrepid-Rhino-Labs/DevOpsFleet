package offload

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
)

// The limits this Mac's owner sets on the offload jobs it starts, on Fleet's dashboard. The relay sends them with each
// task call. They're kept in limitsHome, where offload's worker reads them before it starts a job.

const limitsHome = "~/offload/limits.json"

// Limits keeps them, and says which this Mac has.
type Limits struct {
	Home string
	Log  func(format string, args ...any)

	mu      sync.Mutex
	has     string // the id of the ones in force
	trouble string // the last one logged, so it's logged once
}

// Heeds says whether the offload that sends this Mac's jobs checks such limits on the follower: its worker has the
// line offload/worker.py keeps for this.
func Heeds(home string) bool {
	data, err := os.ReadFile(filepath.Join(home, ".local", "share", "fleet-offload", "current", "worker.py"))
	return err == nil && bytes.Contains(data, []byte("\nOWNER_LIMITS = "))
}

// say is what the relay is told in a task call.
func (l *Limits) say() map[string]any {
	l.mu.Lock()
	defer l.mu.Unlock()
	return map[string]any{"limits": l.has, "heeds_limits": Heeds(l.Home)}
}

// take keeps what the relay sent. Nothing sent, as by an older relay or one that can't read them, changes nothing.
func (l *Limits) take(sent json.RawMessage) {
	var s struct {
		ID  string `json:"id"`
		Set bool   `json:"set"`
	}
	if len(sent) == 0 || json.Unmarshal(sent, &s) != nil || s.ID == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := keepLimits(l.Home, sent, s.Set); err != nil {
		l.has = ""
		if l.trouble != err.Error() && l.Log != nil {
			l.Log("offload limits: they couldn't be saved: %v", err)
		}
		l.trouble = err.Error()
		return
	}
	l.has, l.trouble = s.ID, ""
}

func keepLimits(home string, sent []byte, set bool) error {
	path := expand(linkHome(home), limitsHome)
	dir := filepath.Dir(path)
	if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
		if !set {
			return nil // a Mac that runs no jobs and has no limits needs no folder
		}
		if err := os.Mkdir(dir, 0o700); err != nil {
			return err
		}
	}
	if err := ownFolder(dir); err != nil {
		return errors.New("~/offload: " + err.Error())
	}
	if data, err := ownFile(path, true); err == nil && bytes.Equal(data, sent) {
		return nil
	}
	return replaceFile(path, sent) // in one step, and readable only by this user
}
