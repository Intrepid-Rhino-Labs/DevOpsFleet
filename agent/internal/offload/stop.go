package offload

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Fleet.app's Stop works on this Mac alone, so it works even when the relay can't be reached. The app
// runs "fleet-agent offload stop", which adds the run it shows to StopPath. The running agent checks
// that file before every call to the relay, stops what it's doing for that run, and never does any more
// of it. An admin can start a new run from the dashboard.

// SetupStatus is what this Mac's agent is doing for offload setup, for Fleet.app to show.
type SetupStatus struct {
	Run   string    `json:"run,omitempty"` // empty: nothing is running
	State string    `json:"state,omitempty"`
	Since time.Time `json:"since,omitempty"`
}

func StopPath(dir string) string   { return filepath.Join(dir, "offload-stopped") }
func StatusPath(dir string) string { return filepath.Join(dir, "offload-setup.json") }

// SaveStatus is written only by the running agent's driver.
func SaveStatus(dir string, s SetupStatus) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".offload-setup.*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), StatusPath(dir))
}

func ReadStatus(dir string) SetupStatus {
	var s SetupStatus
	if b, err := os.ReadFile(StatusPath(dir)); err == nil {
		_ = json.Unmarshal(b, &s) // unreadable: nothing shown as running
	}
	return s
}

// StopRun stops the run the agent last said it's doing. It's kept for good: that run never goes on here.
func StopRun(dir string) (string, error) {
	run := ReadStatus(dir).Run
	if !runName.MatchString(run) {
		return "", errors.New("offload setup isn't running on this Mac")
	}
	f, err := os.OpenFile(StopPath(dir), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return "", err
	}
	if _, err := f.WriteString(run + "\n"); err != nil {
		f.Close()
		return "", err
	}
	return run, f.Close()
}

// StoppedHere says whether run was stopped on this Mac. If the file can't be read, every run counts as
// stopped: a Stop must never be lost.
func StoppedHere(dir string) func(run string) bool {
	return func(run string) bool {
		b, err := os.ReadFile(StopPath(dir))
		if errors.Is(err, os.ErrNotExist) {
			return false
		}
		if err != nil {
			return true
		}
		for _, line := range strings.Split(string(b), "\n") {
			if line == run {
				return true
			}
		}
		return false
	}
}
