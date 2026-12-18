package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// updateWatch notices that Fleet.app was updated under this agent: launchd keeps running the old program
// until it exits, and registering the agent again doesn't restart it. Once the program at Path is a new
// file that runs, and this Mac is idle, Run returns true and the agent exits; launchd (KeepAlive) starts
// the new one. It never restarts in the middle of a terminal session, a slot lease or an offload run.
type updateWatch struct {
	Path  string
	Every time.Duration
	// Busy says why this Mac can't restart now, or "" when it can.
	Busy func() string
	// Works runs the new program (`version`) and gives what it printed.
	Works func(ctx context.Context, path string) (string, error)
	// Waiting is told why an update is waiting, and "" once nothing is.
	Waiting func(why string)
	// Installed, if set, is told the version of a new program once it has been seen to run.
	Installed func(version string)
	Log       func(format string, args ...any)

	stat func(string) (os.FileInfo, error) // os.Stat, unless a test sets it
}

// Run checks every Every until ctx ends (false), or until it's time to restart (true).
func (w *updateWatch) Run(ctx context.Context) bool {
	stat := w.stat
	if stat == nil {
		stat = os.Stat
	}
	started, err := stat(w.Path)
	if err != nil {
		w.Log("update: can't watch %s: %v", w.Path, err)
		return false
	}
	var last os.FileInfo // the replacement as last seen
	var checked os.FileInfo
	newVersion, told := "", ""
	tell := func(why string) {
		if why != told {
			told = why
			w.Waiting(why)
		}
	}
	t := time.NewTicker(w.Every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-t.C:
		}
		now, err := stat(w.Path)
		if err != nil || sameFile(started, now) {
			last = nil // missing (mid-install) or never replaced
			continue
		}
		// The same new file, unchanged, at two checks in a row: the install has finished writing it.
		settled := last != nil && sameFile(last, now)
		last = now
		if !settled {
			continue
		}
		if checked == nil || !sameFile(checked, now) {
			out, err := w.Works(ctx, w.Path)
			if err != nil {
				tell(fmt.Sprintf("the new fleet-agent doesn't run: %v", err))
				continue
			}
			checked, newVersion = now, strings.TrimSpace(out)
			if w.Installed != nil {
				w.Installed(newVersion)
			}
			w.Log("update: fleet-agent %s is installed; restarting once this Mac is idle", newVersion)
		}
		if why := w.Busy(); why != "" {
			tell(fmt.Sprintf("Fleet %s starts once %s", newVersion, why))
			continue
		}
		w.Log("update: restarting for fleet-agent %s", newVersion)
		return true
	}
}

// sameFile: the same file, unchanged.
func sameFile(a, b os.FileInfo) bool {
	return os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime())
}

// runVersion runs `path version`, for at most 10 seconds.
func runVersion(ctx context.Context, path string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "version").Output()
	if err != nil {
		return "", err
	}
	if len(out) == 0 || len(out) > 100 {
		return "", fmt.Errorf("unexpected output %q", out)
	}
	return string(out), nil
}

// busyReason says what keeps this Mac from restarting its agent now, or "".
// blockers names what keeps an installed update from starting: "sessions", "leases", "setup". The
// dashboard offers to end terminal sessions, the only one of the three it can end.
func blockers(sessions int, holdingLease, inSetup bool) []string {
	out := []string{}
	if sessions > 0 {
		out = append(out, "sessions")
	}
	if holdingLease {
		out = append(out, "leases")
	}
	if inSetup {
		out = append(out, "setup")
	}
	return out
}

func busyReason(sessions int, holdingLease, inSetup bool) string {
	var why []string
	if sessions > 0 {
		why = append(why, "its terminal sessions end")
	}
	if holdingLease {
		why = append(why, "its slot leases end")
	}
	if inSetup {
		why = append(why, "offload setup here ends")
	}
	return strings.Join(why, " and ")
}
