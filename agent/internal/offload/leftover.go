package offload

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

// If the agent itself ends while Claude runs, Claude's process group is left behind: it would go on, with
// every tool denied, until its own spending limit. Its process id and start time are saved while it runs,
// and the next agent ends that group, but only if the same process, by id and exact start time, still
// leads it. A process id that was given to another program never matches.

type leftover struct {
	Pid   int   `json:"pid"`
	Start int64 `json:"start_us"`
}

func LeftoverPath(dir string) string { return filepath.Join(dir, "offload-claude.json") }

// started is when a process began, in microseconds, and whether it leads its own process group.
func started(pid int) (int64, bool, error) {
	k, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return 0, false, err
	}
	if int(k.Proc.P_pid) != pid {
		return 0, false, errors.New("no such process")
	}
	t := k.Proc.P_starttime
	return int64(t.Sec)*1e6 + int64(t.Usec), int(k.Eproc.Pgid) == pid, nil
}

// saveLeftover records Claude while it runs. An empty path saves nothing.
func saveLeftover(path string, pid int) error {
	if path == "" {
		return nil
	}
	at, _, err := started(pid)
	if err != nil {
		return err
	}
	b, err := json.Marshal(leftover{pid, at})
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".offload-claude.*")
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
	return os.Rename(f.Name(), path)
}

// EndLeftoverClaude ends the Claude an earlier agent left running, if it's still that same process.
// It reports whether it ended one.
func EndLeftoverClaude(dir string) (bool, error) {
	path := LeftoverPath(dir)
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer os.Remove(path)
	var l leftover
	if err := json.Unmarshal(b, &l); err != nil || l.Pid <= 1 {
		return false, nil // nothing that can be trusted: nothing is stopped
	}
	at, leads, err := started(l.Pid)
	if err != nil || at != l.Start || !leads {
		return false, nil // it ended, or the id now belongs to another program
	}
	if err := syscall.Kill(-l.Pid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
		return false, err
	}
	return true, nil
}
