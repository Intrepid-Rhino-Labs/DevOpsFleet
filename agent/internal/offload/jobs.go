package offload

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"unicode/utf8"
)

// Job is an offload job this Mac is running for a leader, as the dashboard shows it.
type Job struct {
	ID      string  `json:"id"`
	Repo    string  `json:"repo"`
	Command string  `json:"command"`
	Agent   bool    `json:"agent"`
	Started float64 `json:"started"`
	Timeout int     `json:"timeout"`
	Leader  string  `json:"leader,omitempty"` // which of this Mac's leaders sent it, by its Fleet name
	// Once it has ended: how, its exit code, when, and offload's note about it.
	State string  `json:"state,omitempty"`
	Exit  *int    `json:"exit,omitempty"`
	Ended float64 `json:"ended,omitempty"`
	Note  string  `json:"note,omitempty"`
}

const (
	maxJobsShown   = 8
	maxCommandText = 120
	maxJobFile     = 1 << 20
	maxRecentJobs  = 200
	maxNoteText    = 300
)

var jobID = regexp.MustCompile(`\A[0-9a-f]{12}\z`)

// RunningJobs are the offload jobs running on this Mac, newest first, read from offload's own job folders
// (~/offload/jobs). A job runs while it has no result and its supervisor holds the lock on its "alive" file,
// as offload's worker itself decides. Nothing here runs offload's code.
func RunningJobs(home string) []Job {
	dir := filepath.Join(jobsHome(home), "offload", "jobs")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []Job
	for _, e := range entries {
		if !e.IsDir() || !jobID.MatchString(e.Name()) {
			continue
		}
		d := filepath.Join(dir, e.Name())
		if _, err := os.Lstat(filepath.Join(d, "result.json")); err == nil || !locked(filepath.Join(d, "alive")) {
			continue
		}
		if j, ok := readJob(filepath.Join(d, "job.json"), e.Name()); ok {
			out = append(out, j)
		}
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Started > out[b].Started })
	if len(out) > maxJobsShown {
		out = out[:maxJobsShown]
	}
	return out
}

// RecentJobs are the jobs that ended here, newest first, at most limit (and never more than 200). offload keeps
// a job's folder for 7 days.
func RecentJobs(home string, limit int) []Job {
	if limit <= 0 || limit > maxRecentJobs {
		limit = maxRecentJobs
	}
	dir := filepath.Join(jobsHome(home), "offload", "jobs")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []Job
	for _, e := range entries {
		if !e.IsDir() || !jobID.MatchString(e.Name()) {
			continue
		}
		d := filepath.Join(dir, e.Name())
		data, ok := small(filepath.Join(d, "result.json"))
		if !ok {
			continue
		}
		var res struct {
			State string  `json:"state"`
			Exit  *int    `json:"exit"`
			Note  string  `json:"note"`
			Ended float64 `json:"ended"`
		}
		if json.Unmarshal(data, &res) != nil || res.State == "" {
			continue
		}
		j, ok := readJob(filepath.Join(d, "job.json"), e.Name())
		if !ok {
			j = Job{ID: e.Name()} // refused before it was written down
		}
		j.State, j.Exit, j.Ended, j.Note = cut(res.State, 20), res.Exit, res.Ended, cut(res.Note, maxNoteText)
		out = append(out, j)
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Ended > out[b].Ended })
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

// openJobFile opens a regular file. A job may have put a link or a pipe there, and may run as another user than this
// one (ownuser.go): a link would show that user this one's files, and opening a pipe would never return.
func openJobFile(path string) (*os.File, bool) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, false
	}
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		f.Close()
		return nil, false
	}
	return f, true
}

// small is a regular file's contents, if it's no bigger than maxJobFile.
func small(path string) ([]byte, bool) {
	f, ok := openJobFile(path)
	if !ok {
		return nil, false
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxJobFile+1))
	return data, err == nil && len(data) <= maxJobFile
}

func readJob(path, id string) (Job, bool) {
	data, ok := small(path)
	if !ok {
		return Job{}, false
	}
	var raw struct {
		Rel     string          `json:"rel"`
		Argv    []string        `json:"argv"`
		Started float64         `json:"started"`
		Timeout int             `json:"timeout"`
		Agent   json.RawMessage `json:"agent"`
		Leader  *string         `json:"leader"`
	}
	if json.Unmarshal(data, &raw) != nil {
		return Job{}, false
	}
	j := Job{ID: id, Repo: cut(raw.Rel, 200), Started: raw.Started, Timeout: raw.Timeout,
		Agent: len(raw.Agent) > 0 && string(raw.Agent) != "null"}
	if raw.Leader != nil {
		j.Leader = cut(*raw.Leader, 64)
	}
	if !j.Agent {
		j.Command = cut(strings.Join(raw.Argv, " "), maxCommandText)
	}
	return j, true
}

// locked says something holds a lock on path: offload's supervisor holds its job's "alive" file while it runs.
func locked(path string) bool {
	f, ok := openJobFile(path)
	if !ok {
		return false
	}
	defer f.Close()
	err := syscall.Flock(int(f.Fd()), syscall.LOCK_SH|syscall.LOCK_NB)
	if err == nil {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		return false
	}
	return errors.Is(err, syscall.EWOULDBLOCK)
}

func cut(s string, n int) string {
	s = strings.ToValidUTF8(s, "?")
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-1]) + "…"
}
