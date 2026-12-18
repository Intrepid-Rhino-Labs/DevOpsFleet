package offload

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func jobFolder(t *testing.T, home, id, body string, hold, ended bool) {
	t.Helper()
	d := filepath.Join(home, "offload", "jobs", id)
	put(t, filepath.Join(d, "job.json"), body, 0o600)
	f, err := os.OpenFile(filepath.Join(d, "alive"), os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	if hold {
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
			t.Fatal(err)
		}
	}
	if ended {
		put(t, filepath.Join(d, "result.json"), `{"state":"passed"}`, 0o600)
	}
}

func TestRunningJobsAreThoseWhoseSupervisorHoldsTheirLock(t *testing.T) {
	h := home(t)
	if RunningJobs(h) != nil {
		t.Fatal("jobs on a Mac with none")
	}
	jobFolder(t, h, "aaaaaaaaaaaa", `{"rel":"projects/app","argv":["npm","test"],"started":100,"timeout":1800}`, true, false)
	jobFolder(t, h, "bbbbbbbbbbbb", `{"rel":"projects/fleet","argv":["claude"],"started":200,"timeout":3600,"agent":{"budget":5}}`, true, false)
	jobFolder(t, h, "cccccccccccc", `{"rel":"projects/x","argv":["done"],"started":300,"timeout":60}`, true, true)   // ended
	jobFolder(t, h, "dddddddddddd", `{"rel":"projects/x","argv":["gone"],"started":400,"timeout":60}`, false, false) // nothing holds it
	jobFolder(t, h, "eeeeeeeeeeee", `{not json`, true, false)
	jobFolder(t, h, "not-a-job", `{"rel":"x","argv":["x"],"started":500}`, true, false)
	got := RunningJobs(h)
	if len(got) != 2 || got[0].ID != "bbbbbbbbbbbb" || !got[0].Agent || got[0].Command != "" ||
		got[1] != (Job{ID: "aaaaaaaaaaaa", Repo: "projects/app", Command: "npm test", Started: 100, Timeout: 1800}) {
		t.Fatalf("%+v", got)
	}
}

func TestARunningJobsCommandIsCutAndThereAreAtMostEight(t *testing.T) {
	h := home(t)
	for i := range 10 {
		id := strings.Repeat(string("0123456789"[i]), 12)
		jobFolder(t, h, id, `{"rel":"r","argv":["x","`+strings.Repeat("y", 300)+`"],"started":`+string(rune('0'+i))+`}`, true, false)
	}
	got := RunningJobs(h)
	if len(got) != maxJobsShown || got[0].ID != strings.Repeat("9", 12) || len([]rune(got[0].Command)) != maxCommandText ||
		!strings.HasSuffix(got[0].Command, "…") {
		t.Fatalf("%d %+v", len(got), got[0])
	}
}

func TestRecentJobsAreThoseThatEndedNewestFirst(t *testing.T) {
	h := home(t)
	if RecentJobs(h, 0) != nil {
		t.Fatal("history on a Mac with none")
	}
	jobFolder(t, h, "aaaaaaaaaaaa", `{"rel":"projects/app","argv":["npm","test"],"started":100,"timeout":1800}`, true, false) // running
	jobFolder(t, h, "bbbbbbbbbbbb", `{"rel":"projects/fleet","argv":["go","test"],"started":100,"timeout":600}`, false, false)
	put(t, filepath.Join(h, "offload/jobs/bbbbbbbbbbbb/result.json"), `{"state":"failed","exit":1,"note":"`+strings.Repeat("n", 400)+`","ended":160}`, 0o600)
	jobFolder(t, h, "cccccccccccc", `{"rel":"projects/x","argv":["claude"],"started":200,"timeout":60,"agent":{}}`, false, false)
	put(t, filepath.Join(h, "offload/jobs/cccccccccccc/result.json"), `{"state":"passed","exit":0,"note":"","ended":260}`, 0o600)
	// Refused before its job.json was written: still listed, by its result.
	put(t, filepath.Join(h, "offload/jobs/dddddddddddd/result.json"), `{"state":"refused","exit":75,"note":"it's on battery","ended":300}`, 0o600)
	put(t, filepath.Join(h, "offload/jobs/eeeeeeeeeeee/result.json"), `{not json`, 0o600)
	got := RecentJobs(h, 0)
	if len(got) != 3 || got[0].ID != "dddddddddddd" || got[0].State != "refused" || *got[0].Exit != 75 || got[0].Note != "it's on battery" ||
		got[1].ID != "cccccccccccc" || !got[1].Agent || got[1].State != "passed" || *got[1].Exit != 0 ||
		got[2].Command != "go test" || got[2].Ended != 160 || len([]rune(got[2].Note)) != maxNoteText {
		t.Fatalf("%+v", got)
	}
	if got := RecentJobs(h, 1); len(got) != 1 || got[0].ID != "dddddddddddd" {
		t.Fatalf("%+v", got)
	}
}

func TestRecentJobsGoUpTo200(t *testing.T) {
	h := home(t)
	for i := range 210 {
		put(t, filepath.Join(h, "offload/jobs", fmt.Sprintf("%012x", i), "result.json"), fmt.Sprintf(`{"state":"passed","exit":0,"ended":%d}`, i), 0o600)
	}
	if got := RecentJobs(h, 0); len(got) != 200 || got[0].Ended != 209 {
		t.Fatal(len(got))
	}
	if got := RecentJobs(h, 500); len(got) != 200 {
		t.Fatal(len(got))
	}
}
