package offload

import (
	"os"
	"os/exec"
	"strconv"
	"syscall"
	"testing"
	"time"
)

func startGroup(t *testing.T) *exec.Cmd {
	t.Helper()
	c := exec.Command("/bin/sleep", "30")
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = syscall.Kill(-c.Process.Pid, syscall.SIGKILL) // only the group this test started
		_, _ = c.Process.Wait()
	})
	return c
}

func TestALeftoverClaudeIsEndedOnlyIfItsTheSameProcess(t *testing.T) {
	dir := t.TempDir()
	c := startGroup(t)
	if err := saveLeftover(LeftoverPath(dir), c.Process.Pid); err != nil {
		t.Fatal(err)
	}
	ended, err := EndLeftoverClaude(dir)
	if err != nil || !ended {
		t.Fatal(ended, err)
	}
	done := make(chan error, 1)
	go func() { _, err := c.Process.Wait(); done <- err }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("it's still running")
	}
	if _, err := os.Stat(LeftoverPath(dir)); err == nil {
		t.Fatal("the record is still there")
	}
}

func TestAnotherProcessIsNeverEnded(t *testing.T) {
	dir := t.TempDir()
	c := startGroup(t)
	at, _, err := started(c.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	for name, l := range map[string]string{
		"other start": `{"pid":` + itoa(c.Process.Pid) + `,"start_us":` + itoa64(at+1) + `}`,
		"not a group": `{"pid":` + itoa(os.Getpid()) + `,"start_us":0}`,
		"broken":      `{`,
		"pid 1":       `{"pid":1,"start_us":0}`,
	} {
		if err := os.WriteFile(LeftoverPath(dir), []byte(l), 0o600); err != nil {
			t.Fatal(err)
		}
		if ended, err := EndLeftoverClaude(dir); ended || err != nil {
			t.Errorf("%s: %v %v", name, ended, err)
		}
	}
	if syscall.Kill(c.Process.Pid, 0) != nil { // this only asks whether it exists
		t.Fatal("the process was stopped")
	}
	if ended, err := EndLeftoverClaude(dir); ended || err != nil { // no record at all
		t.Fatal(ended, err)
	}
}

func itoa(n int) string     { return itoa64(int64(n)) }
func itoa64(n int64) string { return strconv.FormatInt(n, 10) }
