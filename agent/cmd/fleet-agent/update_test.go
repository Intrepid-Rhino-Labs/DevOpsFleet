package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type watchLog struct {
	mu      sync.Mutex
	waiting []string
	works   int
}

func newWatch(t *testing.T, path string, busy func() string, works func() error) (*updateWatch, *watchLog) {
	l := &watchLog{}
	return &updateWatch{
		Path: path, Every: 5 * time.Millisecond, Busy: busy,
		Works: func(ctx context.Context, p string) (string, error) {
			l.mu.Lock()
			l.works++
			l.mu.Unlock()
			if err := works(); err != nil {
				return "", err
			}
			return "0.2.1\n", nil
		},
		Waiting: func(why string) { l.mu.Lock(); l.waiting = append(l.waiting, why); l.mu.Unlock() },
		Log:     t.Logf,
	}, l
}

// replace does what join.sh's ditto does: a new file at the same path.
func replace(t *testing.T, path, content string) {
	t.Helper()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
}

func until(t *testing.T, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(2 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("timed out")
		}
	}
}

func runFor(w *updateWatch, d time.Duration) bool {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	return w.Run(ctx)
}

func TestTheSameProgramNeverRestarts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fleet-agent")
	os.WriteFile(path, []byte("old"), 0o755)
	w, l := newWatch(t, path, func() string { return "" }, func() error { return nil })
	if runFor(w, 100*time.Millisecond) {
		t.Fatal("restarted although nothing changed")
	}
	if l.works != 0 {
		t.Fatal("ran the program although nothing changed")
	}
}

func TestAReplacedProgramRestartsWhenIdle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fleet-agent")
	os.WriteFile(path, []byte("old"), 0o755)
	w, _ := newWatch(t, path, func() string { return "" }, func() error { return nil })
	go func() { time.Sleep(20 * time.Millisecond); replace(t, path, "new") }()
	if !runFor(w, 2*time.Second) {
		t.Fatal("didn't restart for a new program")
	}
}

func TestAMissingProgramIsWaitedFor(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fleet-agent")
	os.WriteFile(path, []byte("old"), 0o755)
	w, _ := newWatch(t, path, func() string { return "" }, func() error { return nil })
	go func() { time.Sleep(20 * time.Millisecond); os.Remove(path) }()
	if runFor(w, 150*time.Millisecond) {
		t.Fatal("restarted while the program was missing")
	}
}

func TestABusyMacWaitsAndSaysWhy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fleet-agent")
	os.WriteFile(path, []byte("old"), 0o755)
	var mu sync.Mutex
	why := busyReason(1, false, true)
	w, l := newWatch(t, path, func() string { mu.Lock(); defer mu.Unlock(); return why }, func() error { return nil })
	done := make(chan bool)
	go func() { done <- runFor(w, 3*time.Second) }()
	time.Sleep(20 * time.Millisecond)
	replace(t, path, "new")
	until(t, func() bool { l.mu.Lock(); defer l.mu.Unlock(); return len(l.waiting) > 0 })
	time.Sleep(50 * time.Millisecond) // more checks while busy: still told once, the program run once
	l.mu.Lock()
	got := append([]string(nil), l.waiting...)
	works := l.works
	l.mu.Unlock()
	if len(got) != 1 || got[0] != "Fleet 0.2.1 starts once its terminal sessions end and offload setup here ends" {
		t.Fatalf("waiting: %q", got)
	}
	if works != 1 {
		t.Fatalf("ran the new program %d times, want once", works)
	}
	mu.Lock()
	why = ""
	mu.Unlock()
	if !<-done {
		t.Fatal("didn't restart once idle")
	}
}

func TestANewProgramThatDoesntRunIsNotStarted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fleet-agent")
	os.WriteFile(path, []byte("old"), 0o755)
	w, l := newWatch(t, path, func() string { return "" }, func() error { return errors.New("exec format error") })
	go func() { time.Sleep(20 * time.Millisecond); replace(t, path, "broken") }()
	if runFor(w, 200*time.Millisecond) {
		t.Fatal("restarted into a program that doesn't run")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.waiting) == 0 || !strings.Contains(l.waiting[0], "doesn't run") {
		t.Fatalf("waiting: %q", l.waiting)
	}
}

func TestRunVersionRunsTheProgram(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fleet-agent")
	os.WriteFile(path, []byte("#!/bin/sh\necho 0.2.1\n"), 0o755)
	if v, err := runVersion(context.Background(), path); err != nil || v != "0.2.1\n" {
		t.Fatalf("%q %v", v, err)
	}
	os.WriteFile(path, []byte("#!/bin/sh\nexit 3\n"), 0o755)
	if _, err := runVersion(context.Background(), path); err == nil {
		t.Fatal("a failing program passed")
	}
}

func TestBusyReason(t *testing.T) {
	if busyReason(0, false, false) != "" {
		t.Fatal("idle Mac said busy")
	}
	if got := busyReason(2, true, false); got != "its terminal sessions end and its slot leases end" {
		t.Fatal(got)
	}
}

func TestBlockers(t *testing.T) {
	if got := blockers(0, false, false); got == nil || len(got) != 0 {
		t.Fatal(got)
	}
	if got := fmt.Sprint(blockers(2, true, true)); got != "[sessions leases setup]" {
		t.Fatal(got)
	}
	if got := fmt.Sprint(blockers(0, true, false)); got != "[leases]" {
		t.Fatal(got)
	}
}

func TestTheWatchSaysWhichVersionIsInstalled(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fleet-agent")
	os.WriteFile(path, []byte("old"), 0o755)
	w, _ := newWatch(t, path, func() string { return "its terminal sessions end" }, func() error { return nil })
	var mu sync.Mutex
	var got []string
	w.Installed = func(v string) { mu.Lock(); got = append(got, v); mu.Unlock() }
	done := make(chan bool)
	go func() { done <- runFor(w, 200*time.Millisecond) }()
	time.Sleep(20 * time.Millisecond)
	replace(t, path, "new")
	<-done
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || got[0] != "0.2.1" {
		t.Fatal(got)
	}
}
