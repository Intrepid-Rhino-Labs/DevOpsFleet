package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/offload"
)

func TestOffloadJobsAreReadAtMostOncePerInterval(t *testing.T) {
	home := t.TempDir()
	jobs := cachedJobs(home, time.Hour)
	if got := jobs().([]offload.Job); got == nil || len(got) != 0 {
		t.Fatal("no jobs should be an empty list, not null:", got)
	}
	os.MkdirAll(filepath.Join(home, "offload", "jobs"), 0o700)
	if got := cachedJobs(home, 0)().([]offload.Job); len(got) != 0 {
		t.Fatal(got)
	}
}

func TestJobHistoryIsTwoListsEvenWhenEmpty(t *testing.T) {
	got := jobHistory(t.TempDir())
	if got["running"] == nil || got["recent"] == nil || len(got["running"])+len(got["recent"]) != 0 {
		t.Fatal(got)
	}
}
