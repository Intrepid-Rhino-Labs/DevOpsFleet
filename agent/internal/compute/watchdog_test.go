package compute

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func runningSlot(t *testing.T, home string) string {
	inst := filepath.Join(home, SlotPrefix+leaseA)
	os.MkdirAll(inst, 0o755)
	os.WriteFile(filepath.Join(inst, "status"), []byte("Running\n"), 0o644)
	os.WriteFile(filepath.Join(inst, "port"), []byte("50001\n"), 0o644)
	return inst
}

func status(t *testing.T, inst string) string {
	b, _ := os.ReadFile(filepath.Join(inst, "status"))
	return strings.TrimSpace(string(b))
}

func TestTheWatchdogStopsAVMTheAgentStoppedRenewing(t *testing.T) {
	old := watchdogEvery
	watchdogEvery = 10 * time.Millisecond
	defer func() { watchdogEvery = old }()
	dir, home := stubLima(t)
	inst := runningSlot(t, home)
	vms := newSlotVMs(dir, home)
	if err := vms.Renew(leaseA); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if err := Watch(ctx, dir, home, leaseA, time.Minute); err != context.DeadlineExceeded || status(t, inst) != "Running" {
		t.Fatalf("a renewed VM: %v, %s", err, status(t, inst))
	}

	stale := time.Now().Add(-WatchdogAfter)
	os.Chtimes(filepath.Join(inst, renewedFile), stale, stale)
	if err := Watch(context.Background(), dir, home, leaseA, WatchdogAfter); err != nil || status(t, inst) != "Stopped" {
		t.Fatalf("a VM unrenewed for %v: %v, %s", WatchdogAfter, err, status(t, inst))
	}
	if calls(t, home, "stop") != 1 {
		t.Fatal("the watchdog didn't stop the VM through limactl")
	}
}

func TestOneWatchdogPerVMAndNoneForAVMThatIsGone(t *testing.T) {
	dir, home := stubLima(t)
	inst := runningSlot(t, home)
	f, err := os.OpenFile(filepath.Join(inst, watchdogLock), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	if err := Watch(context.Background(), dir, home, leaseA, 0); err != nil || status(t, inst) != "Running" {
		t.Fatalf("a second watchdog acted: %v, %s", err, status(t, inst))
	}
	vms := newSlotVMs(dir, home)
	if err := vms.Renew(leaseA); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if err := vms.Renew(leaseA); err != nil {
		t.Fatal(err)
	}
	waitCalls(t, home, "slot-watchdog", 1)

	os.RemoveAll(inst)
	if err := Watch(context.Background(), dir, home, leaseA, 0); err != nil {
		t.Fatalf("the watchdog of a deleted VM: %v", err)
	}
	if calls(t, home, "stop") != 0 {
		t.Fatal("a watchdog stopped a VM that is gone")
	}
}

func TestStartingASlotStartsItsWatchdog(t *testing.T) {
	dir, home := stubLima(t)
	if _, err := newSlotVMs(dir, home).Start(context.Background(), slotSpec); err != nil {
		t.Fatal(err)
	}
	// The stand-in takes no lock, so it is started again after the VM is up; a real one is not.
	waitCalls(t, home, "slot-watchdog "+dir+" "+home+" "+leaseA, 2)
	if calls(t, home, "renewed") != 1 {
		t.Fatal("the VM started before it was renewed and its watchdog started")
	}
	fi, err := os.Stat(filepath.Join(home, SlotPrefix+leaseA, renewedFile))
	if err != nil || time.Since(fi.ModTime()) > time.Minute {
		t.Fatalf("a started VM isn't renewed: %v", err)
	}
	if _, err := (&SlotVMs{Dir: dir, Home: home}).Start(context.Background(), slotSpec); err == nil {
		t.Fatal("a slot VM started with no watchdog")
	}
}

func waitCalls(t *testing.T, home, prefix string, want int) {
	t.Helper()
	var b []byte
	for i := 0; i < 100; i++ {
		b, _ = os.ReadFile(filepath.Join(home, "calls"))
		n := 0
		for _, l := range strings.Split(string(b), "\n") {
			if l == prefix || strings.HasPrefix(l, prefix+" ") {
				n++
			}
		}
		if n == want {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("calls %q: want %d of %q", b, want, prefix)
}

func TestAnOldWatchdogLeavesAVMMadeAgainUnderItsName(t *testing.T) {
	old := watchdogEvery
	watchdogEvery = 10 * time.Millisecond
	defer func() { watchdogEvery = old }()
	dir, home := stubLima(t)
	inst := runningSlot(t, home)
	if err := newSlotVMs(dir, home).Renew(leaseA); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- Watch(context.Background(), dir, home, leaseA, time.Minute) }()
	time.Sleep(50 * time.Millisecond)
	os.RemoveAll(inst)
	runningSlot(t, home) // made again, not renewed yet
	select {
	case err := <-done:
		if err != nil || calls(t, home, "stop") != 0 || status(t, inst) != "Running" {
			t.Fatalf("the old watchdog acted on the new VM: %v, %d stops", err, calls(t, home, "stop"))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the old watchdog kept watching a VM made again")
	}
}
