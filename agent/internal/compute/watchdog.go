package compute

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

// WatchdogAfter is how long a slot VM runs without the agent renewing it before its watchdog stops
// it. It is the relay's LEASE_TTL: a lease outlives a relay outage as long as that, since its
// holder's renewals do, so a shorter wait would stop VMs whose leases survive one. Longer is not
// needed: the relay ends the leases of a Mac it hasn't heard from in 90 seconds, so once the agent
// has been stopped or cut off this long, no lease its VMs served is live.
const WatchdogAfter = 10 * time.Minute

var watchdogEvery = 30 * time.Second

const (
	renewedFile  = "fleet-renewed"       // in the instance folder; its time is the agent's last renewal
	watchdogLock = "fleet-watchdog.lock" // held by the VM's one watchdog for as long as it runs
)

// Renew records that the agent still holds lease id's VM, and starts its watchdog unless one runs.
func (s *SlotVMs) Renew(id string) error {
	name, err := slotName(id)
	if err != nil {
		return err
	}
	path := filepath.Join(s.home(), name, renewedFile)
	now := time.Now()
	if err := os.Chtimes(path, now, now); errors.Is(err, os.ErrNotExist) {
		err = os.WriteFile(path, nil, 0o600)
		if err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	return s.watch(id, name)
}

// watch starts name's watchdog, as a process in a session of its own so it outlives the agent and
// launchd's stop of it, unless one already holds the VM's lock.
func (s *SlotVMs) watch(id, name string) error {
	if s.Agent == "" {
		return errors.New("no fleet-agent to run the slot's watchdog")
	}
	held, err := lockHeld(filepath.Join(s.home(), name, watchdogLock))
	if err != nil || held {
		return err
	}
	c := exec.Command(s.Agent, "slot-watchdog", s.Dir, s.home(), id)
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := c.Start(); err != nil {
		return fmt.Errorf("starting the slot's watchdog: %w", err)
	}
	go c.Wait() // reaps it should it end while the agent runs
	return nil
}

// lockHeld says whether some process holds the lock at path.
func lockHeld(path string) (bool, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return false, err
	}
	defer f.Close() // and with it the lock this took, if it took one
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return true, nil
		}
		return false, err
	}
	return false, nil
}

// Watch is a slot VM's watchdog, `fleet-agent slot-watchdog`. It holds the VM's lock and stops the
// VM once the agent hasn't renewed it for after, as when the agent is stopped or can't reach the
// relay. It returns once it stopped the VM, when the VM is gone, or at once when another watchdog
// holds the lock. dir is Fleet's folder, whose pinned Lima stops the VM.
func Watch(ctx context.Context, dir, home, id string, after time.Duration) error {
	name, err := slotName(id)
	if err != nil {
		return err
	}
	inst := filepath.Join(home, name)
	f, err := os.OpenFile(filepath.Join(inst, watchdogLock), os.O_CREATE|os.O_RDWR, 0o600)
	if errors.Is(err, os.ErrNotExist) {
		return nil // the VM was deleted
	} else if err != nil {
		return err
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); errors.Is(err, syscall.EWOULDBLOCK) {
		return nil
	} else if err != nil {
		return err
	}
	held, err := f.Stat()
	if err != nil {
		return err
	}
	t := time.NewTicker(watchdogEvery)
	defer t.Stop()
	for {
		// A VM deleted and made again under the same name has a lock of its own, and a watchdog too.
		if now, err := os.Stat(filepath.Join(inst, watchdogLock)); err != nil || !os.SameFile(now, held) {
			return nil
		}
		fi, err := os.Stat(filepath.Join(inst, renewedFile))
		if err != nil || time.Since(fi.ModTime()) >= after {
			return stopSlot(ctx, dir, home, name)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}

func stopSlot(ctx context.Context, dir, home, name string) error {
	out, err := limaCmd(ctx, dir, home, "stop", name).CombinedOutput()
	if err == nil {
		return nil
	}
	if out2, err2 := limaCmd(ctx, dir, home, "stop", "--force", name).CombinedOutput(); err2 != nil {
		return fmt.Errorf("limactl stop: %v: %s; --force: %v: %s", err, tail(out), err2, tail(out2))
	}
	return nil
}
