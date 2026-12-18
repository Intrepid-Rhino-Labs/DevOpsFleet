package slots

import (
	"context"
	"log"
	"sync"
	"time"
)

// VMs are the slot VMs on this Mac, one per lease, known by the lease's id.
type VMs interface {
	// List is every slot VM that exists, and whether it runs.
	List(ctx context.Context) (map[string]bool, error)
	// Start makes the VM if it doesn't exist and starts it if it doesn't run, and returns its SSH
	// host key. Starting a running VM only reads the key.
	Start(ctx context.Context, s Spec) (hostKey string, err error)
	// Delete removes the VM and its disk; one that doesn't exist is already deleted.
	Delete(ctx context.Context, id string) error
	// Renew tells the VM's watchdog that its lease is still held, so it keeps the VM running.
	Renew(id string) error
	// Stop stops the VM and keeps its disk.
	Stop(ctx context.Context, id string) error
}

// renewWithin is how recently the relay's lease list must have been read for the keeper to renew
// the VMs of the leases on it. The loop reads it every 15 seconds, so this rides out a few misses.
const renewWithin = 2 * time.Minute

// startTries is how many failed starts end a lease, and retryAfter how long a failed start waits.
const startTries = 3

var retryAfter = 30 * time.Second

// Keeper makes the slot VMs match the leases held: each lease held has its VM, and a VM whose lease
// isn't held is deleted. Each Tick compares what exists with what is held, so a restart or a crash
// at any step converges on the next one.
type Keeper struct {
	VMs    VMs
	Leases *Tracker
	// Guard, when set, says why slot VMs may not run now, or nil. While it does, every running slot
	// VM is stopped at once: its lease's notice is no time to leave a holder on the Mac's networks.
	Guard func(context.Context) error

	mu       sync.Mutex
	starting map[string]*start
	failed   map[string]failure
	listErr  string
	renewErr string
	guardErr string
}

type start struct {
	cancel context.CancelFunc
	done   chan struct{}
}

type failure struct {
	tries int
	at    time.Time
}

// Recover holds a lease for each slot VM that exists, before the relay's list is read, so the
// agent that restarts reports them and the relay doesn't end them as gone. A stopped one, as its
// watchdog leaves it once the agent was gone too long, or as a restart of the Mac leaves it, starts
// again only if the relay still lists its lease, and is deleted once the relay's list shows it isn't.
func (k *Keeper) Recover(ctx context.Context) error {
	have, err := k.VMs.List(ctx)
	if err != nil {
		return err
	}
	ids := make([]string, 0, len(have))
	for id := range have {
		ids = append(ids, id)
	}
	k.Leases.Recover(ids)
	return nil
}

// Tick starts the VMs of starting leases, starts again a VM that stopped under a lease its holder
// can reach, ends a lease whose reachable VM is gone, and deletes every VM no lease holds.
func (k *Keeper) Tick(ctx context.Context) {
	have, err := k.VMs.List(ctx)
	k.mu.Lock()
	if err != nil {
		if err.Error() != k.listErr {
			log.Printf("slots: listing slot VMs: %v", err)
		}
		k.listErr = err.Error()
		k.mu.Unlock()
		return
	}
	k.listErr = ""
	k.mu.Unlock()
	if !k.guarded(ctx, have) {
		return
	}

	wanted := map[string]bool{}
	// Only a lease the relay listed lately renews or starts a VM: with the relay out of reach, the
	// watchdog stops the VMs, and nothing here starts them again until the relay says so.
	fresh := time.Since(k.Leases.Synced()) < renewWithin
	for _, w := range k.Leases.Wanted() {
		wanted[w.ID] = true
		running, exists := have[w.ID]
		if running && fresh {
			k.renew(w.ID)
		}
		switch {
		case !fresh:
		case w.State == Starting && (exists || w.Pubkey != ""): // a recovered lease waits for its details
			k.start(ctx, w.Spec)
		case w.HostKey != "" && !exists:
			k.Leases.Fail(w.ID, "the slot's VM is gone")
		case w.HostKey != "" && !running:
			k.start(ctx, w.Spec)
		}
	}
	// A start in flight for a lease no longer held may make its VM after the list was read.
	unwanted := map[string]bool{}
	for id := range have {
		unwanted[id] = !wanted[id]
	}
	k.mu.Lock()
	for id := range k.starting {
		unwanted[id] = !wanted[id]
	}
	for id := range k.failed {
		if !wanted[id] {
			delete(k.failed, id)
		}
	}
	k.mu.Unlock()
	for id, gone := range unwanted {
		if gone {
			k.remove(ctx, id)
		}
	}
}

// guarded is whether slot VMs may run now. When the guard says they may not, it stops every running
// one and every start in flight.
func (k *Keeper) guarded(ctx context.Context, have map[string]bool) bool {
	if k.Guard == nil {
		return true
	}
	err := k.Guard(ctx)
	k.mu.Lock()
	why := ""
	if err != nil {
		why = err.Error()
	}
	if why != "" && why != k.guardErr {
		log.Printf("slots: stopping every slot VM: %s", why)
	}
	k.guardErr = why
	var starts []*start
	if err != nil {
		for _, st := range k.starting {
			starts = append(starts, st)
		}
	}
	k.mu.Unlock()
	if err == nil {
		return true
	}
	for _, st := range starts {
		st.cancel()
		<-st.done
	}
	for id, running := range have {
		if running {
			if err := k.VMs.Stop(ctx, id); err != nil {
				log.Printf("slots: stopping the VM of lease %s: %v", id, err)
			}
		}
	}
	return false
}

// renew renews id's VM, logging a failure once until it changes.
func (k *Keeper) renew(id string) {
	err := k.VMs.Renew(id)
	k.mu.Lock()
	defer k.mu.Unlock()
	if err != nil && err.Error() != k.renewErr {
		log.Printf("slots: renewing the VM of lease %s: %v", id, err)
	}
	k.renewErr = ""
	if err != nil {
		k.renewErr = err.Error()
	}
}

// start runs one start of s's VM in the background, unless one runs or the last failed too lately.
func (k *Keeper) start(ctx context.Context, s Spec) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.starting == nil {
		k.starting, k.failed = map[string]*start{}, map[string]failure{}
	}
	if k.starting[s.ID] != nil || time.Since(k.failed[s.ID].at) < retryAfter {
		return
	}
	sctx, cancel := context.WithCancel(ctx)
	st := &start{cancel: cancel, done: make(chan struct{})}
	k.starting[s.ID] = st
	go func() {
		defer close(st.done)
		defer cancel()
		key, err := k.VMs.Start(sctx, s)
		k.mu.Lock()
		delete(k.starting, s.ID)
		if err == nil {
			delete(k.failed, s.ID)
			k.mu.Unlock()
			k.Leases.Started(s.ID, key)
			return
		}
		f := k.failed[s.ID]
		f.tries, f.at = f.tries+1, time.Now()
		k.failed[s.ID] = f
		k.mu.Unlock()
		if sctx.Err() != nil {
			return
		}
		log.Printf("slots: starting the VM of lease %s (try %d): %v", s.ID, f.tries, err)
		if f.tries >= startTries {
			k.Leases.Fail(s.ID, "the slot's VM didn't start")
		}
	}()
}

// remove stops a start of id's VM, waits for it, then deletes the VM.
func (k *Keeper) remove(ctx context.Context, id string) {
	k.mu.Lock()
	st := k.starting[id]
	k.mu.Unlock()
	if st != nil {
		st.cancel()
		<-st.done
	}
	if err := k.VMs.Delete(ctx, id); err != nil {
		log.Printf("slots: deleting the VM of lease %s: %v", id, err)
		return
	}
	log.Printf("slots: deleted the VM of lease %s", id)
}

// Wait waits for every start in flight to end.
func (k *Keeper) Wait() {
	k.mu.Lock()
	var dones []chan struct{}
	for _, s := range k.starting {
		dones = append(dones, s.done)
	}
	k.mu.Unlock()
	for _, d := range dones {
		<-d
	}
}

// Run ticks now and every `every` until ctx ends.
func (k *Keeper) Run(ctx context.Context, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		k.Tick(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
