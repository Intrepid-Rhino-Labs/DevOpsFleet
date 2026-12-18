package slots

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// fakeVMs is a VMs in memory. block, when set, holds each Start until its context ends.
type fakeVMs struct {
	mu      sync.Mutex
	vms     map[string]bool // id -> running
	starts  int
	deletes []string
	renews  []string
	fail    error
	block   bool
}

func (f *fakeVMs) Stop(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.vms[id]; ok {
		f.vms[id] = false
	}
	return nil
}

func (f *fakeVMs) Renew(id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.renews = append(f.renews, id)
	return nil
}

func (f *fakeVMs) List(context.Context) (map[string]bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[string]bool{}
	for id, r := range f.vms {
		out[id] = r
	}
	return out, nil
}

func (f *fakeVMs) Start(ctx context.Context, s Spec) (string, error) {
	f.mu.Lock()
	f.starts++
	fail, block := f.fail, f.block
	if fail == nil {
		f.vms[s.ID] = !block
	}
	f.mu.Unlock()
	if block {
		<-ctx.Done()
		return "", ctx.Err()
	}
	if fail != nil {
		return "", fail
	}
	return hostKey, nil
}

func (f *fakeVMs) Delete(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.vms, id)
	f.deletes = append(f.deletes, id)
	return nil
}

const hostKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKKK"

func newKeeper(vms *fakeVMs, leases ...Lease) (*Keeper, *Tracker) {
	tr := NewTracker()
	tr.Lend(lendAll)
	tr.Sync(leases)
	return &Keeper{VMs: vms, Leases: tr}, tr
}

func linuxLease(id string) Lease {
	return Lease{ID: id, Kind: KindLinux, State: "requested", Pubkey: holderPub, SSHPort: 4400, Size: &Size{2, 4, 20}}
}

func tickWait(k *Keeper) {
	k.Tick(context.Background())
	k.Wait()
}

func TestAVMThatFailsToStartEndsItsLeaseAfterThreeTries(t *testing.T) {
	old := retryAfter
	retryAfter = 0
	defer func() { retryAfter = old }()
	vms := &fakeVMs{vms: map[string]bool{}, fail: errors.New("no image")}
	k, tr := newKeeper(vms, linuxLease(idA))
	for i := 0; i < 2; i++ {
		tickWait(k)
		if got := states(tr)[idA]; got != Starting {
			t.Fatalf("after %d failed starts: %s", i+1, got)
		}
	}
	tickWait(k)
	r := tr.Reports()
	if len(r) != 1 || r[0].State != Ending || r[0].Why != "the slot's VM didn't start" {
		t.Fatalf("after three failed starts: %+v", r)
	}
	tickWait(k)
	if vms.starts != 3 {
		t.Fatalf("an ending lease's VM is started again: %d starts", vms.starts)
	}
}

func TestAReadyLeaseWhoseVMIsGoneEnds(t *testing.T) {
	vms := &fakeVMs{vms: map[string]bool{}}
	k, tr := newKeeper(vms, linuxLease(idA))
	tickWait(k)
	if got := states(tr)[idA]; got != Ready {
		t.Fatalf("got %s", got)
	}
	vms.vms[idA] = false // stopped, as after the Mac restarted: started again, same disk
	tickWait(k)
	if vms.starts != 2 || states(tr)[idA] != Ready {
		t.Fatalf("a stopped VM under a ready lease: %d starts, %s", vms.starts, states(tr)[idA])
	}
	delete(vms.vms, idA) // gone: made again it would be a new disk and host key
	tickWait(k)
	if r := tr.Reports(); r[0].State != Ending || r[0].Why != "the slot's VM is gone" || vms.starts != 2 {
		t.Fatalf("a ready lease whose VM is gone: %+v, %d starts", r, vms.starts)
	}
	if len(tr.Carried()) != 1 {
		t.Fatal("its holder keeps the notice the relay gives")
	}
}

func TestAStartInFlightForALeaseThatEndsIsStoppedAndItsVMDeleted(t *testing.T) {
	vms := &fakeVMs{vms: map[string]bool{}, block: true}
	k, tr := newKeeper(vms, linuxLease(idA))
	k.Tick(context.Background())
	tr.Sync(nil)
	tickWait(k)
	if len(vms.vms) != 0 || len(vms.deletes) != 1 {
		t.Fatalf("vms %v, deletes %v", vms.vms, vms.deletes)
	}
	if tr.Holding() {
		t.Fatal("the ended lease is held")
	}
}

func TestARecoveredLeaseWithoutItsVMWaitsForTheRelay(t *testing.T) {
	vms := &fakeVMs{vms: map[string]bool{}}
	k, tr := newKeeper(vms)
	tr.Recover([]string{idA, "../x"})
	tickWait(k)
	if vms.starts != 0 || states(tr)[idA] != Starting || len(tr.Reports()) != 1 {
		t.Fatalf("started a VM from no details: %d starts, %+v", vms.starts, tr.Reports())
	}
	tr.Sync([]Lease{linuxLease(idA)})
	tickWait(k)
	if states(tr)[idA] != Ready {
		t.Fatalf("got %+v", tr.Reports())
	}
}

func TestAVMThatCameUpAfterItsLeaseWentEndingIsNotCarried(t *testing.T) {
	vms := &fakeVMs{vms: map[string]bool{}}
	k, tr := newKeeper(vms, linuxLease(idA))
	tr.Lend(lendNone)
	tr.Started(idA, hostKey)
	tickWait(k)
	if len(tr.Carried()) != 0 || vms.starts != 0 {
		t.Fatalf("carried %+v, %d starts", tr.Carried(), vms.starts)
	}
}

func TestARestartedAgentKeepsItsLeasesUntilItReadsTheOffer(t *testing.T) {
	vms := &fakeVMs{vms: map[string]bool{idA: true}}
	tr := NewTracker() // as at startup: no offer read yet
	k := &Keeper{VMs: vms, Leases: tr}
	if err := k.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := states(tr)[idA]; got != Starting {
		t.Fatalf("before the first offer: %s", got)
	}
	tr.Lend(lendAll)
	l := linuxLease(idA)
	l.State, l.HostKey = "ready", hostKey
	tr.Sync([]Lease{l})
	tickWait(k)
	if got := states(tr)[idA]; got != Ready {
		t.Fatalf("a recovered lease: %s", got)
	}
}

func TestAVMMadeAgainUnderAReachableLeaseEndsIt(t *testing.T) {
	tr := NewTracker()
	tr.Lend(lendAll)
	tr.Sync([]Lease{linuxLease(idA)})
	tr.Started(idA, hostKey)
	tr.Started(idA, hostKey)
	if got := states(tr)[idA]; got != Ready {
		t.Fatalf("the same key again: %s", got)
	}
	tr.Started(idA, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNNN")
	r := tr.Reports()[0]
	if r.State != Ending || r.HostKey != hostKey || r.Why != "the slot's VM was made again" {
		t.Fatalf("a new key: %+v", r)
	}
}

func TestAStoppedVMFoundAtStartStartsOnlyIfTheRelayStillListsItsLease(t *testing.T) {
	vms := &fakeVMs{vms: map[string]bool{idA: false, idB: false}}
	tr := NewTracker()
	tr.Lend(lendAll)
	k := &Keeper{VMs: vms, Leases: tr}
	if err := k.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	tickWait(k)
	if vms.starts != 0 || len(vms.deletes) != 0 {
		t.Fatalf("acted before the relay was read: %d starts, deletes %v", vms.starts, vms.deletes)
	}
	b := linuxLease(idB)
	b.State, b.HostKey = "ready", hostKey
	tr.Sync([]Lease{b})
	tickWait(k)
	if len(vms.deletes) != 1 || vms.deletes[0] != idA {
		t.Fatalf("deletes: %v, want the VM whose lease the relay no longer lists", vms.deletes)
	}
	if !vms.vms[idB] || states(tr)[idB] != Ready {
		t.Fatalf("the VM of a lease the relay lists wasn't started again: %v %v", vms.vms, states(tr))
	}
}

func TestAVMTheWatchdogStoppedStaysStoppedWhileTheRelayIsAway(t *testing.T) {
	vms := &fakeVMs{vms: map[string]bool{}}
	k, tr := newKeeper(vms, linuxLease(idA))
	tickWait(k)
	tr.mu.Lock()
	tr.synced = time.Now().Add(-renewWithin)
	tr.mu.Unlock()
	vms.vms[idA] = false // the watchdog stopped it
	starts := vms.starts
	tickWait(k)
	if vms.starts != starts || vms.vms[idA] {
		t.Fatal("the keeper started again a VM its watchdog stopped, with the relay unheard")
	}
}

func TestWithTheWallDownEveryRunningVMStopsAtOnce(t *testing.T) {
	vms := &fakeVMs{vms: map[string]bool{}}
	k, tr := newKeeper(vms, linuxLease(idA))
	var wall error
	k.Guard = func(context.Context) error { return wall }
	tickWait(k)
	if !vms.vms[idA] || states(tr)[idA] != Ready {
		t.Fatalf("with the wall up: %v %v", vms.vms, states(tr))
	}
	wall = errors.New("pf is off")
	starts := vms.starts
	tickWait(k)
	if vms.vms[idA] {
		t.Fatal("a slot VM kept running with the wall down")
	}
	tickWait(k)
	if vms.starts != starts {
		t.Fatal("a slot VM started with the wall down")
	}
	wall = nil
	tickWait(k)
	if !vms.vms[idA] {
		t.Fatal("the VM of a held lease didn't start again once the wall was back")
	}
}

func TestVMsAreRenewedOnlyWhileTheRelaysListIsFresh(t *testing.T) {
	vms := &fakeVMs{vms: map[string]bool{}}
	k, tr := newKeeper(vms, linuxLease(idA))
	tickWait(k)
	tickWait(k)
	if len(vms.renews) != 1 || vms.renews[0] != idA {
		t.Fatalf("renews: %v, want one for the running VM", vms.renews)
	}
	tr.mu.Lock()
	tr.synced = time.Now().Add(-renewWithin)
	tr.mu.Unlock()
	tickWait(k)
	if len(vms.renews) != 1 {
		t.Fatalf("renewed with the relay unheard for %v: %v", renewWithin, vms.renews)
	}
	if !vms.vms[idA] {
		t.Fatal("the keeper itself stopped the VM; its watchdog does that")
	}
}
