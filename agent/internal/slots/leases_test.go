package slots

import (
	"reflect"
	"testing"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/config"
)

const (
	holderPub = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHH"
	idA       = "aaaaaaaaaaaaaaaa"
	idB       = "bbbbbbbbbbbbbbbb"
)

// lent is an offer of both kinds, each lent or not; lendAll lends both and lendNone offers nothing.
func lent(linux, macos bool) *Offer {
	o := &Offer{}
	o.Kinds.Linux = &LinuxKind{config.LinuxCaps{MaxCPUs: 16, MaxMemoryGiB: 32, MaxDiskGiB: 400, MaxCount: 4}, Lending{Available: linux}}
	o.Kinds.MacOS = &MacOSKind{config.MacOSCaps{MaxCount: 2}, Lending{Available: macos}}
	if !macos {
		o.Kinds.MacOS.WhyNot = "outside the owner's hours"
	}
	o.Available = linux || macos
	return o
}

var (
	lendAll  = lent(true, true)
	lendNone *Offer
)

func states(tr *Tracker) map[string]State {
	out := map[string]State{}
	for _, r := range tr.Reports() {
		out[r.ID] = r.State
	}
	return out
}

func TestAMacOSLeaseIsWantedWithItsKindAndCarriedOnceReady(t *testing.T) {
	tr := NewTracker()
	tr.Lend(lendAll)
	tr.Sync([]Lease{{ID: idA, Kind: KindMacOS, State: "requested", Pubkey: holderPub, SSHPort: 4401}})
	want := []Want{{Spec: Spec{ID: idA, Kind: KindMacOS, Pubkey: holderPub}, State: Starting}}
	if got := tr.Wanted(); !reflect.DeepEqual(got, want) {
		t.Fatalf("wanted %+v", got)
	}
	tr.Started(idA, holderPub)
	if got := tr.Carried(); !reflect.DeepEqual(got, []Carry{{ID: idA, Port: 4401, HostKey: holderPub}}) {
		t.Fatalf("carried %+v", got)
	}
}

func TestAMacOSLeaseTheMacCantRunIsDeclined(t *testing.T) {
	tr := NewTracker()
	tr.Lend(lendAll)
	small := &Size{CPUs: 2, MemoryGiB: 2, DiskGiB: 60}
	tr.Sync([]Lease{
		{ID: idA, Kind: KindMacOS, State: "requested", Pubkey: holderPub, Size: small},
		{ID: idB, Kind: KindMacOS, State: "requested", Pubkey: "ssh-rsa AAAA"},
	})
	if s := states(tr); s[idA] != Declined || s[idB] != Declined {
		t.Fatalf("got %+v", tr.Reports())
	}
}

// A third macOS lease beside two held is declined: Apple's license allows two guests per Mac.
func TestAThirdMacOSLeaseIsDeclined(t *testing.T) {
	tr := NewTracker()
	o := lent(true, true)
	o.Kinds.MacOS.MaxCount = MacOSMaxCount
	tr.Lend(o)
	const idC = "cccccccccccccccc"
	tr.Sync([]Lease{
		{ID: idA, Kind: KindMacOS, State: "requested", Pubkey: holderPub},
		{ID: idB, Kind: KindMacOS, State: "requested", Pubkey: holderPub},
		{ID: idC, Kind: KindMacOS, State: "requested", Pubkey: holderPub},
	})
	if s := states(tr); s[idA] != Starting || s[idB] != Starting || s[idC] != Declined {
		t.Fatalf("got %+v", tr.Reports())
	}
}

// After a restart, a lease recovered from its VM has no kind until the relay lists it, so an offer
// that lends only macOS doesn't end a recovered macOS lease as a linux one.
func TestARecoveredLeaseKeepsUntilTheRelaySaysItsKind(t *testing.T) {
	tr := NewTracker()
	tr.Recover([]string{idA})
	tr.Lend(lent(false, true))
	if s := states(tr)[idA]; s != Starting {
		t.Fatalf("recovered lease went %s before its kind was known", s)
	}
	tr.Sync([]Lease{{ID: idA, Kind: KindMacOS, State: "starting", Pubkey: holderPub}})
	if s := states(tr)[idA]; s != Starting || tr.Wanted()[0].Kind != KindMacOS {
		t.Fatalf("got %+v", tr.Reports())
	}
}

func TestTrackerTakesUpNewLeasesAndDropsEndedOnes(t *testing.T) {
	tr := NewTracker()
	if r := tr.Reports(); r == nil || len(r) != 0 {
		t.Fatalf("an empty tracker reports an empty list, not null: %#v", r)
	}
	tr.Lend(lendAll)
	tr.Sync([]Lease{
		{ID: idB, Kind: KindLinux, State: "requested", Pubkey: holderPub, Size: &Size{4, 8, 60}, Holder: Holder{Consumer: "checks", Label: "host-1"}, GrantedAt: 1795000000.5},
		{ID: idA, Kind: KindMacOS, State: "requested", Pubkey: holderPub},
		{ID: "../x", Kind: KindLinux},
	})
	got := tr.Reports()
	if len(got) != 2 || got[0].ID != idA || got[1].ID != idB || got[0].State != Starting || got[1].State != Starting {
		t.Fatalf("got %+v", got)
	}
	if got[1].Holder != (Holder{Consumer: "checks", Label: "host-1"}) || !got[1].GrantedAt.Equal(time.Unix(1795000000, 5e8)) || got[1].Kind != KindLinux {
		t.Fatalf("holder and age: %+v", got[1])
	}
	tr.Sync([]Lease{{ID: idB, Kind: KindLinux, State: "starting"}})
	if got := states(tr); !reflect.DeepEqual(got, map[string]State{idB: Starting}) {
		t.Fatalf("a lease the relay no longer lists must be dropped: %+v", got)
	}
	tr.Sync(nil)
	if tr.Holding() {
		t.Fatalf("got %+v", tr.Reports())
	}
}

// endingBy is a lease as the relay lists it once it has applied the Mac's move to ending.
func endingBy(id, kind string, deadline time.Time) Lease {
	at := float64(deadline.UnixNano()) / 1e9
	return Lease{ID: id, Kind: kind, State: "ending", EndsAt: &at}
}

func TestAnEndingLeaseIsHeldUntilTheRelayEndsIt(t *testing.T) {
	tr := NewTracker()
	tr.Lend(lendAll)
	listed := []Lease{{ID: idA, Kind: KindLinux, State: "starting"}, {ID: idB, Kind: KindMacOS, State: "starting"}}
	tr.Sync(listed)

	t0 := noon.Add(time.Minute)
	tr.Lend(lent(false, true))
	r := tr.Reports()
	if r[0].State != Ending || r[0].EndsAt != nil {
		t.Fatalf("the linux lease is ending, with no deadline until the relay gives one: %+v", r[0])
	}
	if r[1].State != Starting || r[1].EndsAt != nil {
		t.Fatalf("the macOS lease is still lent: %+v", r[1])
	}

	// The relay hasn't seen the move yet: however long that takes, the Mac keeps the lease.
	tr.Lend(lent(false, true))
	tr.Sync(listed)
	if got := states(tr); !reflect.DeepEqual(got, map[string]State{idA: Ending, idB: Starting}) {
		t.Fatalf("let go before the relay acknowledged the ending: %+v", got)
	}

	// The relay applied it and gave a deadline. Lent again during the notice, it still ends then.
	deadline := t0.Add(time.Hour + 5*time.Minute)
	acked := []Lease{endingBy(idA, KindLinux, deadline), listed[1]}
	tr.Lend(lendAll)
	tr.Sync(acked)
	if got := tr.Reports()[0]; got.State != Ending || got.EndsAt == nil || !got.EndsAt.Equal(deadline) {
		t.Fatalf("during the notice: %+v", got)
	}

	// Past the deadline by this Mac's clock, which may run fast: the relay's clock decides.
	tr.Lend(lendAll)
	tr.Sync(acked)
	if got := states(tr); !reflect.DeepEqual(got, map[string]State{idA: Ending, idB: Starting}) {
		t.Fatalf("let go while the relay still lists it: %+v", got)
	}
	tr.Sync(listed[1:])
	if got := states(tr); !reflect.DeepEqual(got, map[string]State{idB: Starting}) {
		t.Fatalf("the relay ended it: %+v", got)
	}
}

func TestEveryLeaseEndsWhenNothingIsLent(t *testing.T) {
	tr := NewTracker()
	tr.Lend(lendAll)
	tr.Sync([]Lease{{ID: idA, Kind: KindLinux}, {ID: idB, Kind: KindMacOS}})
	tr.Lend(lendNone)
	if got := states(tr); !reflect.DeepEqual(got, map[string]State{idA: Ending, idB: Ending}) {
		t.Fatalf("got %+v", got)
	}
	deadline := noon.Add(5 * time.Minute)
	acked := []Lease{endingBy(idA, KindLinux, deadline), endingBy(idB, KindMacOS, deadline)}
	tr.Sync(acked)
	if !tr.Holding() {
		t.Fatal("let go while the relay still lists them")
	}
	tr.Sync(nil)
	if tr.Holding() {
		t.Fatalf("still held: %+v", tr.Reports())
	}
}

func TestALeaseTheRelayListsAsEndingIsTakenUpWithItsDeadline(t *testing.T) {
	tr := NewTracker() // as after the agent restarts during a notice
	tr.Lend(lendAll)
	deadline := noon.Add(3 * time.Minute)
	tr.Sync([]Lease{endingBy(idA, KindLinux, deadline)})
	if r := tr.Reports(); len(r) != 1 || r[0].State != Ending || !r[0].EndsAt.Equal(deadline) {
		t.Fatalf("got %+v", r)
	}
}

func TestANewLeaseIsTakenUpOnlyWithinTheCurrentOfferAndItsCaps(t *testing.T) {
	const idC, idD, idE = "cccccccccccccccc", "dddddddddddddddd", "eeeeeeeeeeeeeeee"
	o := lent(true, false)
	o.Kinds.Linux.LinuxCaps = config.LinuxCaps{MaxCPUs: 8, MaxMemoryGiB: 16, MaxDiskGiB: 100, MaxCount: 2}
	tr := NewTracker()
	tr.Lend(o)
	granted := []Lease{
		{ID: idA, Kind: KindLinux, State: "requested", Pubkey: holderPub, Size: &Size{CPUs: 4, MemoryGiB: 8, DiskGiB: 50}},
		{ID: idB, Kind: KindLinux, State: "requested", Size: &Size{CPUs: 4, MemoryGiB: 8, DiskGiB: 60}},
		{ID: idC, Kind: KindMacOS, State: "requested"},
		{ID: idD, Kind: KindLinux, State: "requested"},
		{ID: idE, Kind: KindLinux, State: "starting", Size: &Size{CPUs: 8, MemoryGiB: 16, DiskGiB: 100}},
	}
	tr.Sync(granted)
	got := map[string]Report{}
	for _, r := range tr.Reports() {
		got[r.ID] = r
	}
	want := map[string][2]string{
		idA: {"starting", ""},
		idB: {"declined", "no room for this linux slot"},
		idC: {"declined", "outside the owner's hours"},
		idD: {"declined", "no room for this linux slot"},
		idE: {"starting", ""}, // taken up before, as by an agent that restarted: not this Mac's to decline
	}
	for id, w := range want {
		if r := got[id]; string(r.State) != w[0] || r.Why != w[1] {
			t.Errorf("%s: got %s %q, want %s %q", id, r.State, r.Why, w[0], w[1])
		}
	}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}

	// Room opens and macOS is lent again, but a declined lease stays declined until the relay ends it.
	tr.Lend(lent(true, true))
	tr.Sync(granted[1:3])
	if got := states(tr); !reflect.DeepEqual(got, map[string]State{idB: Declined, idC: Declined}) {
		t.Fatalf("got %+v", got)
	}
	tr.Sync(nil)
	if tr.Holding() || len(tr.Reports()) != 0 {
		t.Fatalf("a declined lease the relay ended is forgotten: %+v", tr.Reports())
	}
}

func TestALeaseGrantedWhileNothingIsOfferedIsDeclined(t *testing.T) {
	tr := NewTracker()
	tr.Lend(lendNone)
	tr.Sync([]Lease{{ID: idA, Kind: KindLinux, State: "requested", Size: &Size{1, 1, 1}}})
	r := tr.Reports()
	if len(r) != 1 || r[0].State != Declined || r[0].Why != "this Mac offers no slots now" {
		t.Fatalf("got %+v", r)
	}
	if tr.Holding() {
		t.Fatal("a declined lease is not held")
	}
}
