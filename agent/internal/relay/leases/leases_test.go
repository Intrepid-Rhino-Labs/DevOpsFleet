package leases

import (
	"encoding/json"
	"strings"
	"testing"
)

const hostKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK0wmN/Cr3JXqmLW7u+g9pTh+wyqDHpSQEIQczXkVx9q"

func key(n int) string {
	return "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI" + strings.Repeat(string(rune('A'+n)), 43)
}

func js(t *testing.T, s string) any {
	t.Helper()
	var v any
	if err := json.Unmarshal([]byte(s), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

const (
	linuxBig   = `"linux": {"max_cpus": 16, "max_memory_gib": 32, "max_disk_gib": 400, "max_count": 4}`
	linuxSmall = `"linux": {"max_cpus": 8, "max_memory_gib": 16, "max_disk_gib": 200, "max_count": 4}`
	size       = `{"cpus": 4, "memory_gib": 8, "disk_gib": 60}`
)

// world is a state with three Macs, seen now, and two consumers, as fleet-api.py's tests set it up.
type world struct {
	t      *testing.T
	s      *State
	now    float64
	active []string
	checks *Consumer
	runner *Consumer
}

func newWorld(t *testing.T) *world {
	w := &world{t: t, s: &State{}, now: 1_000_000, active: []string{"big", "small", "mini"}}
	w.s.Normalize()
	w.report("big", `{"available": true, "kinds": {`+linuxBig+`}}`, "")
	w.report("small", `{"available": true, "kinds": {`+linuxSmall+`}}`, "")
	w.report("mini", `{"available": true, "kinds": {"macos": {"max_count": 2}}}`, "")
	w.checks = &Consumer{Name: "checks", Kinds: []string{"linux"}}
	w.runner = &Consumer{Name: "runners", Kinds: []string{"macos"}, OwnTeam: true}
	w.s.Consumers = []*Consumer{w.checks, w.runner}
	return w
}

// report applies a Mac's status: its offer, and its leases (a JSON list), or none when leases is "".
func (w *world) report(mid, offer, leases string) {
	st := map[string]any{"offer": js(w.t, offer)}
	if leases != "" {
		st["leases"] = js(w.t, leases)
	}
	w.s.ApplyReport(mid, st, w.now)
}

// seeAll reports every Mac's offer again, after the clock moved past the offline grace.
func (w *world) seeAll() {
	w.report("big", `{"available": true, "kinds": {`+linuxBig+`}}`, "")
	w.report("small", `{"available": true, "kinds": {`+linuxSmall+`}}`, "")
	w.report("mini", `{"available": true, "kinds": {"macos": {"max_count": 2}}}`, "")
}

func (w *world) lease(c *Consumer, kind, sz, pubkey string) (*Lease, error) {
	var s map[string]int
	if sz != "" {
		s = ParseSize(js(w.t, sz))
	}
	return w.s.Grant(c, kind, s, "check host", pubkey, w.active, w.now)
}

func (w *world) must(c *Consumer, kind, sz, pubkey string) *Lease {
	w.t.Helper()
	l, err := w.lease(c, kind, sz, pubkey)
	if err != nil {
		w.t.Fatal(err)
	}
	return l
}

func code(err error) int {
	if r, ok := err.(*Refusal); ok {
		return r.Code
	}
	return 0
}

func TestPlacementPicksTheMacWithTheMostRoom(t *testing.T) {
	w := newWorld(t)
	var placed []string
	for range 4 {
		placed = append(placed, w.must(w.checks, "linux", size, key(1)).MachineID)
	}
	// big has 32 GiB, small 16: big until its free memory falls below small's.
	if strings.Join(placed, ",") != "big,big,big,small" {
		t.Fatalf("placed %v", placed)
	}
	free := w.s.Free("big", "linux")
	if free["cpus"] != 4 || free["memory_gib"] != 8 || free["disk_gib"] != 220 || free["count"] != 1 {
		t.Fatalf("free = %v", free)
	}
}

func TestCapacityLimitsAreKept(t *testing.T) {
	w := newWorld(t)
	for _, big := range []string{`{"cpus": 17, "memory_gib": 1, "disk_gib": 1}`, `{"cpus": 1, "memory_gib": 33, "disk_gib": 1}`,
		`{"cpus": 1, "memory_gib": 1, "disk_gib": 401}`} {
		if _, err := w.lease(w.checks, "linux", big, key(1)); code(err) != 503 {
			t.Fatalf("%s: %v", big, err)
		}
	}
	tiny := `{"cpus": 1, "memory_gib": 1, "disk_gib": 1}`
	for range 8 { // max_count 4 on each Mac
		w.must(w.checks, "linux", tiny, key(1))
	}
	if _, err := w.lease(w.checks, "linux", tiny, key(1)); code(err) != 503 {
		t.Fatalf("a ninth: %v", err)
	}
	w.must(w.runner, "macos", "", key(3))
	w.must(w.runner, "macos", "", key(3))
	if _, err := w.lease(w.runner, "macos", "", key(3)); code(err) != 503 {
		t.Fatalf("two macOS guests at most: %v", err)
	}
}

func TestPortsAreUniqueAndInTheirOwnRange(t *testing.T) {
	w := newWorld(t)
	seen := map[int]bool{}
	for range 8 {
		seen[w.must(w.checks, "linux", `{"cpus": 1, "memory_gib": 1, "disk_gib": 1}`, key(1)).SSHPort] = true
	}
	for p := PortBase; p < PortBase+8; p++ {
		if !seen[p] {
			t.Fatalf("ports %v", seen)
		}
	}
}

func TestAKeyServesOneConsumer(t *testing.T) {
	w := newWorld(t)
	both := &Consumer{Name: "both", Kinds: []string{"linux", "macos"}, OwnTeam: true}
	w.must(w.checks, "linux", size, key(2))
	w.must(w.checks, "linux", size, key(2)) // the same consumer may reuse its key
	if _, err := w.lease(both, "linux", size, key(2)); code(err) != 409 {
		t.Fatalf("another consumer's key: %v", err)
	}
}

func TestAnUnavailableOrOfflineMacGetsNoLease(t *testing.T) {
	w := newWorld(t)
	w.report("big", `{"available": false, "kinds": {`+linuxBig+`}}`, "")
	w.now += OfflineGrace + 1 // small and mini aren't seen again
	w.report("big", `{"available": false, "kinds": {`+linuxBig+`}}`, "")
	if _, err := w.lease(w.checks, "linux", size, key(1)); code(err) != 503 {
		t.Fatalf("placed: %v", err)
	}
	w.report("small", `{"available": true, "kinds": {`+linuxSmall+`}}`, "")
	if l := w.must(w.checks, "linux", size, key(1)); l.MachineID != "small" {
		t.Fatalf("placed on %s", l.MachineID)
	}
}

func TestAKindItsOwnerDoesNotLendNowGetsNoLease(t *testing.T) {
	w := newWorld(t)
	w.active = []string{"big"}
	w.report("big", `{"available": true, "kinds": {"linux": {"max_cpus": 16, "max_memory_gib": 32, "max_disk_gib": 400,
		"max_count": 4, "available": false, "why_not": "on battery power"}, "macos": {"max_count": 2, "available": true}}}`, "")
	if _, err := w.lease(w.checks, "linux", size, key(1)); code(err) != 503 {
		t.Fatalf("linux placed: %v", err)
	}
	if l := w.must(w.runner, "macos", "", key(3)); l.MachineID != "big" {
		t.Fatalf("macOS on %s", l.MachineID)
	}
}

func TestAgentStatesMoveOnlyAlongAllowedTransitions(t *testing.T) {
	w := newWorld(t)
	l := w.must(w.checks, "linux", size, key(1))
	big := `{"available": true, "kinds": {` + linuxBig + `}}`
	rep := func(mid, state, extra string) {
		w.report(mid, big, `[{"id": "`+l.ID+`", "state": "`+state+`"`+extra+`}]`)
	}
	expect := func(state string) {
		t.Helper()
		if l.State != state {
			t.Fatalf("state %s, want %s", l.State, state)
		}
	}
	rep("big", "ready", `, "host_key": "`+hostKey+`"`) // requested -> ready skips starting
	expect("requested")
	rep("big", "ended", "") // the relay owns ended
	expect("requested")
	rep("small", "starting", "") // another Mac can't move it
	expect("requested")
	rep("big", "starting", "")
	expect("starting")
	rep("big", "ready", "") // ready needs the slot's host key
	expect("starting")
	rep("big", "ready", `, "host_key": "`+hostKey+`"`)
	expect("ready")
	if l.HostKey == nil || *l.HostKey != hostKey {
		t.Fatal("host key not kept")
	}
	if r := w.s.Reachable(w.active, w.now); r[l.SSHPort].Lease != l.ID {
		t.Fatalf("a ready lease isn't reachable: %v", r)
	}
	rep("big", "starting", "")
	expect("ready")
	rep("big", "ending", "")
	expect("ending")
	rep("big", "ready", `, "host_key": "`+hostKey+`"`)
	expect("ending")
	w.report("big", big, "[]")
	expect("ended")
	if *l.EndedReason != "ended by the Mac" {
		t.Fatal(*l.EndedReason)
	}
}

func (w *world) ready() *Lease {
	l := w.must(w.checks, "linux", size, key(1))
	big := `{"available": true, "kinds": {` + linuxBig + `}}`
	w.report("big", big, `[{"id": "`+l.ID+`", "state": "starting"}]`)
	w.report("big", big, `[{"id": "`+l.ID+`", "state": "ready", "host_key": "`+hostKey+`"}]`)
	return l
}

func TestEndingGivesTheHolderTheRelaysDeadline(t *testing.T) {
	w := newWorld(t)
	l := w.ready()
	big := `{"available": true, "kinds": {` + linuxBig + `}}`
	ending := `[{"id": "` + l.ID + `", "state": "ending"}]`
	w.report("big", big, ending)
	deadline := w.now + Notice
	if l.State != "ending" || *l.EndsAt != deadline {
		t.Fatalf("%s %v", l.State, l.EndsAt)
	}
	w.now += 60
	w.report("big", big, ending)
	if *l.EndsAt != deadline {
		t.Fatal("a later status moved the deadline")
	}
	if r := w.s.Reachable(w.active, w.now); r[l.SSHPort].Lease != l.ID {
		t.Fatal("the holder can't reach it during the notice")
	}
	renewBy := l.RenewBy
	if _, err := w.s.Change(w.checks, l.ID, true, w.now); code(err) != 409 || l.RenewBy != renewBy {
		t.Fatalf("renewing an ending lease: %v", err)
	}
	w.now = deadline - 1
	w.s.Sweep(w.active, w.now)
	if l.State != "ending" {
		t.Fatal("ended early")
	}
	w.now = deadline
	w.s.Sweep(w.active, w.now)
	if l.State != "ended" || *l.EndedReason != "ended by the Mac after its notice" {
		t.Fatalf("%s %v", l.State, l.EndedReason)
	}
}

func TestAnEndingLeaseIsKeptThroughItsNoticeEvenWhenRenewalFallsDue(t *testing.T) {
	w := newWorld(t)
	l := w.ready()
	w.now += TTL - 10
	w.report("big", `{"available": true, "kinds": {`+linuxBig+`}}`, `[{"id": "`+l.ID+`", "state": "ending"}]`)
	if l.RenewBy != *l.EndsAt {
		t.Fatal("the notice doesn't outlast renew_by")
	}
	w.now = *l.EndsAt - 1
	w.s.Sweep(w.active, w.now)
	if l.State != "ending" {
		t.Fatal(l.State)
	}
}

func TestALeaseTheMacDeclinesEndsWithItsReason(t *testing.T) {
	w := newWorld(t)
	a := w.must(w.checks, "linux", size, key(1))
	b := w.must(w.checks, "linux", size, key(2))
	started := w.must(w.checks, "linux", size, key(3))
	big := `{"available": true, "kinds": {` + linuxBig + `}}`
	w.report("big", big, `[{"id": "`+started.ID+`", "state": "starting"}]`)
	w.report("big", big, `[{"id": "`+a.ID+`", "state": "declined", "why": "linux slots aren't lent now: on battery power"},
		{"id": "`+b.ID+`", "state": "declined", "why": "a\u202eb"}, {"id": "`+started.ID+`", "state": "declined", "why": "too late"}]`)
	if *a.EndedReason != "declined by the Mac: linux slots aren't lent now: on battery power" {
		t.Fatal(*a.EndedReason)
	}
	if *b.EndedReason != "declined by the Mac" {
		t.Fatal("lookalike text was passed on")
	}
	if started.State != "starting" {
		t.Fatal("a lease already taken up was declined")
	}
}

func TestSweepsEndLeases(t *testing.T) {
	w := newWorld(t)
	l := w.must(w.checks, "linux", size, key(1))
	w.now += TTL - 1
	if _, err := w.s.Change(w.checks, l.ID, true, w.now); err != nil || l.RenewBy != w.now+TTL {
		t.Fatal("renew", err)
	}
	// renewed, but no Mac took it up
	w.now += StartGrace - TTL + 2
	w.s.Sweep(w.active, w.now)
	if *l.EndedReason != "the Mac never started it" {
		t.Fatal(*l.EndedReason)
	}

	w.seeAll()
	n := w.must(w.checks, "linux", size, key(1))
	w.report("big", `{"available": true, "kinds": {`+linuxBig+`}}`, `[{"id": "`+n.ID+`", "state": "starting"}]`)
	w.now += TTL + 1
	w.s.Sweep(w.active, w.now)
	if *n.EndedReason != "not renewed in time" {
		t.Fatal(*n.EndedReason)
	}
	if _, err := w.s.Change(w.checks, n.ID, true, w.now); code(err) != 409 {
		t.Fatal("an ended lease renewed")
	}
	w.now += EndedKeep
	w.s.Sweep(w.active, w.now)
	if len(w.s.Leases) != 0 {
		t.Fatal("ended leases weren't forgotten")
	}

	w.seeAll()
	gone := w.must(w.checks, "linux", size, key(1))
	w.s.Sweep([]string{"small"}, w.now)
	if *gone.EndedReason != "the Mac left the fleet" {
		t.Fatal(*gone.EndedReason)
	}
	mac := w.must(w.runner, "macos", "", key(3))
	w.runner.OwnTeam = false
	w.s.Sweep(w.active, w.now)
	if *mac.EndedReason != "its consumer may not hold this kind of slot" {
		t.Fatal(*mac.EndedReason)
	}
}

func TestALeaseEndsWhenItsMacGoesOffline(t *testing.T) {
	w := newWorld(t)
	l := w.must(w.checks, "linux", size, key(1))
	w.now += OfflineGrace // a short drop keeps the lease
	w.s.MacOffline("big", w.now)
	if l.State != "requested" {
		t.Fatal(l.State)
	}
	w.now++
	w.s.MacOffline("big", w.now)
	if *l.EndedReason != "the Mac went offline" {
		t.Fatal(*l.EndedReason)
	}
}

func TestAStartedLeaseTheAgentDropsEndsAndAnOldAgentChangesNothing(t *testing.T) {
	w := newWorld(t)
	l := w.must(w.checks, "linux", size, key(1))
	big := `{"available": true, "kinds": {` + linuxBig + `}}`
	w.report("big", big, "[]") // not taken up yet: it still waits
	if l.State != "requested" {
		t.Fatal(l.State)
	}
	w.report("big", big, `[{"id": "`+l.ID+`", "state": "starting"}]`)
	w.report("big", big, "") // an agent before slots: no leases list
	if l.State != "starting" {
		t.Fatal(l.State)
	}
	w.report("big", big, "[]")
	if *l.EndedReason != "the Mac stopped running it" {
		t.Fatal(*l.EndedReason)
	}
}

func TestReachableLeavesOutSharedKeysAndPortsAndLapsedLeases(t *testing.T) {
	w := newWorld(t)
	l := w.ready()
	if r := w.s.Reachable(w.active, w.now); len(r) != 1 || r[l.SSHPort].Key != key(1) || r[l.SSHPort].MachineID != "big" {
		t.Fatalf("reachable = %v", r)
	}
	if r := w.s.Reachable(w.active, l.RenewBy+1); len(r) != 0 {
		t.Fatal("a lease past renew_by is reachable")
	}
	if r := w.s.Reachable([]string{"small"}, w.now); len(r) != 0 {
		t.Fatal("a lease on a Mac that left is reachable")
	}
	// A hand-edited file where two consumers' leases share a key: neither is reachable.
	other := *l
	other.ID, other.SSHPort, other.Holder.Consumer = "ffffffffffffffff", l.SSHPort+1, "other"
	w.s.Leases = append(w.s.Leases, &other)
	if r := w.s.Reachable(w.active, w.now); len(r) != 0 {
		t.Fatalf("a key two consumers share is reachable: %v", r)
	}
}

func TestOffers(t *testing.T) {
	o := ParseOffer(js(t, `{"available": true, "kinds": {`+linuxBig+`}}`))
	if o == nil || !o.Kinds["linux"].Available || o.Kinds["linux"].Max["max_cpus"] != 16 {
		t.Fatalf("a kind takes the offer's availability: %+v", o)
	}
	o = ParseOffer(js(t, `{"available": true, "kinds": {"macos": {"max_count": 1, "isolation": "user", "available": false, "why_not": "on battery"}}}`))
	if o == nil || o.Kinds["macos"].Available || *o.Kinds["macos"].WhyNot != "on battery" || len(o.Kinds["macos"].Max) != 1 {
		t.Fatalf("macOS offer: %+v", o)
	}
	b, _ := json.Marshal(o)
	var back Offer
	if json.Unmarshal(b, &back) != nil || back.Kinds["macos"].Max["max_count"] != 1 || *back.Kinds["macos"].WhyNot != "on battery" {
		t.Fatalf("round trip: %s", b)
	}
	for _, bad := range []string{`null`, `{}`, `[]`, `{"kinds": {}, "available": true}`,
		`{"available": "yes", "kinds": {` + linuxBig + `}}`,
		`{"available": true, "kinds": {` + linuxBig + `, "windows": {}}}`,
		`{"available": true, "kinds": {"linux": {"max_cpus": 0, "max_memory_gib": 32, "max_disk_gib": 400, "max_count": 4}}}`,
		`{"available": true, "kinds": {"linux": {"max_cpus": true, "max_memory_gib": 32, "max_disk_gib": 400, "max_count": 4}}}`,
		`{"available": true, "kinds": {"linux": {"max_cpus": 16, "max_memory_gib": 32, "max_disk_gib": 400}}}`,
		`{"available": true, "kinds": {"macos": {"max_count": 3}}}`, `{"available": true, "kinds": {"macos": {"max_count": "1"}}}`,
		`{"available": true, "why_not": "x\n", "kinds": {` + linuxBig + `}}`,
		`{"available": true, "kinds": {"linux": {"max_cpus": 16, "max_memory_gib": 32, "max_disk_gib": 400, "max_count": 4, "available": "no"}}}`,
		`{"available": true, "kinds": {"linux": {"max_cpus": 16, "max_memory_gib": 32, "max_disk_gib": 400, "max_count": 4, "available": false, "why_not": "` + strings.Repeat("x", 65) + `"}}}`,
	} {
		if ParseOffer(js(t, bad)) != nil {
			t.Errorf("%s was taken", bad)
		}
	}
}

func TestSizes(t *testing.T) {
	if s := ParseSize(js(t, size)); s["cpus"] != 4 || s["disk_gib"] != 60 {
		t.Fatal(s)
	}
	for _, bad := range []string{`null`, `{"cpus": 4}`, `{"cpus": 0, "memory_gib": 8, "disk_gib": 60}`,
		`{"cpus": "4", "memory_gib": 8, "disk_gib": 60}`, `{"cpus": 4, "memory_gib": 8, "disk_gib": 60, "gpus": 1}`,
		`{"cpus": 4.5, "memory_gib": 8, "disk_gib": 60}`} {
		if ParseSize(js(t, bad)) != nil {
			t.Errorf("%s was taken", bad)
		}
	}
}

func TestConsumerKeysAreComparedByHash(t *testing.T) {
	s := &State{}
	s.Normalize()
	k := NewKey()
	if !APIKey.MatchString(k) {
		t.Fatalf("key %q", k)
	}
	s.Consumers = []*Consumer{{Name: "checks", APIKeySHA256: KeyHash(k)}}
	if c := s.ByKey(k); c == nil || c.Name != "checks" {
		t.Fatal("not found by its key")
	}
	if s.ByKey(NewKey()) != nil || s.ByKey(strings.Repeat("x", 43)) != nil || s.ByKey("") != nil {
		t.Fatal("found by another key")
	}
}
