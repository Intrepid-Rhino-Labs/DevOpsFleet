package slots

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/config"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/offers"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/term"
)

func TestFetchSendsTheAgentKey(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/agent/leases" || r.Header.Get(term.AgentKeyHeader) != "the-key" {
			http.Error(w, `{"error":"an agent key is required"}`, http.StatusUnauthorized)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"machine_id": "big", "leases": []map[string]any{{
			"id": idA, "kind": "linux", "size": map[string]int{"cpus": 4, "memory_gib": 8, "disk_gib": 60},
			"holder": map[string]string{"consumer": "checks", "label": "host-1"}, "granted_at": 1795000000.25,
			"ssh_port": 4400, "state": "ending", "ends_at": 1795000300}}, "offered": true})
	}))
	defer srv.Close()
	got, err := Fetch(context.Background(), srv.Client(), srv.URL+"/", "the-key")
	if err != nil || len(got.Leases) != 1 || !got.Offered {
		t.Fatalf("got %+v, %v", got, err)
	}
	if l := got.Leases[0]; l.ID != idA || l.SSHPort != 4400 || l.Size.MemoryGiB != 8 || l.Holder.Consumer != "checks" ||
		l.GrantedAt != 1795000000.25 || l.EndsAt == nil || *l.EndsAt != 1795000300 {
		t.Fatalf("got %+v", l)
	}
	if _, err := Fetch(context.Background(), srv.Client(), srv.URL, "wrong"); err == nil {
		t.Fatal("a refused read must be an error")
	}
}

// mac is a stand-in Mac and relay that a test drives tick by tick.
type mac struct {
	offer   *config.Offer
	paused  bool
	badRead bool
	facts   offers.Facts
	relay   []Lease
	offered bool
	down    bool
	fetches int
}

func (m *mac) loop() *Loop {
	return &Loop{
		Owner: func() (*config.Offer, bool, error) {
			if m.badRead {
				return nil, false, errors.New("config.json unreadable")
			}
			return m.offer, m.paused, nil
		},
		Facts: func() offers.Facts { return m.facts },
		Fetch: func(context.Context) (Listing, error) {
			m.fetches++
			if m.down {
				return Listing{}, errors.New("relay away")
			}
			return Listing{Leases: m.relay, Offered: m.offered}, nil
		},
		Leases: NewTracker(),
		Now:    func() time.Time { return m.facts.Now },
	}
}

func (m *mac) at(d time.Duration) { m.facts.Now = noon.Add(d) }

func TestUnpluggingEndsLeasesWithNotice(t *testing.T) {
	m := &mac{
		offer: &config.Offer{Linux: &config.LinuxOffer{LinuxCaps: linuxCaps, Rules: config.Rules{OnPower: true}}},
		facts: onAC(noon),
		relay: []Lease{{ID: idA, Kind: KindLinux, State: "requested", Pubkey: holderPub, Size: &Size{4, 8, 60}}},
	}
	l := m.loop()
	ctx := context.Background()
	l.Tick(ctx)
	if !l.Offer().Available || !holdsOnly(l.Leases, idA, Starting) {
		t.Fatalf("on AC: %+v %+v", l.Offer(), l.Leases.Reports())
	}

	m.facts.Power = offers.PowerBattery
	m.at(time.Minute)
	l.Tick(ctx)
	if l.Offer().Available || l.Offer().WhyNot != "on battery power" || !holdsOnly(l.Leases, idA, Ending) {
		t.Fatalf("unplugged: %+v %+v", l.Offer(), l.Leases.Reports())
	}
	deadline := noon.Add(6 * time.Minute)
	m.relay = []Lease{endingBy(idA, KindLinux, deadline)}
	m.facts.Power = offers.PowerAC // plugged in again: the notice already given stands
	m.at(6*time.Minute - time.Second)
	l.Tick(ctx)
	if !l.Offer().Available || !holdsOnly(l.Leases, idA, Ending) {
		t.Fatalf("plugged in during the notice: %+v", l.Leases.Reports())
	}
	m.at(7 * time.Minute)
	l.Tick(ctx)
	if !holdsOnly(l.Leases, idA, Ending) {
		t.Fatalf("held while the relay lists it: %+v", l.Leases.Reports())
	}
	m.relay = []Lease{}
	l.Tick(ctx)
	if l.Leases.Holding() {
		t.Fatalf("after the relay ended it: %+v", l.Leases.Reports())
	}
}

func TestPauseAndBadSettingsEndLeasesWithNotice(t *testing.T) {
	for name, edit := range map[string]func(*mac){
		"paused":           func(m *mac) { m.paused = true },
		"settings removed": func(m *mac) { m.offer = nil },
		"settings broken":  func(m *mac) { m.offer.Linux.MaxCPUs = 0 },
		"config unread":    func(m *mac) { m.badRead = true },
	} {
		m := &mac{
			offer: &config.Offer{Linux: &config.LinuxOffer{LinuxCaps: linuxCaps}},
			facts: onAC(noon),
			relay: []Lease{{ID: idA, Kind: KindLinux, State: "starting"}},
		}
		l := m.loop()
		l.Tick(context.Background())
		edit(m)
		l.Tick(context.Background())
		if l.Offer().Lends(KindLinux) || !holdsOnly(l.Leases, idA, Ending) {
			t.Errorf("%s: offer %+v, leases %+v", name, l.Offer(), l.Leases.Reports())
		}
		m.relay = []Lease{}
		m.at(5 * time.Minute)
		l.Tick(context.Background())
		if l.Leases.Holding() {
			t.Errorf("%s: held after the notice", name)
		}
	}
}

func TestTheRelayIsReadOnlyWhileOfferingOrHolding(t *testing.T) {
	m := &mac{facts: onAC(noon)}
	l := m.loop()
	l.Tick(context.Background())
	if m.fetches != 0 || l.Offer() != nil {
		t.Fatalf("no offer and no lease read the relay %d times", m.fetches)
	}
	m.offer = &config.Offer{Linux: &config.LinuxOffer{LinuxCaps: linuxCaps}}
	l.Tick(context.Background())
	if m.fetches != 1 {
		t.Fatalf("an offer reads the relay: %d", m.fetches)
	}
}

func TestARelayThatCantBeReadEndsNoLease(t *testing.T) {
	m := &mac{
		offer: &config.Offer{Linux: &config.LinuxOffer{LinuxCaps: linuxCaps}},
		facts: onAC(noon),
		relay: []Lease{{ID: idA, Kind: KindLinux}},
	}
	l := m.loop()
	l.Tick(context.Background())
	m.down, m.relay = true, nil
	m.at(time.Hour)
	l.Tick(context.Background())
	if !holdsOnly(l.Leases, idA, Starting) {
		t.Fatalf("got %+v", l.Leases.Reports())
	}
	m.down = false
	l.Tick(context.Background())
	if l.Leases.Holding() {
		t.Fatalf("the relay's list is the truth once read: %+v", l.Leases.Reports())
	}
}

func TestAPauseHasDrainedOnlyOnceTheRelayListsNoLeaseAndNoOffer(t *testing.T) {
	m := &mac{
		offer:   &config.Offer{Linux: &config.LinuxOffer{LinuxCaps: linuxCaps}},
		facts:   onAC(noon),
		relay:   []Lease{{ID: idA, Kind: KindLinux, State: "starting"}},
		offered: true,
	}
	l := m.loop()
	ctx := context.Background()
	l.Tick(ctx)
	if l.DrainedAt() != nil {
		t.Fatal("not paused, nothing drains")
	}
	m.paused = true
	steps := []struct {
		name    string
		relay   []Lease
		offered bool
	}{
		{"the relay hasn't seen the pause", []Lease{{ID: idA, Kind: KindLinux, State: "starting"}}, true},
		{"the relay gave the notice", []Lease{endingBy(idA, KindLinux, noon.Add(7*time.Minute))}, false},
		{"past the deadline but the relay still lists it", []Lease{endingBy(idA, KindLinux, noon.Add(7*time.Minute))}, false},
		{"the relay ended it but still places here", []Lease{}, true},
	}
	for i, s := range steps {
		m.relay, m.offered = s.relay, s.offered
		m.at(time.Duration(i+2) * 2 * time.Minute)
		l.Tick(ctx)
		if l.DrainedAt() != nil {
			t.Fatalf("%s: drained at %v", s.name, l.DrainedAt())
		}
	}
	m.relay, m.offered = []Lease{}, false
	m.at(20 * time.Minute)
	l.Tick(ctx)
	if at := l.DrainedAt(); at == nil || !at.Equal(noon.Add(20*time.Minute)) {
		t.Fatalf("drained at %v", at)
	}
	m.at(21 * time.Minute)
	l.Tick(ctx)
	if at := l.DrainedAt(); at == nil || !at.Equal(noon.Add(20*time.Minute)) {
		t.Fatalf("a drain keeps its first time: %v", at)
	}
	m.down = true
	l.Tick(ctx)
	if l.DrainedAt() == nil {
		t.Fatal("a relay that can't be read undoes no drain it confirmed")
	}
	m.down, m.paused = false, false
	l.Tick(ctx)
	if l.DrainedAt() != nil {
		t.Fatal("resumed, the drain is over")
	}
}

func TestADrainIsTimedAfterTheRelayConfirmedIt(t *testing.T) {
	// The owner pauses after this tick read the Mac's facts: the drain must still count as after the pause.
	m := &mac{facts: onAC(noon), relay: []Lease{}}
	l := m.loop()
	owner := l.Owner
	l.Owner = func() (*config.Offer, bool, error) { m.paused = true; return owner() }
	l.Now = func() time.Time { return noon.Add(time.Second) }
	l.Tick(context.Background())
	if at := l.DrainedAt(); at == nil || !at.Equal(noon.Add(time.Second)) {
		t.Fatalf("drained at %v", at)
	}
}

func TestAPauseWithNoOfferStillAsksTheRelay(t *testing.T) {
	m := &mac{facts: onAC(noon), paused: true, relay: []Lease{}}
	l := m.loop()
	l.Tick(context.Background())
	if m.fetches != 1 || l.DrainedAt() == nil {
		t.Fatalf("fetches %d, drained %v", m.fetches, l.DrainedAt())
	}
}

func holdsOnly(tr *Tracker, id string, s State) bool {
	r := tr.Reports()
	return len(r) == 1 && r[0].ID == id && r[0].State == s
}

func TestWithTheWallDownNoLinuxSlotIsLentAndNewLeasesAreDeclinedWithWhy(t *testing.T) {
	m := &mac{
		offer: &config.Offer{Linux: &config.LinuxOffer{LinuxCaps: linuxCaps}},
		facts: onAC(noon),
		relay: []Lease{{ID: idA, Kind: KindLinux, State: "starting", Pubkey: holderPub, Size: &Size{4, 8, 60}}},
	}
	l := m.loop()
	var wall error
	l.Guard = func(context.Context) error { return wall }
	ctx := context.Background()
	l.Tick(ctx)
	if !l.Offer().Lends(KindLinux) || !holdsOnly(l.Leases, idA, Starting) {
		t.Fatalf("with the wall up: %+v %+v", l.Offer(), l.Leases.Reports())
	}

	wall = errors.New("pf is off")
	m.relay = append(m.relay, Lease{ID: idB, Kind: KindLinux, State: "requested", Pubkey: holderPub, Size: &Size{1, 2, 20}})
	l.Tick(ctx)
	const why = "the slot network wall isn't in force: pf is off"
	if o := l.Offer(); o.Lends(KindLinux) || o.Available || o.Kinds.Linux.WhyNot != why || o.WhyNot != why {
		t.Fatalf("with the wall down, the offer is %+v", o)
	}
	got := map[string]Report{}
	for _, r := range l.Leases.Reports() {
		got[r.ID] = r
	}
	if got[idA].State != Ending || got[idB].State != Declined || got[idB].Why != why {
		t.Fatalf("with the wall down: %+v", got)
	}
}

func TestWithTheWallDownNoMacOSSlotIsLent(t *testing.T) {
	// Only Apple silicon offers macOS slots, so pretend to be one: on Intel the offer would be nil anyway.
	defer func(was bool) { appleSilicon = was }(appleSilicon)
	appleSilicon = true
	m := &mac{offer: &config.Offer{MacOS: &config.MacOSOffer{MacOSCaps: macosCaps}}, facts: onAC(noon), relay: []Lease{}}
	l := m.loop()
	l.Guard = func(context.Context) error { return errors.New("pf is off") }
	l.Tick(context.Background())
	if o := l.Offer(); o.Lends(KindMacOS) || o.Available {
		t.Fatalf("with the wall down, the offer is %+v", o)
	}
}
