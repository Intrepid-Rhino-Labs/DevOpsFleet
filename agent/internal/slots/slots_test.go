package slots

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/config"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/offers"
)

var (
	linuxCaps = config.LinuxCaps{MaxCPUs: 8, MaxMemoryGiB: 16, MaxDiskGiB: 200, MaxCount: 2}
	macosCaps = config.MacOSCaps{MaxCount: 2}
	noon      = time.Date(2026, 11, 27, 12, 0, 0, 0, time.Local)
)

func onAC(now time.Time) offers.Facts {
	return offers.Facts{Now: now, Power: offers.PowerAC, Idle: time.Hour}
}

func parse(t *testing.T, c *config.Offer) *Owner {
	t.Helper()
	o, err := ParseOffer(c)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func TestParseOffer(t *testing.T) {
	if o := parse(t, &config.Offer{Linux: &config.LinuxOffer{LinuxCaps: linuxCaps}}); o == nil {
		t.Fatal("a linux offer is an offer")
	}
	if o := parse(t, &config.Offer{MacOS: &config.MacOSOffer{MacOSCaps: config.MacOSCaps{MaxCount: 2}}}); o == nil {
		t.Fatal("a macOS offer is an offer")
	}
	for name, c := range map[string]*config.Offer{"no settings": nil, "no kinds": {}} {
		if o, err := ParseOffer(c); o != nil || err != nil {
			t.Errorf("%s: %+v, %v", name, o, err)
		}
	}
	for name, c := range map[string]*config.Offer{
		"no cpus":         {Linux: &config.LinuxOffer{LinuxCaps: config.LinuxCaps{MaxMemoryGiB: 16, MaxDiskGiB: 200, MaxCount: 2}}},
		"negative count":  {Linux: &config.LinuxOffer{LinuxCaps: config.LinuxCaps{MaxCPUs: 8, MaxMemoryGiB: 16, MaxDiskGiB: 200, MaxCount: -1}}},
		"three macOS":     {MacOS: &config.MacOSOffer{MacOSCaps: config.MacOSCaps{MaxCount: 3}}},
		"bad linux rules": {Linux: &config.LinuxOffer{LinuxCaps: linuxCaps, Rules: config.Rules{WhenIdleMin: -5}}},
		"bad macos hours": {MacOS: &config.MacOSOffer{MacOSCaps: macosCaps, Rules: config.Rules{Hours: []config.Hours{{Days: []string{"mon"}, From: "9", To: "17"}}}}},
	} {
		if o, err := ParseOffer(c); o != nil || err == nil {
			t.Errorf("%s: offered %+v", name, o)
		}
	}
}

func TestOfferJSONIsTheRelaysShape(t *testing.T) {
	o := parse(t, &config.Offer{Linux: &config.LinuxOffer{LinuxCaps: linuxCaps, Rules: config.Rules{OnPower: true}}})
	b, _ := json.Marshal(o.Offer(offers.Facts{Now: noon, Power: offers.PowerBattery}, false))
	want := `{"kinds":{"linux":{"max_cpus":8,"max_memory_gib":16,"max_disk_gib":200,"max_count":2,"available":false,"why_not":"on battery power"}},"available":false,"why_not":"on battery power"}`
	if string(b) != want {
		t.Fatalf("got %s\nwant %s", b, want)
	}
}

func TestEachKindIsLentByItsOwnRules(t *testing.T) {
	// These are Apple silicon's rules; an Intel Mac lends no macOS slots (TestAnIntelMacOffersNoMacOSSlots).
	defer func(was bool) { appleSilicon = was }(appleSilicon)
	appleSilicon = true
	o := parse(t, &config.Offer{
		Linux: &config.LinuxOffer{LinuxCaps: linuxCaps, Rules: config.Rules{OnPower: true}},
		MacOS: &config.MacOSOffer{MacOSCaps: macosCaps, Rules: config.Rules{WhenIdleMin: 30}},
	})
	battery := offers.Facts{Now: noon, Power: offers.PowerBattery, Idle: time.Hour}
	got := o.Offer(battery, false)
	if got.Lends(KindLinux) || !got.Lends(KindMacOS) || !got.Available {
		t.Fatalf("on battery and idle, only macOS is lent: %+v", got)
	}
	battery.Idle = time.Minute
	got = o.Offer(battery, false)
	if got.Lends(KindLinux) || got.Lends(KindMacOS) || got.Available || got.WhyNot != "on battery power" {
		t.Fatalf("on battery and in use, nothing is lent: %+v", got)
	}
	if got := o.Offer(onAC(noon), true); got.Available || got.Lends(KindLinux) || got.Lends(KindMacOS) || got.WhyNot != "paused by the owner" {
		t.Fatalf("paused lends nothing: %+v", got)
	}
	if got := o.Offer(onAC(noon), false); !got.Lends(KindLinux) || !got.Lends(KindMacOS) {
		t.Fatalf("on AC and idle, both: %+v", got)
	}
	var none *Owner
	if none.Offer(onAC(noon), false) != nil {
		t.Fatal("no settings offer nothing")
	}
}

func TestAnIntelMacOffersNoMacOSSlots(t *testing.T) {
	defer func(was bool) { appleSilicon = was }(appleSilicon)
	appleSilicon = false
	both := parse(t, &config.Offer{Linux: &config.LinuxOffer{LinuxCaps: linuxCaps}, MacOS: &config.MacOSOffer{MacOSCaps: macosCaps}})
	got := both.Offer(onAC(noon), false)
	if got == nil || got.Kinds.MacOS != nil || got.Lends(KindMacOS) || !got.Lends(KindLinux) {
		t.Fatalf("an Intel Mac lends linux only: %+v", got)
	}
	macOnly := parse(t, &config.Offer{MacOS: &config.MacOSOffer{MacOSCaps: macosCaps}})
	if got := macOnly.Offer(onAC(noon), false); got != nil {
		t.Fatalf("an Intel Mac set to lend macOS only offers nothing: %+v", got)
	}
}

func TestPausedFile(t *testing.T) {
	dir := t.TempDir()
	if Paused(dir) {
		t.Fatal("paused at first")
	}
	if err := SetPaused(dir, true); err != nil || !Paused(dir) {
		t.Fatalf("pause: %v", err)
	}
	if err := SetPaused(dir, false); err != nil || Paused(dir) {
		t.Fatalf("resume: %v", err)
	}
	if err := SetPaused(dir, false); err != nil {
		t.Fatalf("resume twice: %v", err)
	}
}

func TestADrainCountsOnlyAfterThePauseBegan(t *testing.T) {
	dir := t.TempDir()
	at := func(d time.Duration) *time.Time { v := time.Now().Add(d); return &v }
	if got := DrainOf(dir, at(time.Hour)); got != (Drain{}) {
		t.Fatalf("not paused: %+v", got)
	}
	if err := SetPaused(dir, true); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		at   *time.Time
		want bool
	}{
		"not drained":               {nil, false},
		"drained before this pause": {at(-time.Minute), false},
		"drained since":             {at(time.Minute), true},
	} {
		if got := DrainOf(dir, c.at); got != (Drain{Paused: true, Drained: c.want}) {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestReadOfferIsStrict(t *testing.T) {
	good := `{"linux":{"max_cpus":8,"max_memory_gib":16,"max_disk_gib":200,"max_count":2,
		"rules":{"on_power":true,"hours":[{"days":["fri","sat"],"from":"22:00","to":"06:00"}],"when_idle_min":10}}}`
	c, err := ReadOffer(strings.NewReader(good))
	if err != nil || c.Linux == nil || c.Linux.MaxCPUs != 8 || !c.Linux.Rules.OnPower || c.Linux.Rules.Hours[0].To != "06:00" || c.MacOS != nil {
		t.Fatalf("got %+v, %v", c, err)
	}
	if c, err := ReadOffer(strings.NewReader(`{}`)); c != nil || err != nil {
		t.Fatalf("{} offers nothing: %+v, %v", c, err)
	}
	for name, in := range map[string]string{
		"unknown field": `{"linux":{"max_cpus":8,"max_memory_gib":16,"max_disk_gib":200,"max_count":2,"gpus":1}}`,
		"unknown rule":  `{"macos":{"max_count":1,"rules":{"on_wifi":true}}}`,
		"isolation":     `{"macos":{"max_count":1,"isolation":"vm"}}`,
		"unknown kind":  `{"windows":{}}`,
		"two values":    `{} {}`,
		"bad rules":     `{"macos":{"max_count":1,"rules":{"hours":[{"days":[],"from":"09:00","to":"17:00"}]}}}`,
		"wrong type":    `{"linux":{"max_cpus":"8"}}`,
		"not json":      `linux please`,
	} {
		if c, err := ReadOffer(strings.NewReader(in)); err == nil {
			t.Errorf("%s: accepted %+v", name, c)
		}
	}
}
