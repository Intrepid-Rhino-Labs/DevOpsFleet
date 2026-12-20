package offers

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/config"
)

// 2026-11-27 is a Friday.
func at(day, hhmm string) time.Time {
	t, err := time.ParseInLocation("2006-01-02 15:04", day+" "+hhmm, time.Local)
	if err != nil {
		panic(err)
	}
	return t
}

func rules(t *testing.T, c config.Rules) Rules {
	t.Helper()
	r, err := ParseRules(c)
	if err != nil {
		t.Fatalf("%+v: %v", c, err)
	}
	return r
}

func idleOnAC(now time.Time) Facts { return Facts{Now: now, Power: PowerAC, Idle: 10 * time.Hour} }

func TestNoRulesLendAtAnyTime(t *testing.T) {
	r := rules(t, config.Rules{})
	for _, f := range []Facts{
		{Now: at("2026-11-27", "03:00"), Power: PowerBattery},
		{Now: at("2026-11-29", "23:59"), Power: PowerUnknown},
	} {
		if ok, why := r.Check(f); !ok {
			t.Errorf("%+v: refused (%s)", f, why)
		}
	}
}

func TestHoursAcrossMidnight(t *testing.T) {
	// Friday 22:00 to 06:00 runs into Saturday morning, and Thursday night's hours aren't Friday's.
	r := rules(t, config.Rules{Hours: []config.Hours{{Days: []string{"fri"}, From: "22:00", To: "06:00"}}})
	cases := map[string]bool{
		"2026-11-27 21:59": false, // Friday, before
		"2026-11-27 22:00": true,  // Friday, from is inclusive
		"2026-11-27 23:59": true,
		"2026-11-28 00:00": true, // Saturday, the same window
		"2026-11-28 05:59": true,
		"2026-11-28 06:00": false, // to is exclusive
		"2026-11-28 22:30": false, // Saturday night isn't listed
		"2026-11-27 03:00": false, // Friday early morning belongs to Thursday's window
	}
	for when, want := range cases {
		d, hm, _ := strings.Cut(when, " ")
		ok, why := r.Check(idleOnAC(at(d, hm)))
		if ok != want {
			t.Errorf("%s: got %v (%s), want %v", when, ok, why, want)
		}
		if !ok && why != "outside the owner's hours" {
			t.Errorf("%s: why %q", when, why)
		}
	}
}

func TestHoursOnListedWeekdaysOnly(t *testing.T) {
	r := rules(t, config.Rules{Hours: []config.Hours{
		{Days: []string{"mon", "tue", "wed", "thu", "fri"}, From: "09:00", To: "17:00"},
		{Days: []string{"sat", "sun"}, From: "00:00", To: "24:00"},
	}})
	cases := map[string]bool{
		"2026-11-23 09:00": true,  // Monday
		"2026-11-23 17:00": false, // Monday, after
		"2026-11-27 12:00": true,  // Friday
		"2026-11-27 08:59": false,
		"2026-11-28 03:00": true,  // Saturday, all day
		"2026-11-29 23:59": true,  // Sunday, all day
		"2026-11-30 00:00": false, // Monday, before nine
	}
	for when, want := range cases {
		d, hm, _ := strings.Cut(when, " ")
		if ok, _ := r.Check(idleOnAC(at(d, hm))); ok != want {
			t.Errorf("%s: got %v, want %v", when, ok, want)
		}
	}
}

// The same cases as offload's worker, which checks the hours a Mac's owner sets on offload jobs by itself.
func TestHoursAsOffloadReadsThem(t *testing.T) {
	data, err := os.ReadFile("../../../offload/tests/hours.json")
	if err != nil {
		t.Skip("there's no offload folder beside this copy")
	}
	var sets []struct {
		Hours []config.Hours
		Cases map[string]bool
	}
	if err := json.Unmarshal(data, &sets); err != nil || len(sets) == 0 {
		t.Fatal(err)
	}
	for _, set := range sets {
		r := rules(t, config.Rules{Hours: set.Hours})
		for when, want := range set.Cases {
			d, hm, _ := strings.Cut(when, " ")
			if ok, _ := r.Check(idleOnAC(at(d, hm))); ok != want {
				t.Errorf("%v at %s: got %v, want %v", set.Hours, when, ok, want)
			}
		}
	}
}

func TestOnPower(t *testing.T) {
	r := rules(t, config.Rules{OnPower: true})
	now := at("2026-11-27", "12:00")
	for p, want := range map[Power]string{PowerAC: "", PowerBattery: "on battery power", PowerUnknown: "power source unknown"} {
		ok, why := r.Check(Facts{Now: now, Power: p})
		if ok != (want == "") || why != want {
			t.Errorf("power %d: got %v %q, want %q", p, ok, why, want)
		}
	}
	// The same rule set follows the power source as it changes.
	f := Facts{Now: now, Power: PowerAC}
	if ok, _ := r.Check(f); !ok {
		t.Fatal("on AC")
	}
	f.Power = PowerBattery
	if ok, _ := r.Check(f); ok {
		t.Fatal("unplugged")
	}
	f.Power = PowerAC
	if ok, _ := r.Check(f); !ok {
		t.Fatal("plugged in again")
	}
}

func TestWhenIdle(t *testing.T) {
	r := rules(t, config.Rules{WhenIdleMin: 30})
	now := at("2026-11-27", "12:00")
	cases := map[time.Duration]bool{0: false, 29*time.Minute + 59*time.Second: false, 30 * time.Minute: true, 5 * time.Hour: true}
	for idle, want := range cases {
		ok, why := r.Check(Facts{Now: now, Idle: idle})
		if ok != want {
			t.Errorf("idle %v: got %v (%s)", idle, ok, why)
		}
	}
	if _, why := r.Check(Facts{Now: now, Idle: 12 * time.Minute}); why != "in use (idle 12 of 30 min)" {
		t.Errorf("why %q", why)
	}
}

func TestEveryRuleMustHold(t *testing.T) {
	r := rules(t, config.Rules{OnPower: true, WhenIdleMin: 5, Hours: []config.Hours{{Days: []string{"fri"}, From: "09:00", To: "17:00"}}})
	good := Facts{Now: at("2026-11-27", "10:00"), Power: PowerAC, Idle: time.Hour}
	if ok, why := r.Check(good); !ok {
		t.Fatalf("all hold: %s", why)
	}
	for name, f := range map[string]Facts{
		"battery": {Now: good.Now, Power: PowerBattery, Idle: good.Idle},
		"hours":   {Now: at("2026-11-27", "18:00"), Power: PowerAC, Idle: good.Idle},
		"in use":  {Now: good.Now, Power: PowerAC, Idle: time.Minute},
	} {
		if ok, _ := r.Check(f); ok {
			t.Errorf("%s: lent", name)
		}
	}
}

func TestParseRulesIsStrict(t *testing.T) {
	bad := map[string]config.Rules{
		"negative idle":   {WhenIdleMin: -1},
		"idle over a day": {WhenIdleMin: 24*60 + 1},
		"no days":         {Hours: []config.Hours{{From: "09:00", To: "17:00"}}},
		"unknown day":     {Hours: []config.Hours{{Days: []string{"friday"}, From: "09:00", To: "17:00"}}},
		"day twice":       {Hours: []config.Hours{{Days: []string{"mon", "mon"}, From: "09:00", To: "17:00"}}},
		"bad from":        {Hours: []config.Hours{{Days: []string{"mon"}, From: "9:00", To: "17:00"}}},
		"from 24:00":      {Hours: []config.Hours{{Days: []string{"mon"}, From: "24:00", To: "17:00"}}},
		"to 24:30":        {Hours: []config.Hours{{Days: []string{"mon"}, From: "09:00", To: "24:30"}}},
		"to 25:00":        {Hours: []config.Hours{{Days: []string{"mon"}, From: "09:00", To: "25:00"}}},
		"same time":       {Hours: []config.Hours{{Days: []string{"mon"}, From: "09:00", To: "09:00"}}},
		"minutes 60":      {Hours: []config.Hours{{Days: []string{"mon"}, From: "09:60", To: "17:00"}}},
	}
	for name, c := range bad {
		if _, err := ParseRules(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestReadsThisMac(t *testing.T) {
	if ReadPower() == PowerUnknown {
		t.Error("IOKit gave no power source")
	}
	if idle, err := ReadIdle(); err != nil || idle < 0 {
		t.Errorf("idle %v, %v", idle, err)
	}
}
