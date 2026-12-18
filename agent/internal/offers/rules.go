// Package offers decides whether this Mac lends a kind of slot right now, from its owner's rules
// and what the Mac reads of its power source, the clock and the person at it.
package offers

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/config"
)

// Power is the Mac's power source.
type Power int

const (
	PowerUnknown Power = iota
	PowerAC
	PowerBattery
)

// Facts are what the rules are judged against, read once per evaluation.
type Facts struct {
	Now   time.Time // local time
	Power Power
	Idle  time.Duration // since the keyboard or mouse was last used
}

// Window is an Hours entry parsed: minutes since local midnight, From inclusive and To exclusive.
// To below From runs past midnight, and those minutes belong to the day the window started.
type Window struct {
	Days     [7]bool // indexed by time.Weekday
	From, To int
}

// Rules is an owner's rule set parsed. The zero value lends at any time.
type Rules struct {
	OnPower bool
	Hours   []Window
	Idle    time.Duration
}

const maxIdleMin = 24 * 60

var (
	dayOf  = map[string]time.Weekday{"sun": time.Sunday, "mon": time.Monday, "tue": time.Tuesday, "wed": time.Wednesday, "thu": time.Thursday, "fri": time.Friday, "sat": time.Saturday}
	clockT = regexp.MustCompile(`^([01][0-9]|2[0-4]):([0-5][0-9])$`)
)

// ParseRules checks an owner's rules strictly and returns them in the form Check reads.
func ParseRules(c config.Rules) (Rules, error) {
	r := Rules{OnPower: c.OnPower}
	if c.WhenIdleMin < 0 || c.WhenIdleMin > maxIdleMin {
		return Rules{}, fmt.Errorf("when_idle_min must be 0 to %d", maxIdleMin)
	}
	r.Idle = time.Duration(c.WhenIdleMin) * time.Minute
	for i, h := range c.Hours {
		w, err := parseWindow(h)
		if err != nil {
			return Rules{}, fmt.Errorf("hours[%d]: %w", i, err)
		}
		r.Hours = append(r.Hours, w)
	}
	return r, nil
}

func parseWindow(h config.Hours) (Window, error) {
	var w Window
	if len(h.Days) == 0 {
		return w, errors.New("no days")
	}
	for _, d := range h.Days {
		wd, ok := dayOf[d]
		if !ok {
			return w, fmt.Errorf("unknown day %q (mon to sun)", d)
		}
		if w.Days[wd] {
			return w, fmt.Errorf("%s is listed twice", d)
		}
		w.Days[wd] = true
	}
	var err error
	if w.From, err = minutes(h.From); err != nil || w.From == 24*60 {
		return w, fmt.Errorf("from %q is not a time from 00:00 to 23:59", h.From)
	}
	if w.To, err = minutes(h.To); err != nil {
		return w, fmt.Errorf("to %q is not a time from 00:00 to 24:00", h.To)
	}
	if w.From == w.To {
		return w, errors.New("from and to are the same time")
	}
	if w.To == 24*60 && w.From > w.To {
		return w, errors.New("to 24:00 can't follow a later from")
	}
	return w, nil
}

func minutes(s string) (int, error) {
	m := clockT.FindStringSubmatch(s)
	if m == nil {
		return 0, errors.New("not HH:MM")
	}
	h, _ := strconv.Atoi(m[1])
	min, _ := strconv.Atoi(m[2])
	if h == 24 && min != 0 {
		return 0, errors.New("past 24:00")
	}
	return h*60 + min, nil
}

func (w Window) covers(t time.Time) bool {
	m := t.Hour()*60 + t.Minute()
	today, yesterday := t.Weekday(), (t.Weekday()+6)%7
	if w.From < w.To {
		return w.Days[today] && w.From <= m && m < w.To
	}
	return (w.Days[today] && m >= w.From) || (w.Days[yesterday] && m < w.To)
}

// Check says whether the rules lend now, and if not, why, in words short enough for the relay.
func (r Rules) Check(f Facts) (bool, string) {
	if r.OnPower {
		switch f.Power {
		case PowerBattery:
			return false, "on battery power"
		case PowerUnknown:
			return false, "power source unknown"
		}
	}
	if len(r.Hours) > 0 {
		in := false
		for _, w := range r.Hours {
			in = in || w.covers(f.Now)
		}
		if !in {
			return false, "outside the owner's hours"
		}
	}
	if f.Idle < r.Idle {
		return false, fmt.Sprintf("in use (idle %d of %d min)", int(f.Idle/time.Minute), int(r.Idle/time.Minute))
	}
	return true, ""
}
