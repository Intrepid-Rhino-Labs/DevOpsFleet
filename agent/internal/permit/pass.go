package permit

import (
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

// Pass is one open connection's standing. It is looked at again whenever something changes, under the same lock as the
// change, and at every tick for the dates.
type Pass struct {
	t     *Trust
	clock func() time.Time
	check func(clock time.Time) (*Permission, error)
	end   func(why error)

	now   atomic.Pointer[Permission]
	over  atomic.Bool
	until atomic.Int64              // by the clock, in ns
	left  atomic.Pointer[time.Time] // by elapsed time, which changing the clock doesn't alter
	own   time.Time                 // the permission's part of left
	seen  *ownersList
	past  atomic.Int64 // the end that Live saw pass, by the clock: setting the clock back doesn't undo it
	stop  chan struct{}
}

// Admit is the Mac's yes to a device that has signed in with key. end is called once, when the permission stops being
// good. It is called with t's lock held, so it must not wait for anything or ask t: it has to make sure that nothing
// more gets through before it returns.
func (t *Trust) Admit(key, mac ssh.PublicKey, clock func() time.Time, every time.Duration, end func(why error)) (*Pass, error) {
	return t.pass(clock, every, end, func(now time.Time) (*Permission, error) { return t.onMac(key, mac, now) })
}

// Accompany is the same on the person's device: it stops using a Mac that was removed, or when its own permission ends.
func (t *Trust) Accompany(p *ssh.Certificate, device, mac ssh.PublicKey, clock func() time.Time, every time.Duration, end func(why error)) (*Pass, error) {
	return t.pass(clock, every, end, func(now time.Time) (*Permission, error) { return t.onDevice(p, device, mac, now) })
}

func (t *Trust) pass(clock func() time.Time, every time.Duration, end func(error), check func(time.Time) (*Permission, error)) (*Pass, error) {
	p := &Pass{t: t, clock: clock, check: check, end: end, stop: make(chan struct{})}
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := p.see(); err != nil {
		return nil, err
	}
	t.passes[p] = true
	go func() {
		tick := time.NewTicker(every) // looked at each time instead of one timer, which stands still while a Mac sleeps
		defer tick.Stop()
		for {
			select {
			case <-p.stop:
				return
			case <-tick.C:
				t.mu.Lock()
				p.look()
				t.mu.Unlock()
			}
		}
	}()
	return p, nil
}

// see checks everything again. t.mu is held.
func (p *Pass) see() error {
	clock := p.clock()
	pm, err := p.check(clock)
	if err != nil {
		return err
	}
	list, elapsed := p.t.list, time.Now()
	if p.own.IsZero() {
		p.own = elapsed.Add(pm.Ends.Sub(clock))
	}
	if p.seen != list {
		p.seen = list
		left := elapsed.Add(list.end().Sub(clock))
		if p.own.Before(left) {
			left = p.own
		}
		p.left.Store(&left)
	}
	if elapsed.After(*p.left.Load()) { // though the clock doesn't say so
		p.t.notBefore(time.Unix(0, p.until.Load()))
		return refuse("the permission has ended")
	}
	p.until.Store(min(pm.Ends.UnixNano(), list.end().UnixNano()))
	p.now.Store(pm)
	return nil
}

// look is see for a connection that is open: it ends one that is no longer permitted. t.mu is held.
func (p *Pass) look() error {
	if p.over.Load() {
		return refuse("this connection has ended")
	}
	err := p.judge()
	if err != nil && p.leave() {
		p.end(err)
	}
	return err
}

// judge is see, with what Live saw. t.mu is held.
func (p *Pass) judge() error {
	if p.recall() {
		return refuse("the permission has ended")
	}
	return p.see()
}

// recall has t remember the end that Live saw pass, if it did, for later connections too. t.mu is held.
func (p *Pass) recall() bool {
	at := p.past.Load()
	if at != 0 {
		p.t.notBefore(time.Unix(0, at))
	}
	return at != 0
}

// leave takes p out, and says whether it was still in. t.mu is held.
func (p *Pass) leave() bool {
	if p.over.Swap(true) {
		return false
	}
	delete(p.t.passes, p)
	close(p.stop)
	return true
}

// Start checks once more and then runs start, with nothing able to change in between. start must be quick.
func (p *Pass) Start(start func(*Permission) error) error {
	p.t.mu.Lock()
	defer p.t.mu.Unlock()
	if err := p.look(); err != nil {
		return err
	}
	return start(p.now.Load())
}

// Live says whether what comes in may still be passed on. It's asked for every piece.
func (p *Pass) Live() bool {
	if end := p.until.Load(); p.clock().UnixNano() >= end || !time.Now().Before(*p.left.Load()) {
		p.past.Store(end) // not the clock's time, which could be years off
	}
	// Whether it's over comes last: it may have ended while the rest was looked at.
	return p.past.Load() == 0 && !p.over.Load()
}

// Close is for a connection that ended by itself.
func (p *Pass) Close() {
	p.t.mu.Lock()
	defer p.t.mu.Unlock()
	p.leave()
	p.recall()
}
