package permit

import (
	"sync"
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
	lists bool                      // left is when the list ends, and not the permission
	seen  *ownersList
	past  atomic.Int64 // the end that Live saw pass, by the clock, or elapsed: setting the clock back doesn't undo it
	why   error        // it ended

	inMu sync.Mutex
	in   map[*sync.Mutex]bool // one for each stream of input, held while a piece is checked and written
	stop chan struct{}
}

// Admit is the Mac's yes to a device that has signed in with key. end is called once, when the permission stops being
// good. It is called with t's lock held, so it must not wait for anything or ask t. It cuts off whatever takes input.
func (t *Trust) Admit(key, mac ssh.PublicKey, clock func() time.Time, every time.Duration, end func(why error)) (*Pass, error) {
	return t.pass(clock, every, end, func(now time.Time) (*Permission, error) { return t.onMac(key, mac, now) })
}

// Accompany is the same on the person's device: it stops using a Mac that was removed, or when its own permission ends.
func (t *Trust) Accompany(p *ssh.Certificate, device, mac ssh.PublicKey, clock func() time.Time, every time.Duration, end func(why error)) (*Pass, error) {
	return t.pass(clock, every, end, func(now time.Time) (*Permission, error) { return t.onDevice(p, device, mac, now) })
}

func (t *Trust) pass(clock func() time.Time, every time.Duration, end func(error), check func(time.Time) (*Permission, error)) (*Pass, error) {
	p := &Pass{t: t, clock: clock, check: check, end: end, stop: make(chan struct{})}
	err := t.decide(func() error {
		err := p.see()
		if err == nil {
			t.passes[p] = true
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	go func() {
		tick := time.NewTicker(every) // looked at each time instead of one timer, which stands still while a Mac sleeps
		defer tick.Stop()
		for {
			select {
			case <-p.stop:
				return
			case <-tick.C:
				t.mu.Lock()
				err := p.look()
				t.mu.Unlock()
				if err != nil {
					t.save() // what ended is remembered
				}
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
		if p.lists = left.Before(p.own); !p.lists {
			left = p.own
		}
		p.left.Store(&left)
	}
	if elapsed.After(*p.left.Load()) { // though the clock doesn't say so
		p.elapsed(pm)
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
		p.why = err
		finish(p)
	}
	return err
}

// handOver is how long the end of connections waits for input that is just being written.
const handOver = 100 * time.Millisecond

// finish cuts off connections that have just left, and then waits until no piece of their input that was checked before is
// still to be written. A write that takes longer is stuck: it began before, and what it writes to is cut off. The time is
// for all of them together. t.mu is held.
func finish(gone ...*Pass) {
	for _, p := range gone {
		p.end(p.why)
	}
	until := time.Now().Add(handOver)
	for _, p := range gone {
		p.inMu.Lock()
		for gate := range p.in {
			for !gate.TryLock() {
				if time.Now().After(until) {
					p.inMu.Unlock()
					return
				}
				time.Sleep(50 * time.Microsecond)
			}
			gate.Unlock()
		}
		p.inMu.Unlock()
	}
}

// Input is for one stream of input: pass runs write only while the connection is permitted, and no write begins after it
// has ended. done is for when the stream is over.
func (p *Pass) Input() (pass func(write func() error) error, done func()) {
	gate := new(sync.Mutex)
	p.inMu.Lock()
	defer p.inMu.Unlock()
	if p.in == nil {
		p.in = map[*sync.Mutex]bool{}
	}
	p.in[gate] = true
	return func(write func() error) error {
			gate.Lock()
			defer gate.Unlock()
			if !p.Live() {
				return refuse("the permission has ended")
			}
			return write()
		}, func() {
			p.inMu.Lock()
			defer p.inMu.Unlock()
			delete(p.in, gate)
		}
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
	if at == 0 {
		return false
	}
	pm, l := p.now.Load(), p.t.list
	if at == pm.Ends.UnixNano() {
		p.t.permissionOver(pm.by, pm.id, pm.Ends.Unix())
	}
	if l != nil && at == l.end().UnixNano() {
		p.t.listOver()
	}
	if at == elapsedEnd {
		p.elapsed(pm)
	}
	return true
}

// elapsed remembers what ended by elapsed time: the permission, or else the list, unless a newer one has come. Whoever
// was let in by a list that ended can come in again with the next one. t.mu is held.
func (p *Pass) elapsed(pm *Permission) {
	if !p.lists {
		p.t.permissionOver(pm.by, pm.id, pm.Ends.Unix())
	} else if p.seen == p.t.list && time.Now().After(*p.left.Load()) {
		p.t.listOver()
	}
}

const elapsedEnd = -1 // for past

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
	return p.t.decide(func() error {
		if err := p.look(); err != nil {
			return err
		}
		return start(p.now.Load())
	})
}

// Live says whether what comes in may still be passed on. It's asked for every piece.
func (p *Pass) Live() bool {
	if end := p.until.Load(); p.clock().UnixNano() >= end {
		p.past.Store(end)
	} else if !time.Now().Before(*p.left.Load()) {
		p.past.CompareAndSwap(0, elapsedEnd)
	}
	// Whether it's over comes last: it may have ended while the rest was looked at.
	return p.past.Load() == 0 && !p.over.Load()
}

// Close is for a connection that ended by itself.
func (p *Pass) Close() {
	p.t.mu.Lock()
	p.leave()
	p.recall()
	p.t.mu.Unlock()
	p.t.save()
}
