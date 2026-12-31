package permit

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// MaxWaiting is how many of one admin's removals a Mac keeps that aren't on the owner's list yet.
const MaxWaiting = 1000

// Trust is what one Mac or device knows about its company: who the owner is, the newest list, and removals that aren't on
// it yet. It needs no history. One lock covers what it knows, every decision made from it, and what starts because of one.
type Trust struct {
	mu      sync.Mutex
	company string
	least   [2]uint64 // the owner record's and the list's number when it joined: nothing older counts
	owner   *ownerRecord
	list    *ownersList
	clash   bool                         // two different lists have this number
	waiting map[string]map[string][]byte // removals by who signed them and the key's fingerprint
	more    map[string]bool              // whose were left out, for want of room
	turn    int                          // which of them News sends next
	floor   int64                        // a time that has passed, whatever the clock says
	guarded bool                         // this Mac holds the owner's key, or an admin's
	guard   string                       // that admin's

	path    string // where it's kept, or "" for memory only
	lock    *os.File
	unsaved bool  // the last try to save failed: nobody gets in
	useless error // why this can't be used at all any more
	judging bool  // connections are being looked at before a change is saved
	passes  map[*Pass]bool
}

func newTrust(company string, least [2]uint64) *Trust {
	return &Trust{company: company, least: least, waiting: map[string]map[string][]byte{}, more: map[string]bool{}, passes: map[*Pass]bool{}}
}

// Company is the company's id.
func (t *Trust) Company() string { return t.company }

// Known is the owner record's number and the list's.
func (t *Trust) Known() (owner, list uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.numbers()
}

func (t *Trust) numbers() (owner, list uint64) {
	if t.owner != nil {
		owner = t.owner.Number
	}
	if t.list != nil {
		list = t.list.Number
	}
	return
}

// current gives the time to go by, or why nobody gets in. t.mu is held.
func (t *Trust) current(clock time.Time) (time.Time, error) {
	for p := range t.passes {
		p.recall() // what a connection has seen counts at once, not only when it's looked at next
	}
	if t.keep() != nil {
		return clock, refuse("what this Mac knows can't be saved, so nobody gets in")
	}
	if t.list == nil {
		return clock, refuse("the owner's list hasn't come yet")
	}
	if t.clash {
		return clock, refuse("two different owner's lists have the same number: a newer one has to come")
	}
	now := t.now(clock)
	if !now.Before(t.list.end()) {
		t.notBefore(t.list.end())
		return now, refuse("the owner's list has ended")
	}
	return now, nil
}

// now is the clock's time, but never one that has passed for certain. t.mu is held.
func (t *Trust) now(clock time.Time) time.Time {
	if f := time.Unix(t.floor, 0); clock.Before(f) {
		return f
	}
	return clock
}

// notBefore remembers that a time has passed, so that a clock which is set back revives nothing. It never goes beyond the
// end of the list in use, so a clock that was wrong for a while does no lasting harm. t.mu is held.
func (t *Trust) notBefore(x time.Time) {
	if x.Unix() > t.floor {
		t.floor, t.unsaved = x.Unix(), true
		if t.keep() != nil {
			t.lookAtAll()
		}
	}
}

func (t *Trust) removedByAdmin(k string) bool {
	for _, of := range t.waiting {
		if _, ok := of[k]; ok {
			return true
		}
	}
	return false
}

// takeRecord moves to a newer owner. Until that owner's first list comes, nobody gets in. t.mu is held.
func (t *Trust) takeRecord(r *ownerRecord) (changed bool, err error) {
	if r.Number < t.least[0] {
		return false, refuse("that owner was replaced before this Mac or device joined")
	}
	if r.compare(t.owner) <= 0 {
		return false, nil
	}
	t.owner, t.list, t.clash = r, nil, false
	return true, nil
}

// takeList moves to a newer list, even one that has ended: what it says about removed keys still counts. t.mu is held.
func (t *Trust) takeList(l *ownersList, clock time.Time) (changed bool, err error) {
	if l.start().After(t.now(clock)) {
		return false, refuse("that list hasn't started: this clock or the owner's is wrong")
	}
	if l.owner.Number == t.least[0] && l.Number < t.least[1] {
		return false, refuse("that list is older than when this Mac or device joined")
	}
	if changed, err = t.takeRecord(l.owner); err != nil {
		return false, err
	}
	if l.owner.compare(t.owner) < 0 {
		return changed, nil // an owner who was replaced
	}
	if t.list != nil && l.Number <= t.list.Number {
		if l.Number == t.list.Number && l.hash != t.list.hash && !t.clash {
			t.clash = true
			return true, nil
		}
		return changed, nil
	}
	t.list, t.clash = l, false
	t.floor = max(t.floor, l.Start)
	for by, of := range t.waiting {
		maps.DeleteFunc(of, func(k string, _ []byte) bool { return l.removed[k] })
		if len(of) < MaxWaiting { // there's room, and the service sends what was left out again
			delete(t.more, by)
		}
		if !has(l.Admins, by) || len(of) == 0 {
			delete(t.waiting, by)
			delete(t.more, by)
		}
	}
	return true, nil
}

// takeRemoval keeps an admin's removal until it's on the owner's list. If one admin sends more than there is room for,
// every Mac keeps the same ones, in whatever order they came. t.mu is held.
func (t *Trust) takeRemoval(r *openRemoval) (changed bool, err error) {
	if t.list == nil || !has(t.list.Admins, r.by) {
		return false, refuse("a removal is signed by one of the admins")
	}
	of := t.waiting[r.by]
	if _, had := of[r.Key]; had || t.list.removed[r.Key] {
		return false, nil
	}
	if of == nil {
		of = map[string][]byte{}
		t.waiting[r.by] = of
	}
	of[r.Key] = r.raw
	if len(of) > MaxWaiting {
		last := slices.Max(slices.Collect(maps.Keys(of)))
		delete(of, last)
		first := !t.more[r.by]
		t.more[r.by] = true
		if last == r.Key {
			return first, refuse("one admin has sent more removals than there is room for")
		}
	}
	return true, nil
}

// Take takes in all of n that is good, and says what wasn't. One bad part doesn't keep out the rest. When it returns, every
// connection that is no longer permitted has been ended.
func (t *Trust) Take(n News, now time.Time) error {
	var bad []error
	// Signatures are checked before the lock, so that junk can't hold up anything else.
	var rec *ownerRecord
	var list *ownersList
	var err error
	if len(n.Record) > 0 {
		if rec, err = readRecord(n.Record, t.company); err != nil {
			bad = append(bad, err)
		}
	}
	if len(n.List) > 0 {
		if list, err = readList(n.List, t.company); err != nil {
			bad = append(bad, err)
		}
	}
	var rs []*openRemoval
	for _, raw := range n.Removals {
		r, err := readRemoval(raw, t.company)
		if err != nil {
			bad = append(bad, err)
			continue
		}
		rs = append(rs, r)
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	any := false
	note := func(changed bool, err error) {
		any = any || changed
		if err != nil {
			bad = append(bad, err)
		}
	}
	if rec != nil {
		note(t.takeRecord(rec))
	}
	if list != nil {
		note(t.takeList(list, now))
	}
	for _, r := range rs {
		note(t.takeRemoval(r))
	}
	if any {
		t.changed()
	}
	return errors.Join(append(bad, t.keep())...)
}

// changed ends whatever is no longer permitted, and then saves, since a disk can be slow. If it can't be saved, all the
// rest ends too. t.mu is held.
func (t *Trust) changed() {
	t.unsaved, t.judging = true, true
	t.lookAtAll()
	t.judging = false
	if t.keep() != nil {
		t.lookAtAll()
	}
}

// lookAtAll ends every connection that is no longer permitted. None of them passes anything on by the time the first is
// cut off, which can take a moment. t.mu is held.
func (t *Trust) lookAtAll() {
	why := map[*Pass]error{}
	for p := range t.passes {
		if err := p.judge(); err != nil && p.leave() {
			why[p] = err
		}
	}
	for p, err := range why {
		p.end(err)
	}
}

// Guard is for a computer that holds the owner's key, or one admin's. From then on it lets in only people whom the owner
// let in, or that admin: otherwise another admin could open a terminal here and use the key. admin is nil for the
// owner's. It is set on the Mac itself, and nothing that is sent can change it.
func (t *Trust) Guard(admin ssh.PublicKey) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.guarded, t.guard = true, ""
	if admin != nil {
		t.guard = keyText(admin)
	}
	t.changed()
	return t.keep()
}

// kept is the file a Trust is kept in. All but the guard and the floor is signed, and is checked again when it's read.
type kept struct {
	Company  string    `json:"company"`
	Least    [2]uint64 `json:"least"`
	Record   []byte    `json:"record"`
	List     []byte    `json:"list"`
	Clash    bool      `json:"clash"`
	Removals [][]byte  `json:"removals"`
	More     []string  `json:"more"`
	Floor    int64     `json:"floor"`
	Guarded  bool      `json:"guarded"`
	Guard    string    `json:"guard"`
}

// keep saves everything as one file. Until that works nobody gets in, and every later call tries again. t.mu is held, so
// an older state can't replace a newer one.
func (t *Trust) keep() error {
	if t.useless != nil {
		return t.useless
	}
	if t.judging {
		return nil // changed saves when it's done
	}
	if t.path != "" && t.unsaved {
		k := kept{Company: t.company, Least: t.least, Clash: t.clash, Removals: t.removals(), More: slices.Sorted(maps.Keys(t.more)), Floor: t.floor, Guarded: t.guarded, Guard: t.guard}
		if t.owner != nil {
			k.Record = t.owner.raw
		}
		if t.list != nil {
			k.List = t.list.raw
		}
		if err := write(t.path, marshal(k)); err != nil {
			return fmt.Errorf("not saved: %w", err)
		}
	}
	t.unsaved = false
	return nil
}

func (t *Trust) removals() [][]byte {
	out := [][]byte{}
	for _, by := range slices.Sorted(maps.Keys(t.waiting)) {
		for _, k := range slices.Sorted(maps.Keys(t.waiting[by])) {
			out = append(out, t.waiting[by][k])
		}
	}
	return out
}

// KeepIn saves t in path now and after every change. It never replaces a file, so a Mac that belongs to a company can't
// be taken into another before it's reset by hand.
func (t *Trust) KeepIn(path string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.path != "" {
		return refuse("it's kept in %s already", t.path)
	}
	err := t.keepIn(path)
	if t.useless = err; err != nil { // it was meant to be kept, so it isn't used from memory instead
		t.lookAtAll()
	}
	return err
}

func (t *Trust) keepIn(path string) error {
	lock, err := hold(path)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return errors.Join(refuse("%s is already there", path), lock.Close())
	}
	t.path, t.lock, t.unsaved, t.useless = path, lock, true, nil
	if err := t.keep(); err != nil {
		t.path = ""
		return errors.Join(err, lock.Close())
	}
	return nil
}

// Close ends every connection and lets go of the file, for another to load. t can't be used after it.
func (t *Trust) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.useless = refuse("it was closed")
	t.lookAtAll()
	if t.lock == nil {
		return nil
	}
	lock := t.lock
	t.lock = nil
	return lock.Close()
}

// Load reads what KeepIn saved, and writes it once more, which shows that saving works before anyone is let in. A file
// that is missing or can't be read is an error, never an empty Trust.
func Load(path string) (*Trust, error) {
	lock, err := hold(path) // two at once could each save what the other doesn't know
	if err != nil {
		return nil, err
	}
	t, err := load(path)
	if err != nil {
		return nil, errors.Join(err, lock.Close())
	}
	t.path, t.lock, t.unsaved = path, lock, true
	t.keep()
	return t, nil
}

func load(path string) (*Trust, error) {
	b, err := read(path)
	if err != nil {
		return nil, err
	}
	var k kept
	if err := exact(b, &k); err != nil { // a part that is missing would count as empty
		return nil, refuse("%s can't be read", path)
	}
	if k.Company == "" {
		return nil, refuse("%s is incomplete", path)
	}
	t := newTrust(k.Company, k.Least)
	if len(k.Record) > 0 {
		if t.owner, err = readRecord(k.Record, k.Company); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	if len(k.List) > 0 {
		if t.list, err = readList(k.List, k.Company); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if t.list.owner.compare(t.owner) != 0 {
			return nil, refuse("%s has a list from another owner", path)
		}
	}
	for _, raw := range k.Removals {
		r, err := readRemoval(raw, k.Company)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if t.waiting[r.by] == nil {
			t.waiting[r.by] = map[string][]byte{}
		}
		t.waiting[r.by][r.Key] = raw
	}
	for _, by := range k.More {
		t.more[by] = true
	}
	t.clash, t.floor, t.guarded, t.guard = k.Clash, k.Floor, k.Guarded, k.Guard
	return t, nil
}
