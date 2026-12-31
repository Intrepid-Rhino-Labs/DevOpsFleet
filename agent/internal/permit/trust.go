package permit

import (
	"cmp"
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
	floor   int64                        // when the newest list started, so a time that has passed, whatever the clock says
	over    bool                         // the list was seen to end: setting the clock back doesn't undo it
	ended   map[string]map[string]int64  // permissions that were seen to end, by signer, and when each does by its own date
	guarded bool                         // this Mac holds the owner's key, or an admin's
	guard   string                       // that admin's

	path    string // where it's kept, or "" for memory only
	lock    *os.File
	version uint64 // goes up with each change
	saved   uint64 // the version on disk
	failed  bool   // the last try to save failed: nobody gets in, and nobody stays
	useless error  // why this can't be used at all any more
	closed  bool
	passes  map[*Pass]bool

	saving sync.Mutex // held while saving, without mu, so that a slow disk holds up no removal. Taken before mu.
}

func newTrust(company string, least [2]uint64) *Trust {
	return &Trust{company: company, least: least, waiting: map[string]map[string][]byte{}, more: map[string]bool{}, ended: map[string]map[string]int64{}, passes: map[*Pass]bool{}}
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
	if t.useless != nil || t.failed {
		return clock, errUnsaved
	}
	if t.list == nil {
		return clock, refuse("the owner's list hasn't come yet")
	}
	if t.clash {
		return clock, refuse("two different owner's lists have the same number: a newer one has to come")
	}
	now := t.now(clock)
	if t.over || !now.Before(t.list.end()) {
		t.listOver()
		return now, refuse("the owner's list has ended")
	}
	return now, nil
}

var errUnsaved = refuse("what this Mac knows can't be saved, so nobody gets in")

// decide runs f on what is known and saved. If that isn't saved yet it waits for it, without holding up any change.
func (t *Trust) decide(f func() error) error {
	for {
		t.mu.Lock()
		for p := range t.passes {
			p.recall() // what a connection has seen counts at once, not only when it's looked at next
		}
		if t.useless != nil || !t.unsaved() {
			break
		}
		t.mu.Unlock()
		if t.save() != nil {
			return errUnsaved
		}
	}
	err := f()
	t.mu.Unlock()
	t.save() // an end that f saw. If it can't be saved, everyone's access ends
	return err
}

func (t *Trust) unsaved() bool { return t.path != "" && t.saved != t.version }

// now is the clock's time, but never one that has passed for certain. t.mu is held.
func (t *Trust) now(clock time.Time) time.Time {
	if f := time.Unix(t.floor, 0); clock.Before(f) {
		return f
	}
	return clock
}

// An end that was seen is remembered for the list or the permission that ended, and not as a time that has passed: a
// clock that is wrong for a while would otherwise end everyone else's too. A newer list starts afresh. t.mu is held.
func (t *Trust) listOver() {
	if !t.over {
		t.over = true
		t.version++
	}
}

// maxEnded is how many ended permissions of one signer are remembered.
const maxEnded = 100

func (t *Trust) permissionOver(by, id string, end int64) {
	of := t.ended[by]
	if _, had := of[id]; had || end <= t.floor {
		return
	}
	if of == nil {
		of = map[string]int64{}
		t.ended[by] = of
	}
	of[id] = end
	if len(of) > maxEnded { // the one that its own date ends first goes, so a signer crowds out only their own
		first := slices.MinFunc(slices.Collect(maps.Keys(of)), func(a, b string) int {
			return cmp.Or(cmp.Compare(of[a], of[b]), cmp.Compare(a, b))
		})
		delete(of, first)
	}
	t.version++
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
	t.owner, t.list, t.clash, t.over = r, nil, false, false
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
	t.list, t.clash, t.over = l, false, false
	t.floor = max(t.floor, l.Start)
	for by, of := range t.ended {
		maps.DeleteFunc(of, func(_ string, end int64) bool { return end <= t.floor })
		if len(of) == 0 {
			delete(t.ended, by)
		}
	}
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
	t.mu.Unlock()
	return errors.Join(append(bad, t.save())...)
}

// changed ends whatever is no longer permitted, at once: saving comes after it, and a disk can be slow. t.mu is held, and
// whoever holds it calls save once it's free.
func (t *Trust) changed() {
	t.version++
	t.lookAtAll()
}

// lookAtAll ends every connection that is no longer permitted. t.mu is held.
func (t *Trust) lookAtAll() {
	var gone []*Pass
	for p := range t.passes {
		if err := p.judge(); err != nil && p.leave() {
			p.why = err
			gone = append(gone, p)
		}
	}
	finish(gone...)
}

// Guard is for a computer that holds the owner's key, or one admin's. From then on it lets in only people whom the owner
// let in, or that admin: otherwise another admin could open a terminal here and use the key. admin is nil for the
// owner's, and after that no admin's loosens it. It is set on the Mac itself, and nothing that is sent can change it.
func (t *Trust) Guard(admin ssh.PublicKey) error {
	t.mu.Lock()
	who := ""
	if admin != nil {
		who = keyText(admin)
	}
	if t.guarded && t.guard != who { // two keys on one computer: only the owner may let people in
		who = ""
	}
	t.guarded, t.guard = true, who
	t.changed()
	t.mu.Unlock()
	return t.save()
}

// kept is the file a Trust is kept in. What comes from others is signed, and is checked again when it's read.
type kept struct {
	Company  string                      `json:"company"`
	Least    [2]uint64                   `json:"least"`
	Record   []byte                      `json:"record"`
	List     []byte                      `json:"list"`
	Clash    bool                        `json:"clash"`
	Removals [][]byte                    `json:"removals"`
	More     []string                    `json:"more"`
	Floor    int64                       `json:"floor"`
	Over     bool                        `json:"over"`
	Ended    map[string]map[string]int64 `json:"ended"`
	Guarded  bool                        `json:"guarded"`
	Guard    string                      `json:"guard"`
}

// save saves everything as one file, unless it's saved already. Until that works nobody gets in, and every later call
// tries again. Only one runs at a time, so an older state can't replace a newer one.
func (t *Trust) save() error {
	t.saving.Lock()
	defer t.saving.Unlock()
	t.mu.Lock()
	if t.useless != nil || !t.unsaved() {
		defer t.mu.Unlock()
		return t.useless
	}
	version, path := t.version, t.path
	b := t.file()
	t.mu.Unlock()
	err := write(path, b)
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.failed = err != nil; t.failed {
		t.lookAtAll()
		return fmt.Errorf("not saved: %w", err)
	}
	t.saved = version
	return nil
}

func (t *Trust) file() []byte {
	k := kept{Company: t.company, Least: t.least, Clash: t.clash, Removals: t.removals(), More: slices.Sorted(maps.Keys(t.more)), Floor: t.floor,
		Over: t.over, Ended: t.ended, Guarded: t.guarded, Guard: t.guard}
	if t.owner != nil {
		k.Record = t.owner.raw
	}
	if t.list != nil {
		k.List = t.list.raw
	}
	return marshal(k)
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
	if t.closed {
		defer t.mu.Unlock()
		return t.useless
	}
	if t.path != "" {
		defer t.mu.Unlock()
		return refuse("it's kept in %s already", t.path)
	}
	lock, err := hold(path)
	if err == nil {
		if _, there := os.Lstat(path); !errors.Is(there, os.ErrNotExist) {
			err = errors.Join(refuse("%s is already there", path), lock.Close())
		}
	}
	if err == nil {
		t.path, t.lock, t.useless = path, lock, nil
		t.version++
	}
	t.mu.Unlock()
	if err == nil {
		if err = t.save(); err == nil {
			return nil
		}
	}
	// It was meant to be kept, so it isn't used from memory instead.
	t.saving.Lock() // another save can be under way, and needs the file's lock until it ends
	defer t.saving.Unlock()
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.lock != nil {
		err = errors.Join(err, t.lock.Close())
	}
	t.path, t.lock, t.failed, t.useless = "", nil, false, err
	t.lookAtAll()
	return err
}

// Close ends every connection and lets go of the file, for another to load. t can't be used after it.
func (t *Trust) Close() error {
	t.mu.Lock()
	t.useless, t.closed = refuse("it was closed"), true
	t.lookAtAll()
	t.mu.Unlock()
	t.saving.Lock() // a save that is under way has to end first
	defer t.saving.Unlock()
	t.mu.Lock()
	defer t.mu.Unlock()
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
	t.path, t.lock, t.version = path, lock, 1
	t.save()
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
	if k.Ended != nil { // backstop: a file always has it
		t.ended = k.Ended
	}
	t.clash, t.floor, t.over, t.guarded, t.guard = k.Clash, k.Floor, k.Over, k.Guarded, k.Guard
	return t, nil
}
