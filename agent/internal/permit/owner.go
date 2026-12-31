package permit

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"errors"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	paperSum = 3
	maxDrift = 5 * time.Minute
	stale    = 7 * 24 * time.Hour
)

var maxBody = listKind.max/4*3 - (4 << 10) // as it is sent it's a third longer, and has a key and a signature

// paper is the recovery key as it is printed: its seed and a check for typing mistakes, in seven groups of eight.
func paper(seed []byte) string {
	h := sha256.Sum256(append([]byte("fleet recovery paper v1\n"), seed...))
	s := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(append(slices.Clone(seed), h[:paperSum]...))
	var out []string
	for g := range slices.Chunk([]byte(s), 8) {
		out = append(out, string(g))
	}
	return strings.Join(out, "-")
}

func readPaper(text string) (ssh.Signer, error) {
	text = strings.ToUpper(strings.NewReplacer("-", "", " ", "", "\n", "").Replace(text))
	b, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(text)
	if err != nil || len(b) != ed25519.SeedSize+paperSum {
		return nil, refuse("that isn't a whole recovery key")
	}
	if want := strings.ReplaceAll(paper(b[:ed25519.SeedSize]), "-", ""); want != text {
		return nil, refuse("there's a typing mistake in that recovery key")
	}
	return ssh.NewSignerFromSigner(ed25519.NewKeyFromSeed(b[:ed25519.SeedSize]))
}

// Owner is the owner's app. It makes one change at a time: it saves the complete new list first, then signs it, then says
// that it's done. A list that was signed therefore never says less than what is saved.
type Owner struct {
	mu      sync.Mutex
	key     ssh.Signer
	path    string
	lock    *os.File // so that a second copy of the app can't sign too
	s       ownerState
	useless error // why this can't sign any more until it's opened again

	// Clocks gives the time from elsewhere, to compare with this computer's before anything is signed. nil leaves it out.
	Clocks func() []time.Time
}

type ownerState struct {
	Company string `json:"company"`
	Record  []byte `json:"record"`
	Body    []byte `json:"body"` // the newest list, as it is or will be signed
	// Doubt is why the owner has to look through the list before anything more is signed.
	Doubt string `json:"doubt"`
}

// Setup is a new company whose recovery key isn't on paper yet. Nothing is saved: if it's interrupted, start again.
type Setup struct {
	Paper    string
	recovery ssh.Signer
}

// NewCompany makes a recovery key.
func NewCompany() (*Setup, error) {
	seed := make([]byte, ed25519.SeedSize)
	rand.Read(seed)
	p := paper(seed)
	k, err := readPaper(p)
	return &Setup{p, k}, err
}

// Finish names the owner, once they have typed the paper's last group back. The recovery key is gone after it. device is
// the owner's own, which no admin can remove. It gives back the first list.
func (s *Setup) Finish(typed string, key ssh.Signer, device ssh.PublicKey, path string, now time.Time) (*Owner, []byte, error) {
	if g := strings.Split(s.Paper, "-"); !strings.EqualFold(strings.TrimSpace(typed), g[len(g)-1]) {
		return nil, nil, refuse("that isn't the end of the recovery key: print it again")
	}
	// The owner's device is kept from the first save on, so an interrupted start can't leave it out.
	first := &Draft{body: newBody(), owner: keyText(key.PublicKey())}
	if err := first.Keep(device); err != nil {
		return nil, nil, err
	}
	o, err := name(s.recovery, key, path, uint64(now.Unix()), first.body, "")
	if err != nil {
		return nil, nil, err
	}
	raw, err := o.Renew(now)
	if err != nil {
		return nil, nil, errors.Join(err, os.Remove(path), o.Close()) // so that it can be tried again
	}
	*s = Setup{}
	return o, raw, nil
}

// Recover makes key the owner's in place of one that was lost or stolen. old is the newest news there is, from the service
// or an admin. It fills in the list, but could be a thief's, so nothing is signed before Reviewed. Record can go out at once.
func Recover(text string, key ssh.Signer, old News, path string, now time.Time) (*Owner, error) {
	recovery, err := readPaper(text)
	if err != nil {
		return nil, err
	}
	company, number := CompanyOf(recovery.PublicKey()), uint64(now.Unix())
	b := newBody()
	was := map[string]bool{} // owners before this one, whose keys now count for nothing
	if r, err := readRecord(old.Record, company); err == nil {
		number = max(number, r.Number+1)
		was[r.Owner] = true
	}
	if l, err := readList(old.List, company); err == nil {
		number = max(number, l.owner.Number+1)
		b = l.body
		was[l.owner.Owner] = true
	}
	for o := range was { // whatever job a thief's list gives them
		b.retire(fingerprint(Named{Key: o}.Public()))
	}
	// Only the new key can be refused here. What else is wrong with an old list must not stop a recovery: the owner puts it
	// right before anything is signed.
	k := keyText(key.PublicKey())
	if slices.Contains(b.Removed, fingerprint(key.PublicKey())) {
		return nil, refuse("that key was removed: the owner needs a new one")
	}
	if has(b.Admins, k) || has(b.Macs, k) || slices.Contains(b.Kept, fingerprint(key.PublicKey())) {
		return nil, refuse("each key has one job: the owner needs a new one")
	}
	return name(recovery, key, path, number, b, "this list may be a thief's: check every admin and every removal")
}

func newBody() body {
	return body{Admins: []Named{}, Macs: []Named{}, Removed: []string{}, Kept: []string{}}
}

func name(recovery, key ssh.Signer, path string, number uint64, b body, doubt string) (*Owner, error) {
	company := CompanyOf(recovery.PublicKey())
	rec, err := recordKind.seal(record{company, number, keyText(key.PublicKey())}, recovery)
	if err != nil { // backstop: a key in memory always signs
		return nil, err
	}
	if _, err := readRecord(rec, company); err != nil { // such as another kind of key
		return nil, err
	}
	lock, err := hold(path)
	if err != nil {
		return nil, err
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return nil, errors.Join(refuse("%s is already there: open it instead", path), lock.Close())
	}
	o := &Owner{key: key, path: path, lock: lock, s: ownerState{Company: company, Record: rec, Doubt: doubt}}
	b.Record, b.Number = rec, 0
	o.s.Body = marshal(b)
	if err := write(path, marshal(o.s)); err != nil { // before the record leaves, so that a retry sends the same one
		return nil, errors.Join(err, o.Close())
	}
	return o, nil
}

// Close lets another copy of the app open the file. This one signs nothing after it.
func (o *Owner) Close() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.lock == nil {
		return nil
	}
	o.useless = refuse("the owner's app was closed")
	lock := o.lock
	o.lock = nil
	return lock.Close()
}

// OpenOwner opens what the app saved. newest is what the service and the Macs have. If that is newer than the file, the
// file is an old copy, and the owner has to look through the list before anything is signed.
func OpenOwner(path string, key ssh.Signer, newest News, now time.Time) (*Owner, error) {
	lock, err := hold(path)
	if err != nil {
		return nil, err
	}
	o := &Owner{key: key, path: path, lock: lock}
	fail := func(err error) (*Owner, error) { return nil, errors.Join(err, o.Close()) }
	b, err := read(path)
	if err != nil {
		return fail(err)
	}
	var mine body
	if exact(b, &o.s) != nil || exact(o.s.Body, &mine) != nil {
		return fail(refuse("%s can't be read", path))
	}
	rec, err := readRecord(o.s.Record, o.s.Company)
	if err != nil {
		return fail(err)
	}
	if rec.Owner != keyText(key.PublicKey()) {
		return fail(refuse("that isn't this owner's key"))
	}
	if r, err := readRecord(newest.Record, o.s.Company); err == nil && r.compare(rec) > 0 {
		return fail(refuse("the recovery key has named another owner"))
	}
	doubt, next := o.s.Doubt, mine
	var before []string // owners before this one
	if r, err := readRecord(newest.Record, o.s.Company); err == nil && r.compare(rec) < 0 {
		before = append(before, r.Owner)
	}
	if l, err := readList(newest.List, o.s.Company); err == nil {
		if l.owner.compare(rec) < 0 {
			before = append(before, l.owner.Owner)
		}
		if l.owner.compare(rec) > 0 {
			return fail(refuse("the recovery key has named another owner"))
		}
		if l.owner.compare(rec) == 0 && l.Number > mine.Number {
			// What was removed here stays removed, until the owner has looked.
			next, doubt = l.body, "this computer had an old copy of the list: check it, and the removals that were made here"
			for _, k := range mine.Removed {
				next.retire(k)
			}
		}
		if l.owner.compare(rec) == 0 && l.Number == mine.Number && l.hash != listKind.hash(o.s.Body) {
			doubt = "another copy of this app signed a different list with the same number: check it, and the removals from both"
			for _, k := range l.Removed {
				next.retire(k)
			}
		}
	}
	if mine.Number > 0 && doubt == "" && now.Sub(time.Unix(mine.Start, 0)) > stale {
		doubt = "this list wasn't renewed for a week: check it"
	}
	for _, k := range before {
		if k == rec.Owner { // named twice, the first time without an old list
			continue
		}
		if p := fingerprint(Named{Key: k}.Public()); !slices.Contains(next.Removed, p) {
			next.retire(p)
			doubt = "an owner before this one wasn't on the list as removed: check it"
		}
	}
	o.s.Body, o.s.Doubt = marshal(next), doubt
	if err := write(path, marshal(o.s)); err != nil { // always: what is there may not have reached the disk
		return fail(err)
	}
	return o, nil
}

// Company is the company's id.
func (o *Owner) Company() string { return o.s.Company }

// Invite starts an invitation from the owner's app.
func (o *Owner) Invite(what Joiner, now time.Time) (*Invite, error) {
	rec, err := readRecord(o.s.Record, o.s.Company)
	if err != nil { // backstop: it was read when the app opened
		return nil, err
	}
	return invite(o.s.Company, [2]uint64{rec.Number, o.List().Number}, what, now)
}

// Record is the owner record, to publish.
func (o *Owner) Record() []byte { return o.s.Record }

// Doubt is why the owner has to look through the list first, or "".
func (o *Owner) Doubt() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.s.Doubt
}

// Draft is a list being changed.
type Draft struct {
	body
	company string
	owner   string
}

// List is the list as it stands, for the owner to look at.
func (o *Owner) List() *Draft {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.draft()
}

func (o *Owner) draft() *Draft {
	d := &Draft{company: o.s.Company, owner: keyText(o.key.PublicKey())}
	if err := exact(o.s.Body, &d.body); err != nil { // backstop: it was read or written here
		panic(err)
	}
	return d
}

// Full is how full the list is, from 0 to 1. The app warns at a half.
func (d *Draft) Full() float64 {
	return max(float64(len(d.Removed))/MaxRemoved, float64(len(marshal(d.body)))/float64(maxBody))
}

// Renew signs the list as it stands for another month. It adds nothing that an admin sent.
func (o *Owner) Renew(now time.Time) ([]byte, error) {
	return o.Change(now, func(*Draft) error { return nil })
}

// Change makes one change and gives back the new list, signed. If signing itself fails the change is saved all the same,
// and Current signs it later.
func (o *Owner) Change(now time.Time, f func(*Draft) error) ([]byte, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.s.Doubt != "" {
		return nil, refuse("%s", o.s.Doubt)
	}
	return o.change(now, f)
}

// Reviewed is Change after the owner has looked through the whole list. f is what they put right.
func (o *Owner) Reviewed(now time.Time, f func(*Draft) error) ([]byte, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.change(now, f)
}

func (o *Owner) change(now time.Time, f func(*Draft) error) ([]byte, error) {
	if o.useless != nil {
		return nil, o.useless
	}
	if o.Clocks != nil {
		if err := clockRight(now, o.Clocks()); err != nil {
			return nil, err
		}
	}
	d := o.draft()
	if err := f(d); err != nil {
		return nil, err
	}
	d.Number = max(d.Number+1, uint64(now.Unix())) // up from the last, and never one that an old copy of this file could use again
	d.Start = now.Add(-Backdate).Unix()
	d.End = d.Start + int64(MaxLife/time.Second)
	if n := len(d.Removed); n > MaxRemoved && n > len(o.draft().Removed) {
		return nil, refuse("there is too much on that list")
	}
	if err := d.check(d.owner, d.company); err != nil {
		return nil, err
	}
	next := o.s
	next.Body, next.Doubt = marshal(d.body), ""
	if len(next.Body) > maxBody {
		return nil, refuse("the owner's list is full: make a new company and move the Macs to it")
	}
	if err := write(o.path, marshal(next)); err != nil {
		o.useless = refuse("the last change may be saved or not: open the owner's app again")
		return nil, err
	}
	o.s = next
	return o.sign()
}

func (o *Owner) sign() ([]byte, error) { return listKind.sealBody(o.s.Body, o.key) }

// Unlisted are the removals in n, by admins on the list, that the list doesn't have. The owner approves them as usual,
// and has to look at them after a recovery above all: the list it started from can be older than an approval.
func (o *Owner) Unlisted(n News) [][]byte {
	d, out := o.List(), [][]byte{}
	for _, raw := range n.Removals {
		if r, err := readRemoval(raw, d.company); err == nil && has(d.Admins, r.by) && !slices.Contains(d.Removed, r.Key) {
			out = append(out, raw)
		}
	}
	return out
}

// Current signs what is saved once more, for when the app stopped before it went out. It's the same list, not a new one.
func (o *Owner) Current() ([]byte, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.useless != nil {
		return nil, o.useless
	}
	if o.s.Doubt != "" {
		return nil, refuse("%s", o.s.Doubt)
	}
	return o.sign()
}

// clockRight compares this computer's clock with the middle one of others.
func clockRight(now time.Time, others []time.Time) error {
	if len(others) == 0 {
		return refuse("no other clock could be asked, so nothing is signed")
	}
	slices.SortFunc(others, time.Time.Compare)
	if d := now.Sub(others[len(others)/2]).Abs(); d > maxDrift {
		return refuse("this computer's clock is wrong by %s", d.Round(time.Minute))
	}
	return nil
}

func add(to []string, s string) []string {
	i, found := slices.BinarySearch(to, s)
	if found {
		return to
	}
	return slices.Insert(slices.Clone(to), i, s)
}

func drop(from []string, s string) []string {
	return slices.DeleteFunc(slices.Clone(from), func(x string) bool { return x == s })
}

func (d *Draft) addNamed(to *[]Named, k ssh.PublicKey, name string) error {
	if err := plainKey(k); err != nil {
		return err
	}
	if slices.Contains(d.Removed, fingerprint(k)) {
		return refuse("that key was removed: it needs a new one")
	}
	if slices.Contains(d.Kept, fingerprint(k)) {
		return refuse("each key has one job, and that one is a device's")
	}
	if has(*to, keyText(k)) {
		return refuse("it's on the list already")
	}
	*to = append(*to, Named{keyText(k), name})
	slices.SortFunc(*to, byKey)
	return nil
}

// AddAdmin makes k an admin's. It has to be a new key, made for this.
func (d *Draft) AddAdmin(k ssh.PublicKey, name string) error { return d.addNamed(&d.Admins, k, name) }

// AddMac puts a Mac on the list under a name of its own.
func (d *Draft) AddMac(k ssh.PublicKey, name string) error {
	if slices.ContainsFunc(d.Macs, func(m Named) bool { return m.Name == name }) {
		return refuse("there is a Mac named %s already", name)
	}
	return d.addNamed(&d.Macs, k, name)
}

// Remove ends a key's use for good, whatever it was for.
func (d *Draft) Remove(k ssh.PublicKey) error {
	if err := plainKey(k); err != nil {
		return err
	}
	if keyText(k) == d.owner {
		return refuse("only the recovery key replaces the owner")
	}
	d.retire(fingerprint(k))
	return nil
}

func (d *Draft) remove(p string) { d.Removed, d.Kept = add(d.Removed, p), drop(d.Kept, p) }

// Keep makes a device one that no admin can remove. For one that was removed, it takes that back.
func (d *Draft) Keep(device ssh.PublicKey) error {
	if err := plainKey(device); err != nil {
		return err
	}
	if t := keyText(device); t == d.owner || has(d.Admins, t) || has(d.Macs, t) {
		return refuse("only a device is kept")
	}
	d.Removed, d.Kept = drop(d.Removed, fingerprint(device)), add(d.Kept, fingerprint(device))
	return nil
}

// ApproveRemoval puts an admin's removal on the list. From then on it has the owner's limit in time.
func (d *Draft) ApproveRemoval(raw []byte) error {
	r, err := readRemoval(raw, d.company)
	if err != nil {
		return err
	}
	if !has(d.Admins, r.by) {
		return refuse("a removal is signed by one of the admins")
	}
	if slices.Contains(d.Kept, r.Key) {
		return refuse("the owner keeps that device, so an admin can't remove it")
	}
	for _, n := range slices.Concat(d.Admins, d.Macs, []Named{{Key: d.owner}}) {
		if fingerprint(n.Public()) == r.Key {
			return refuse("an admin can remove only devices")
		}
	}
	d.remove(r.Key)
	return nil
}

// ReadNewMac says which Mac an admin has added, for the owner to approve.
func (d *Draft) ReadNewMac(raw []byte) (mac Named, by string, err error) {
	var m newMac
	_, k, err := newMacKind.open(raw, &m)
	if err != nil {
		return mac, "", err
	}
	if m.Company != d.company {
		return mac, "", refuse("that's another company's Mac")
	}
	for _, a := range d.Admins {
		if a.Key == keyText(k) {
			by = a.Name
		}
	}
	if by == "" && keyText(k) != d.owner {
		return mac, "", refuse("a new Mac is signed by the owner or an admin")
	}
	if _, err := parseKey(m.Mac.Key); err != nil {
		return mac, "", err
	}
	return m.Mac, by, nil
}

// ApproveMac puts a Mac that an admin has added on the list.
func (d *Draft) ApproveMac(raw []byte) error {
	m, _, err := d.ReadNewMac(raw)
	if err != nil {
		return err
	}
	return d.AddMac(m.Public(), m.Name)
}
