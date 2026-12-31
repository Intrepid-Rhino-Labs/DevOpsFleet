package permit

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	// Quorum is how many admins it takes to change who the admins are, and the fewest a company has.
	Quorum = 2

	maxAdmins  = 32
	maxRemoved = 10000
	maxSigned  = 2 << 20

	// What a signature is about goes in front of what is signed, so one kind can't pass for another. An SSH
	// certificate or sign-in starts with a length, never with these letters.
	listKind    = "fleet admin list v1\n"
	removalKind = "fleet removal v1\n"
)

// adminList is one version of who a company's admins are.
type adminList struct {
	Company string   `json:"company"` // empty in version 1, whose own hash is the company's id
	Version uint64   `json:"version"`
	Prev    string   `json:"prev"` // the hash of the version before
	Admins  []string `json:"admins"`
	// Removed is every key removed so far, so that a removal lasts when the admin who signed it leaves.
	Removed []string `json:"removed"`
}

type removal struct {
	Company string `json:"company"`
	Key     string `json:"key"` // its fingerprint
	At      int64  `json:"at"`
}

type signature struct {
	Key string `json:"key"`
	Sig []byte `json:"sig"`
}

// signed is a body as it was signed, with its signatures.
type signed struct {
	Body []byte      `json:"body"`
	Sigs []signature `json:"sigs"`
}

func keyText(k ssh.PublicKey) string { return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) }

func parseKey(text string) (ssh.PublicKey, error) {
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(text))
	if err != nil || keyText(k) != text {
		return nil, refuse("a key can't be read")
	}
	return k, plainKey(k)
}

func hash(body []byte) string {
	h := sha256.Sum256(append([]byte(listKind), body...))
	return hex.EncodeToString(h[:])
}

func seal(kind string, v any, by []ssh.Signer) ([]byte, error) {
	body, err := json.Marshal(v)
	if err != nil { // backstop: these types always marshal
		return nil, err
	}
	s := signed{Body: body}
	for _, k := range by {
		sig, err := k.Sign(rand.Reader, append([]byte(kind), body...))
		if err != nil {
			return nil, err
		}
		s.Sigs = append(s.Sigs, signature{keyText(k.PublicKey()), ssh.Marshal(sig)})
	}
	return json.Marshal(s)
}

func strict(raw []byte, into any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	return d.Decode(into)
}

// open reads raw into v and gives back its body and who really signed it, each once.
func open(kind string, raw []byte, v any) (body []byte, by []string, err error) {
	if len(raw) > maxSigned {
		return nil, nil, refuse("it's too long")
	}
	var s signed
	if err := strict(raw, &s); err != nil {
		return nil, nil, refuse("it can't be read")
	}
	if err := strict(s.Body, v); err != nil {
		return nil, nil, refuse("what was signed can't be read")
	}
	// Only the one way seal writes it: no repeated or misspelled names, and nothing after it.
	if again, err := json.Marshal(v); err != nil || !bytes.Equal(again, s.Body) {
		return nil, nil, refuse("what was signed isn't in its usual form")
	}
	if len(s.Sigs) > maxAdmins {
		return nil, nil, refuse("it has too many signatures")
	}
	for _, one := range s.Sigs {
		k, err := parseKey(one.Key)
		if err != nil {
			return nil, nil, err
		}
		var sig ssh.Signature
		if err := ssh.Unmarshal(one.Sig, &sig); err != nil {
			return nil, nil, refuse("a signature can't be read")
		}
		if err := k.Verify(append([]byte(kind), s.Body...), &sig); err != nil {
			return nil, nil, refuse("a signature is wrong")
		}
		if slices.Contains(by, one.Key) {
			return nil, nil, refuse("someone signed twice")
		}
		by = append(by, one.Key)
	}
	return s.Body, by, nil
}

func (l *adminList) check() error {
	if len(l.Admins) < Quorum || len(l.Admins) > maxAdmins {
		return refuse("a company has %d to %d admins", Quorum, maxAdmins)
	}
	if !slices.IsSorted(l.Admins) || len(slices.Compact(slices.Clone(l.Admins))) != len(l.Admins) {
		return refuse("the admins must be in order, each once")
	}
	if len(l.Removed) > maxRemoved {
		return refuse("too many keys were removed")
	}
	if !slices.IsSorted(l.Removed) || len(slices.Compact(slices.Clone(l.Removed))) != len(l.Removed) {
		return refuse("the removed keys must be in order, each once")
	}
	for _, a := range l.Admins {
		k, err := parseKey(a)
		if err != nil {
			return err
		}
		if slices.Contains(l.Removed, ssh.FingerprintSHA256(k)) {
			return refuse("a removed key can't be an admin")
		}
	}
	return nil
}

// Trust is what one Mac or client knows about its company. It only moves forward: it never goes back to an older list,
// and never forgets a removal.
type Trust struct {
	mu      sync.RWMutex
	company string
	list    adminList
	hash    string
	removed map[string]bool // by fingerprint
	path    string          // where it's kept, or "" for memory only
	unsaved bool            // in use, but the last try to save it failed
	changed chan struct{}   // closed at the next change
}

func texts(keys []ssh.PublicKey) []string {
	out := []string{}
	for _, k := range keys {
		out = append(out, keyText(k))
	}
	slices.Sort(out)
	return out
}

// DraftCompany makes a company's first list, signed by one of its admins. Each of the others then adds theirs with
// SignCompany, on their own device, which shows that every key on it is really held.
func DraftCompany(admins []ssh.PublicKey, by ssh.Signer) ([]byte, error) {
	raw, err := seal(listKind, adminList{Version: 1, Admins: texts(admins), Removed: []string{}}, nil)
	if err != nil { // backstop: these types always marshal
		return nil, err
	}
	return SignCompany(raw, by)
}

// SignCompany adds an admin's signature to a company's first list.
func SignCompany(raw []byte, by ssh.Signer) ([]byte, error) {
	var l adminList
	if _, _, err := open(listKind, raw, &l); err != nil {
		return nil, err
	}
	if err := l.checkFirst(); err != nil {
		return nil, err
	}
	return addSignature(raw, l.Admins, by)
}

// NewCompany does all of that where every admin's key is at hand.
func NewCompany(admins []ssh.Signer) (raw []byte, id string, err error) {
	if len(admins) == 0 {
		return nil, "", refuse("a company has %d to %d admins", Quorum, maxAdmins)
	}
	var keys []ssh.PublicKey
	for _, a := range admins {
		keys = append(keys, a.PublicKey())
	}
	if raw, err = DraftCompany(keys, admins[0]); err != nil {
		return nil, "", err
	}
	for _, a := range admins[1:] {
		if raw, err = SignCompany(raw, a); err != nil {
			return nil, "", err
		}
	}
	t, err := Found(raw, "")
	if err != nil {
		return nil, "", err
	}
	return raw, t.company, nil
}

// addSignature signs what others have signed already. Only someone in may can, and only once.
func addSignature(raw []byte, may []string, by ssh.Signer) ([]byte, error) {
	var s signed
	if err := strict(raw, &s); err != nil { // backstop: open has read it
		return nil, err
	}
	me := keyText(by.PublicKey())
	if !slices.Contains(may, me) {
		return nil, refuse("only one of the admins can sign this")
	}
	if slices.ContainsFunc(s.Sigs, func(x signature) bool { return x.Key == me }) {
		return nil, refuse("you have signed this already")
	}
	sig, err := by.Sign(rand.Reader, append([]byte(listKind), s.Body...))
	if err != nil {
		return nil, err
	}
	s.Sigs = append(s.Sigs, signature{me, ssh.Marshal(sig)})
	return json.Marshal(s)
}

func (l *adminList) checkFirst() error {
	if l.Version != 1 || l.Company != "" || l.Prev != "" || len(l.Removed) != 0 {
		return refuse("that isn't a company's first list")
	}
	return l.check()
}

// Found starts from a company's first list. id is the company's id, learned from an admin and not from the relay. Only
// NewCompany, whose list was just made here, leaves it out.
func Found(raw []byte, id string) (*Trust, error) {
	var l adminList
	body, by, err := open(listKind, raw, &l)
	if err != nil {
		return nil, err
	}
	if id != "" && hash(body) != id {
		return nil, refuse("that's another company's list")
	}
	if err := l.checkFirst(); err != nil {
		return nil, err
	}
	if slices.Sort(by); !slices.Equal(by, l.Admins) {
		return nil, refuse("every admin signs a company's first list")
	}
	return &Trust{company: hash(body), list: l, hash: hash(body), removed: map[string]bool{}}, nil
}

// Company is the company's id.
func (t *Trust) Company() string { return t.company }

// Version is the version of the admin list in use.
func (t *Trust) Version() uint64 {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.list.Version
}

func (t *Trust) isAdmin(k ssh.PublicKey) bool {
	return k != nil && slices.Contains(t.list.Admins, keyText(k))
}

// Propose signs the list that would follow the one in use. It changes nothing until Advance accepts it.
func (t *Trust) Propose(admins []ssh.PublicKey, by []ssh.Signer) ([]byte, error) {
	t.mu.RLock()
	l := adminList{Company: t.company, Version: t.list.Version + 1, Prev: t.hash, Admins: texts(admins), Removed: []string{}}
	for k := range t.removed {
		l.Removed = append(l.Removed, k)
	}
	t.mu.RUnlock()
	slices.Sort(l.Removed)
	if err := l.check(); err != nil {
		return nil, err
	}
	return seal(listKind, l, by)
}

// Change is what a proposed admin list would do, for an admin to look at before signing it.
type Change struct {
	Version        uint64
	Adds, TakesOut []ssh.PublicKey
	Signed         int // by admins in use, so far
}

// next reads a list that would follow the one in use, however many have signed it. t.mu is held.
func (t *Trust) next(raw []byte) (l adminList, body []byte, signed int, err error) {
	body, by, err := open(listKind, raw, &l)
	if err != nil {
		return l, nil, 0, err
	}
	if l.Company != t.company {
		return l, nil, 0, refuse("that's another company's list")
	}
	if l.Version != t.list.Version+1 {
		return l, nil, 0, refuse("version %d can't follow version %d", l.Version, t.list.Version)
	}
	if l.Prev != t.hash {
		return l, nil, 0, refuse("it follows a different list from the one in use")
	}
	if err := l.check(); err != nil {
		return l, nil, 0, err
	}
	for _, k := range t.list.Removed {
		if !slices.Contains(l.Removed, k) {
			return l, nil, 0, refuse("it leaves out a key that was removed")
		}
	}
	// Removed here but not in the new list: whoever wrote it hadn't seen that removal.
	for _, a := range l.Admins {
		k, err := parseKey(a)
		if err != nil { // backstop: check has read every key already
			return l, nil, 0, err
		}
		if t.removed[ssh.FingerprintSHA256(k)] {
			return l, nil, 0, refuse("a removed key can't be an admin")
		}
	}
	for _, k := range by {
		if slices.Contains(t.list.Admins, k) { // those in use, never those it would bring in
			signed++
		}
	}
	return l, body, signed, nil
}

// Review says what a proposed list would change.
func (t *Trust) Review(raw []byte) (*Change, error) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	l, _, signed, err := t.next(raw)
	if err != nil {
		return nil, err
	}
	c := &Change{Version: l.Version, Signed: signed}
	for _, pair := range []struct {
		from, in []string
		to       *[]ssh.PublicKey
	}{{l.Admins, t.list.Admins, &c.Adds}, {t.list.Admins, l.Admins, &c.TakesOut}} {
		for _, a := range pair.from {
			if k, err := parseKey(a); err == nil && !slices.Contains(pair.in, a) {
				*pair.to = append(*pair.to, k)
			}
		}
	}
	return c, nil
}

// CoSign adds an admin's signature to a proposed list, on that admin's own device and after Review.
func (t *Trust) CoSign(raw []byte, by ssh.Signer) ([]byte, error) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if _, _, _, err := t.next(raw); err != nil {
		return nil, err
	}
	return addSignature(raw, t.list.Admins, by)
}

// Advance moves to the next admin list. One that was missed has to come first.
func (t *Trust) Advance(raw []byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.advance(raw); err != nil {
		return err
	}
	return t.keep()
}

// advance is Advance without saving. t.mu is held.
func (t *Trust) advance(raw []byte) error {
	l, body, n, err := t.next(raw)
	if err != nil {
		return err
	}
	if n < Quorum {
		return refuse("changing the admins takes %d of them", Quorum)
	}
	for _, k := range l.Removed {
		t.removed[k] = true
	}
	t.list, t.hash = l, hash(body)
	t.wake()
	return nil
}

// SignRemoval takes a key's access away for good. The key can be a device's or a Mac's.
func (t *Trust) SignRemoval(key ssh.PublicKey, by ssh.Signer, now time.Time) ([]byte, error) {
	if err := plainKey(key); err != nil {
		return nil, err
	}
	return seal(removalKind, removal{t.company, ssh.FingerprintSHA256(key), now.Unix()}, []ssh.Signer{by})
}

// Remove takes in a removal. Taking the same one in again changes nothing, so an old one is harmless.
func (t *Trust) Remove(raw []byte) error {
	r, by, err := openRemoval(raw)
	if err != nil {
		return err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.remove(r, by); err != nil {
		return err
	}
	return t.keep()
}

func openRemoval(raw []byte) (r removal, by []string, err error) {
	_, by, err = open(removalKind, raw, &r)
	return r, by, err
}

// remove is Remove without saving. t.mu is held.
func (t *Trust) remove(r removal, by []string) error {
	if r.Company != t.company {
		return refuse("that's another company's removal")
	}
	if t.removed[r.Key] {
		return nil // whoever signed it, so that one from an admin who has left since is no fault
	}
	if !slices.ContainsFunc(by, func(k string) bool { return slices.Contains(t.list.Admins, k) }) {
		return refuse("a removal is signed by one of the admins")
	}
	for _, a := range t.list.Admins {
		if k, err := parseKey(a); err == nil && ssh.FingerprintSHA256(k) == r.Key {
			return refuse("removing an admin takes a new admin list")
		}
	}
	if len(t.removed) >= maxRemoved {
		return refuse("too many keys were removed")
	}
	t.removed[r.Key] = true
	t.wake()
	return nil
}

// Changed is closed at the next change to what t knows. Ask for it before looking, so that no change is missed.
func (t *Trust) Changed() <-chan struct{} {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.changed == nil {
		t.changed = make(chan struct{})
	}
	return t.changed
}

// wake tells those waiting on Changed, and marks t as not saved yet. t.mu is held.
func (t *Trust) wake() {
	t.unsaved = true
	if t.changed != nil {
		close(t.changed)
		t.changed = nil
	}
}

// keep saves what was accepted. It's in use already: a full disk mustn't let a removed person in. Until it's saved a
// restart would lose it, so every later call tries again, and Receipt says nothing.
func (t *Trust) keep() error {
	if t.path != "" && t.unsaved {
		if err := save(t.path, t.company, t.list, t.hash, t.removed); err != nil {
			return fmt.Errorf("in use, but not saved: %w", err)
		}
	}
	t.unsaved = false
	return nil
}

// kept is the file a Trust is kept in. It is this Mac's own, as authorized_keys is, so it isn't signed.
type kept struct {
	Company string    `json:"company"`
	Hash    string    `json:"hash"`
	List    adminList `json:"list"`
	Removed []string  `json:"removed"`
}

func save(path, company string, l adminList, h string, removed map[string]bool) error {
	k := kept{company, h, l, []string{}}
	for r := range removed {
		k.Removed = append(k.Removed, r)
	}
	slices.Sort(k.Removed)
	b, err := json.Marshal(k)
	if err != nil { // backstop: these types always marshal
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".trust.*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil { // backstop: needs a failing disk
		return err
	}
	return os.Rename(f.Name(), path)
}

// KeepIn saves t in path now and after every change. It never replaces a file.
func (t *Trust) KeepIn(path string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		return refuse("%s is already there", path)
	}
	if err := save(path, t.company, t.list, t.hash, t.removed); err != nil {
		return err
	}
	t.path, t.unsaved = path, false
	return nil
}

// Load reads what KeepIn saved. A file that can't be read is an error, never an empty Trust.
func Load(path string) (*Trust, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var k kept
	if err := strict(b, &k); err != nil {
		return nil, refuse("%s can't be read", path)
	}
	if k.Company == "" || k.Hash == "" || k.List.Version == 0 {
		return nil, refuse("%s is incomplete", path)
	}
	if err := k.List.check(); err != nil {
		return nil, err
	}
	t := &Trust{company: k.Company, list: k.List, hash: k.Hash, removed: map[string]bool{}, path: path}
	for _, r := range k.Removed {
		t.removed[r] = true
	}
	return t, nil
}
