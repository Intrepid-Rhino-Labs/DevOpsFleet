package permit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	// MaxLife is the longest an owner's list or a permission lasts. It's a day less than the 30 that Fleet promises, so
	// that clocks which differ a little don't stretch those.
	MaxLife = 29 * 24 * time.Hour
	// Backdate is how far before now a list or a permission starts, for a clock that is a little behind.
	Backdate = 5 * time.Minute

	maxAdmins = 32
	// MaxRemoved is the most keys an owner's list can hold as removed.
	MaxRemoved = 20000
	// spare is room beyond that for the keys of owners who were replaced, so that a full list can't stop a recovery.
	spare   = 100
	maxMacs = 2000
	maxKept = 2000
)

// record is the recovery key's word on who the owner is. The highest number counts.
type record struct {
	Company string `json:"company"`
	Number  uint64 `json:"number"`
	Owner   string `json:"owner"`
}

type ownerRecord struct {
	record
	raw  []byte
	hash string
}

// CompanyOf is the id of the company whose recovery key is k.
func CompanyOf(k ssh.PublicKey) string {
	h := sha256.Sum256(append([]byte("fleet company v1\n"), k.Marshal()...))
	return hex.EncodeToString(h[:])
}

// CompanyCode is a company's id for people to compare. Its name proves nothing: anyone can make a company with any name.
func CompanyCode(company string) string { return code("fleet company code v1\n", []byte(company)) }

func readRecord(raw []byte, company string) (*ownerRecord, error) {
	r := &ownerRecord{raw: raw}
	body, by, err := recordKind.open(raw, &r.record)
	if err != nil {
		return nil, err
	}
	if r.Company != company || CompanyOf(by) != company {
		return nil, refuse("that isn't from this company's recovery key")
	}
	if _, err := parseKey(r.Owner); err != nil {
		return nil, err
	}
	if r.Owner == keyText(by) {
		return nil, refuse("the recovery key can't be the owner's key")
	}
	r.hash = recordKind.hash(body)
	return r, nil
}

// compare is the one order for owner records, used everywhere. If the recovery key was used twice with one number, every
// Mac settles on the same record.
func (r *ownerRecord) compare(o *ownerRecord) int {
	switch {
	case r == o:
		return 0
	case o == nil:
		return 1
	case r == nil:
		return -1
	case r.Number != o.Number:
		return map[bool]int{true: 1, false: -1}[r.Number > o.Number]
	}
	return strings.Compare(r.hash, o.hash)
}

// Named is a key with the name people know it by.
type Named struct {
	Key  string `json:"key"`
	Name string `json:"name"`
}

// Public is n's key.
func (n Named) Public() ssh.PublicKey { k, _ := parseKey(n.Key); return k }

// body is all an owner's list says. It is always complete: nobody can hear who the admins are and not who was removed.
type body struct {
	Record  []byte   `json:"record"` // the owner record it belongs to
	Number  uint64   `json:"number"`
	Start   int64    `json:"start"`
	End     int64    `json:"end"`
	Admins  []Named  `json:"admins"`
	Macs    []Named  `json:"macs"`
	Removed []string `json:"removed"` // fingerprints: these keys count for nothing, in any job
	Kept    []string `json:"kept"`    // devices that no admin can remove
}

type ownersList struct {
	body
	owner   *ownerRecord
	raw     []byte
	hash    string
	removed map[string]bool
	kept    map[string]bool
}

func (l *ownersList) start() time.Time { return time.Unix(l.Start, 0) }
func (l *ownersList) end() time.Time   { return time.Unix(l.End, 0) }

func byKey(a, b Named) int { return strings.Compare(a.Key, b.Key) }

func has(in []Named, k string) bool {
	return slices.ContainsFunc(in, func(n Named) bool { return n.Key == k })
}

func inOrder[T any](s []T, cmp func(a, b T) int) bool {
	return s != nil && slices.IsSortedFunc(s, cmp) && len(slices.CompactFunc(slices.Clone(s), func(a, b T) bool { return cmp(a, b) == 0 })) == len(s)
}

func readList(raw []byte, company string) (*ownersList, error) {
	l := &ownersList{raw: raw}
	b, by, err := listKind.open(raw, &l.body)
	if err != nil {
		return nil, err
	}
	if l.owner, err = readRecord(l.Record, company); err != nil {
		return nil, err
	}
	if keyText(by) != l.owner.Owner {
		return nil, refuse("the owner didn't sign that list")
	}
	if err := l.check(l.owner.Owner, company); err != nil {
		return nil, err
	}
	l.index(b)
	return l, nil
}

func (l *ownersList) index(b []byte) {
	l.hash, l.removed, l.kept = listKind.hash(b), map[string]bool{}, map[string]bool{}
	for _, k := range l.Removed {
		l.removed[k] = true
	}
	for _, k := range l.Kept {
		l.kept[k] = true
	}
}

func (b *body) check(owner, company string) error {
	if b.Start < 0 || b.End <= b.Start || b.End-b.Start > int64(MaxLife/time.Second) {
		return refuse("an owner's list lasts at most %d days", int(MaxLife.Hours()/24))
	}
	if len(b.Admins) > maxAdmins || len(b.Macs) > maxMacs || len(b.Removed) > MaxRemoved+spare || len(b.Kept) > maxKept {
		return refuse("there is too much on that list")
	}
	if !inOrder(b.Admins, byKey) || !inOrder(b.Macs, byKey) || !inOrder(b.Removed, strings.Compare) || !inOrder(b.Kept, strings.Compare) {
		return refuse("what is on the list must be in order, each once")
	}
	for _, p := range slices.Concat(b.Removed, b.Kept) {
		if !isPrint(p) {
			return refuse("a fingerprint can't be read")
		}
	}
	if k, err := parseKey(owner); err != nil || slices.Contains(b.Removed, fingerprint(k)) {
		return refuse("the owner's key was removed: the owner needs a new one")
	}
	for i, n := range slices.Concat(b.Admins, b.Macs) {
		k, err := parseKey(n.Key)
		if err != nil {
			return err
		}
		if !plainName(n.Name) {
			return refuse("a name must be short printable text")
		}
		if n.Key == owner || CompanyOf(k) == company || (i < len(b.Admins) && has(b.Macs, n.Key)) {
			return refuse("each key has one job")
		}
		if _, gone := slices.BinarySearch(b.Removed, fingerprint(k)); gone {
			return refuse("a removed key can't have a job")
		}
	}
	return nil
}

// retire ends a key's use, whatever it was for.
func (b *body) retire(p string) {
	is := func(n Named) bool { return fingerprint(n.Public()) == p }
	b.Admins, b.Macs = slices.DeleteFunc(slices.Clone(b.Admins), is), slices.DeleteFunc(slices.Clone(b.Macs), is)
	b.Removed, b.Kept = add(b.Removed, p), drop(b.Kept, p)
}

// removal is one admin's word that a device's access is over.
type removal struct {
	Company string `json:"company"`
	Key     string `json:"key"` // its fingerprint
	At      int64  `json:"at"`
}

type openRemoval struct {
	removal
	by  string
	raw []byte
}

func readRemoval(raw []byte, company string) (*openRemoval, error) {
	r := &openRemoval{raw: raw}
	_, by, err := removalKind.open(raw, &r.removal)
	if err != nil {
		return nil, err
	}
	if r.Company != company {
		return nil, refuse("that's another company's removal")
	}
	if !isPrint(r.Key) {
		return nil, refuse("a fingerprint can't be read")
	}
	r.by = keyText(by)
	return r, nil
}

// newMac is one admin's word that a Mac has joined, for the owner to approve.
type newMac struct {
	Company string `json:"company"`
	Mac     Named  `json:"mac"`
}

// SignNewMac tells the owner of a Mac that joined, once its code was compared.
func (t *Trust) SignNewMac(mac ssh.PublicKey, name string, by ssh.Signer) ([]byte, error) {
	if err := plainKey(mac); err != nil {
		return nil, err
	}
	if !plainName(name) {
		return nil, refuse("a name must be short printable text")
	}
	return newMacKind.seal(newMac{t.company, Named{keyText(mac), name}}, by)
}

// SignRemoval takes a device's access away. It counts at once on a Mac that hears of it, and is limited in time only once
// the owner has put it on the list.
func (t *Trust) SignRemoval(device ssh.PublicKey, by ssh.Signer, now time.Time) ([]byte, error) {
	if err := plainKey(device); err != nil {
		return nil, err
	}
	return removalKind.seal(removal{t.company, fingerprint(device), now.Unix()}, by)
}

func marshal(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil { // backstop: these types always marshal
		panic(err)
	}
	return b
}
