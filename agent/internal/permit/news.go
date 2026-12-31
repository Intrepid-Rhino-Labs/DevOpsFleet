package permit

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"maps"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	// MaxNews is the longest News that is read.
	MaxNews     = 8 << 20
	maxRemovals = 4000 // in one News; more come in the next
	maxAsk      = 64
)

// News is what the service passes on. It needs no trust in whoever carries it: each part is signed, and one that isn't
// good is left out. All that a carrier can do is keep some of it back.
type News struct {
	Record   []byte   `json:"record,omitempty"`   // the newest owner record; the list carries its own
	List     []byte   `json:"list,omitempty"`     // the newest owner's list
	Removals [][]byte `json:"removals,omitempty"` // from admins, not on the list yet
	Macs     [][]byte `json:"macs,omitempty"`     // new ones, for the owner to approve; a Mac leaves these unread
	Ask      []byte   `json:"ask,omitempty"`      // comes back in the receipt, which shows that it's fresh
}

// ReadNews reads News from someone who isn't trusted.
func ReadNews(raw []byte) (n News, err error) {
	if len(raw) > MaxNews {
		return n, refuse("it's too long")
	}
	if exact(raw, &n) != nil {
		return News{}, refuse("it can't be read")
	}
	if len(n.Removals) > maxRemovals || len(n.Ask) > maxAsk {
		return News{}, refuse("there's too much of it")
	}
	return n, nil
}

// Bytes is n as ReadNews reads it.
func (n News) Bytes() []byte { return marshal(n) }

// News is what t knows, for a device to bring to a Mac inside its own session, where the relay can't see it.
// It can be more than a Mac reads at once: see NewsFor.
func (t *Trust) News() (n News) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.owner != nil {
		n.Record = t.owner.raw
	}
	if t.list != nil {
		n.List = t.list.raw
	}
	n.Removals = t.removals()
	return n
}

// NewsFor is the part of News that a Mac which signed receipt doesn't have, or with none the first part. A device goes by
// the receipt that each part brings until nothing is missing.
func (t *Trust) NewsFor(receipt []byte) News { return t.News().Missing(receipt) }

// receipt is what a Mac says it knows and has saved.
type receipt struct {
	Company string   `json:"company"`
	Owner   uint64   `json:"owner"`
	List    uint64   `json:"list"`
	Hashes  []string `json:"hashes"` // of the owner record and the list
	Clash   bool     `json:"clash"`
	Waiting []string `json:"waiting"` // admins' removals that aren't on the list yet
	More    bool     `json:"more"`    // an admin sent more than it could keep
	Ask     []byte   `json:"ask"`
	At      int64    `json:"at"`
}

// removalID names one admin's removal of a key. Another admin's removal of the same key is another one: it goes on
// counting when the first admin leaves.
func removalID(by, k string) string {
	h := sha256.Sum256([]byte(by))
	return k + " " + base64.RawStdEncoding.EncodeToString(h[:12])
}

func (t *Trust) receipt() receipt {
	r := receipt{Company: t.company, Hashes: []string{"", ""}, Clash: t.clash, Waiting: []string{}, More: len(t.more) > 0, Ask: []byte{}}
	r.Owner, r.List = t.numbers()
	if t.owner != nil {
		r.Hashes[0] = t.owner.hash
	}
	if t.list != nil {
		r.Hashes[1] = t.list.hash
	}
	for by, of := range t.waiting {
		for k := range of {
			r.Waiting = append(r.Waiting, removalID(by, k))
		}
	}
	slices.Sort(r.Waiting)
	return r
}

// Receipt says what this Mac knows, all of it read at one moment, and signed with the Mac's key. The service can't make one
// up. There is none for what isn't saved.
func (t *Trust) Receipt(mac ssh.Signer, ask []byte, now time.Time) ([]byte, error) {
	var r receipt
	err := t.decide(func() error { r = t.receipt(); return t.useless })
	if err != nil {
		return nil, err
	}
	r.At = now.Unix()
	r.Ask = append(r.Ask, ask...)
	return receiptKind.seal(r, mac)
}

// Receipt is what a Mac has confirmed. An old one says what it knew then, and not what it does now.
type Receipt struct {
	At          time.Time
	Owner, List uint64
	Clash, More bool
	r           receipt
}

// Waiting says whether the Mac had an admin's removal of k that wasn't on its list.
func (r *Receipt) Waiting(k ssh.PublicKey) bool {
	return slices.ContainsFunc(r.r.Waiting, func(id string) bool { return strings.HasPrefix(id, fingerprint(k)+" ") })
}

// Answers says whether the receipt was made after ask was.
func (r *Receipt) Answers(ask []byte) bool { return len(ask) > 0 && bytes.Equal(ask, r.r.Ask) }

// CheckReceipt reads a receipt that should be from mac.
func (t *Trust) CheckReceipt(raw []byte, mac ssh.PublicKey) (*Receipt, error) {
	var r receipt
	_, by, err := receiptKind.open(raw, &r)
	if err != nil {
		return nil, err
	}
	if r.Company != t.company {
		return nil, refuse("that's another company's receipt")
	}
	if !same(by, mac) {
		return nil, refuse("that Mac didn't sign it")
	}
	if len(r.Hashes) != 2 {
		return nil, refuse("it can't be read")
	}
	return &Receipt{time.Unix(r.At, 0), r.Owner, r.List, r.Clash, r.More, r}, nil
}

// UpToDate says whether the Mac knew exactly this owner and list, and every removal that t has, when it signed r.
func (t *Trust) UpToDate(r *Receipt) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	mine := t.receipt()
	theirs := map[string]bool{}
	for _, id := range r.r.Waiting {
		theirs[id] = true
	}
	for _, id := range mine.Waiting {
		if !theirs[id] {
			return false
		}
	}
	return !r.Clash && slices.Equal(mine.Hashes, r.r.Hashes)
}

// What follows is the service's. No Mac relies on it: it only decides what to send. It checks signatures all the same, or
// junk could keep a genuine removal from being sent.

func recordNumber(raw []byte) uint64 { var r record; peek(raw, &r); return r.Number }

func listNumbers(raw []byte) (owner, list uint64) {
	var b body
	peek(raw, &b)
	return recordNumber(b.Record), b.Number
}

// company is whose news it is. The first record or list that the service takes settles it.
func (n News) company() string {
	var r record
	var b body
	if _, ok := peek(n.Record, &r); !ok {
		peek(n.List, &b)
		peek(b.Record, &r)
	}
	return r.Company
}

// Merge adds what someone published to what the service keeps, n, if it's genuine: the newest record and list, and the
// removals by admins on that list until the list has them. A removal that comes before the list which names its admin is
// left out, so that admin's app publishes it again. The service keeps all of an admin's removals, more than a Mac does.
func (n News) Merge(more News) News {
	out := News{Record: n.Record, List: n.List, Macs: slices.Concat(n.Macs, more.Macs)}
	company := n.company()
	if company == "" {
		company = more.company()
	}
	if _, err := readRecord(more.Record, company); err == nil && (len(n.Record) == 0 || recordNumber(more.Record) > recordNumber(n.Record)) {
		out.Record = more.Record
	}
	if _, err := readList(more.List, company); err == nil {
		o1, l1 := listNumbers(n.List)
		o2, l2 := listNumbers(more.List)
		if len(n.List) == 0 || o2 > o1 || (o2 == o1 && l2 > l1) {
			out.List = more.List
		}
	}
	wanted, had := out.wanted(), map[string]bool{}
	take := func(raw []byte, checked bool) {
		by, k, ok := removalOf(raw)
		id := removalID(by, k)
		if !ok || had[id] || !wanted(by, k) {
			return
		}
		if _, err := readRemoval(raw, company); !checked && err != nil {
			return
		}
		had[id] = true
		out.Removals = append(out.Removals, raw)
	}
	for _, raw := range n.Removals {
		take(raw, true)
	}
	for _, raw := range more.Removals {
		take(raw, false)
	}
	return out
}

func removalOf(raw []byte) (by, k string, ok bool) {
	var r removal
	var s signed
	if _, ok = peek(raw, &r); ok {
		ok = strict(raw, &s) == nil
	}
	return s.Key, r.Key, ok
}

// wanted says whether a Mac with n's list keeps an admin's removal.
func (n News) wanted() func(by, k string) bool {
	var b body
	peek(n.List, &b)
	removed := map[string]bool{}
	for _, k := range b.Removed {
		removed[k] = true
	}
	return func(by, k string) bool { return has(b.Admins, by) && !removed[k] }
}

// Missing is the part of n that a Mac which signed raw doesn't have, or the first part if raw isn't a receipt. Of each
// admin's removals it's only those that a Mac keeps: what it won't keep would be sent for good, in place of another
// admin's. The list goes along with any removal.
func (n News) Missing(raw []byte) News {
	var r receipt
	if _, ok := peek(raw, &r); !ok || len(r.Hashes) != 2 {
		r = receipt{Hashes: []string{"", ""}}
	}
	out := News{}
	var rec record
	if b, ok := peek(n.Record, &rec); ok && rec.Number >= r.Owner && recordKind.hash(b) != r.Hashes[0] {
		out.Record = n.Record
	}
	wanted, of := n.wanted(), map[string]map[string][]byte{}
	for _, x := range n.Removals {
		if by, k, ok := removalOf(x); ok && wanted(by, k) {
			if of[by] == nil {
				of[by] = map[string][]byte{}
			}
			of[by][k] = x
		}
	}
	has, count, last := map[string]bool{}, map[string]int{}, map[string]string{} // the last two by who signed
	for _, id := range r.Waiting {
		has[id] = true
		k, by, _ := strings.Cut(id, " ")
		count[by]++
		last[by] = max(last[by], k)
	}
	for _, by := range slices.Sorted(maps.Keys(of)) {
		keys := slices.Sorted(maps.Keys(of[by]))
		// A Mac can have heard of others straight from a device. When it has no room left it takes only what comes before
		// the last that it keeps.
		if _, me, _ := strings.Cut(removalID(by, ""), " "); count[me] >= MaxWaiting {
			keys = slices.DeleteFunc(keys, func(k string) bool { return k > last[me] })
		}
		for _, k := range keys[:min(len(keys), MaxWaiting)] {
			if !has[removalID(by, k)] && len(out.Removals) < maxRemovals {
				out.Removals = append(out.Removals, of[by][k])
			}
		}
	}
	var l body
	if b, ok := peek(n.List, &l); ok && (listKind.hash(b) != r.Hashes[1] || r.Clash || len(out.Removals) > 0) {
		out.List = n.List
	}
	return out
}

// Empty says whether there is nothing to send.
func (n News) Empty() bool { return len(n.Record)+len(n.List)+len(n.Removals) == 0 }
