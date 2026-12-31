package permit

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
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
func (t *Trust) News() (n News) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.owner != nil {
		n.Record = t.owner.raw
	}
	if t.list != nil {
		n.List = t.list.raw
	}
	if n.Removals = t.removals(); len(n.Removals) > maxRemovals { // the next ones each time, and so in the end all
		at := t.turn % len(n.Removals)
		n.Removals = slices.Concat(n.Removals[at:], n.Removals[:at])[:maxRemovals]
		t.turn = at + maxRemovals
	}
	return n
}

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
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.keep(); err != nil {
		return nil, err
	}
	r := t.receipt()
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

// What follows is the service's. It can't tell whether anything is genuine and needn't: it only decides what to send.

func recordNumber(raw []byte) uint64 { var r record; peek(raw, &r); return r.Number }

func listNumbers(raw []byte) (owner, list uint64) {
	var b body
	peek(raw, &b)
	return recordNumber(b.Record), b.Number
}

// Merge adds what someone published to what the service keeps: the newest record and list, and removals until they're
// on it.
func (n News) Merge(more News) News {
	out := News{Record: n.Record, List: n.List, Macs: slices.Concat(n.Macs, more.Macs)}
	if len(more.Record) > 0 && (len(n.Record) == 0 || recordNumber(more.Record) > recordNumber(n.Record)) {
		out.Record = more.Record
	}
	if len(more.List) > 0 {
		o1, l1 := listNumbers(n.List)
		o2, l2 := listNumbers(more.List)
		if len(n.List) == 0 || o2 > o1 || (o2 == o1 && l2 > l1) {
			out.List = more.List
		}
	}
	var b body
	peek(out.List, &b)
	for _, raw := range slices.Concat(n.Removals, more.Removals) {
		var r removal
		if _, ok := peek(raw, &r); !ok || slices.Contains(b.Removed, r.Key) || slices.ContainsFunc(out.Removals, func(x []byte) bool { return bytes.Equal(x, raw) }) {
			continue
		}
		out.Removals = append(out.Removals, raw)
	}
	return out
}

// Missing is the part of n that a Mac which signed raw doesn't have. The list goes along with any removal. With no receipt
// it's all of n.
func (n News) Missing(raw []byte) News {
	n.Macs = nil
	var r receipt
	if _, ok := peek(raw, &r); !ok || len(r.Hashes) != 2 {
		return n
	}
	out := News{}
	var rec record
	if b, ok := peek(n.Record, &rec); ok && rec.Number >= r.Owner && recordKind.hash(b) != r.Hashes[0] {
		out.Record = n.Record
	}
	has := map[string]bool{}
	for _, id := range r.Waiting {
		has[id] = true
	}
	for _, x := range n.Removals {
		var gone removal
		var s signed
		if _, ok := peek(x, &gone); ok && strict(x, &s) == nil && !has[removalID(s.Key, gone.Key)] && len(out.Removals) < maxRemovals {
			out.Removals = append(out.Removals, x)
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
