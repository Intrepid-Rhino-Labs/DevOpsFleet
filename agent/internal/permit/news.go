package permit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	receiptKind = "fleet receipt v1\n"

	// MaxNews is the longest News that is read.
	MaxNews  = 8 << 20
	maxLists = 1000
	maxBad   = 8 // admin lists that are no good, before the rest are left unread: each takes time to check
)

// News is what the service passes on from admins to Macs and devices. It needs no trust in whoever carries it: each
// part is signed, and one that isn't good is left out. All that a carrier can do is keep some of it back.
type News struct {
	Lists    [][]byte `json:"lists,omitempty"`    // admin lists, oldest first
	Removals [][]byte `json:"removals,omitempty"` // in any order
	Cert     []byte   `json:"cert,omitempty"`     // for one Mac: the certificate an admin signed for it
}

// ReadNews reads News from someone who isn't trusted.
func ReadNews(raw []byte) (n News, err error) {
	if len(raw) > MaxNews {
		return n, refuse("it's too long")
	}
	if strict(raw, &n) != nil {
		return News{}, refuse("it can't be read")
	}
	if len(n.Lists) > maxLists || len(n.Removals) > maxRemoved {
		return News{}, refuse("there's too much of it")
	}
	return n, nil
}

// peek reads what a signed message says without checking who signed it. Nothing may be believed because of it.
func peek(raw []byte, v any) bool {
	var s signed
	return strict(raw, &s) == nil && strict(s.Body, v) == nil
}

// Take takes in all of n that is good, and says what wasn't. One bad part doesn't keep out the rest.
func (t *Trust) Take(n News) error {
	type opened struct {
		r  removal
		by []string
	}
	var rs []opened
	var bad []error
	for _, raw := range n.Removals {
		r, by, err := openRemoval(raw)
		if err != nil {
			bad = append(bad, err)
			continue
		}
		rs = append(rs, opened{r, by})
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	// Removals are tried under every list on the way. An admin's removal counts on a Mac that was away even if that
	// admin has left since, and so does one from an admin who has only just come.
	why := make([]error, len(rs))
	try := func() {
		for i, o := range rs {
			why[i] = t.remove(o.r, o.by)
		}
	}
	try()
	wrong := 0
	for _, raw := range n.Lists {
		var l adminList
		if peek(raw, &l) && l.Version <= t.list.Version {
			continue // had already, or it's no good: either way it changes nothing
		}
		if err := t.advance(raw); err != nil {
			bad = append(bad, err)
			if wrong++; wrong >= maxBad {
				break
			}
			continue
		}
		try()
	}
	return errors.Join(append(append(bad, why...), t.keep())...)
}

// receipt is what a Mac says it knows. Removals are never forgotten, so an old receipt is still true about them.
type receipt struct {
	Company string   `json:"company"`
	Version uint64   `json:"version"`
	Removed []string `json:"removed"`
	Cert    string   `json:"cert"` // the hash of the certificate it shows, or ""
	At      int64    `json:"at"`
}

// Receipt says what this Mac knows, signed with its key, for the service to pass on to the admins. The service can't
// make one up, so it can't say that a removal arrived which it kept back. shows is the certificate the Mac shows, or nil.
func (t *Trust) Receipt(mac ssh.Signer, shows *ssh.Certificate, now time.Time) ([]byte, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.keep(); err != nil {
		return nil, err
	}
	r := receipt{Company: t.company, Version: t.list.Version, Removed: []string{}, At: now.Unix()}
	if shows != nil {
		r.Cert = certHash(shows.Marshal())
	}
	for k := range t.removed {
		r.Removed = append(r.Removed, k)
	}
	slices.Sort(r.Removed)
	return seal(receiptKind, r, []ssh.Signer{mac})
}

// Receipt is what a Mac has confirmed.
type Receipt struct {
	Version uint64
	At      time.Time
	removed map[string]bool
	cert    string
}

func certHash(raw []byte) string {
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

// Shows says whether the Mac shows c to those who connect. After an admin leaves, a Mac they had signed can't be reached
// until this is true of its new certificate.
func (r *Receipt) Shows(c *ssh.Certificate) bool { return r.cert == certHash(c.Marshal()) }

// Removed says whether the Mac refuses k for good.
func (r *Receipt) Removed(k ssh.PublicKey) bool { return r.removed[ssh.FingerprintSHA256(k)] }

// CheckReceipt reads a receipt that should be from mac.
func (t *Trust) CheckReceipt(raw []byte, mac ssh.PublicKey) (*Receipt, error) {
	var r receipt
	_, by, err := open(receiptKind, raw, &r)
	if err != nil {
		return nil, err
	}
	if r.Company != t.company {
		return nil, refuse("that's another company's receipt")
	}
	if len(by) != 1 || by[0] != keyText(mac) {
		return nil, refuse("that Mac didn't sign it")
	}
	out := &Receipt{r.Version, time.Unix(r.At, 0), map[string]bool{}, r.Cert}
	for _, k := range r.Removed {
		out.removed[k] = true
	}
	return out, nil
}

// UpToDate says whether the Mac knew all that t does when it signed r.
func (t *Trust) UpToDate(r *Receipt) bool {
	t.mu.RLock()
	defer t.mu.RUnlock()
	for k := range t.removed {
		if !r.removed[k] {
			return false
		}
	}
	return r.Version >= t.list.Version
}

// Missing is the part of n that a Mac which signed raw doesn't have. It's the service's, which can't tell whether raw is
// genuine and needn't: raw only decides what it sends. With no receipt it's all of n.
func (n News) Missing(raw []byte) News {
	var r receipt
	if !peek(raw, &r) {
		return n
	}
	out, has := News{}, map[string]bool{}
	if len(n.Cert) > 0 && certHash(n.Cert) != r.Cert {
		out.Cert = n.Cert // also when it was sent before: the Mac may have refused it until a list came
	}
	for _, k := range r.Removed {
		has[k] = true
	}
	for _, l := range n.Lists {
		var list adminList
		if peek(l, &list) && list.Version > r.Version {
			out.Lists = append(out.Lists, l)
		}
	}
	for _, x := range n.Removals {
		var gone removal
		if peek(x, &gone) && !has[gone.Key] {
			out.Removals = append(out.Removals, x)
		}
	}
	return out
}

// Bytes is n as ReadNews reads it.
func (n News) Bytes() []byte {
	b, _ := json.Marshal(n) // these types always marshal
	return b
}
