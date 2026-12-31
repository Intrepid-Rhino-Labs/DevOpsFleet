package permit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"slices"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func (c company) remove(t testing.TB, k ssh.PublicKey, by ssh.Signer) []byte {
	t.Helper()
	return must[[]byte](t)(c.SignRemoval(k, by, now))
}

func changed(c <-chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}

// A Mac was away while the admins changed. Removals count whoever was an admin when they were signed.
func TestNewsReachesAMacThatWasAway(t *testing.T) {
	c, cat, x, y := start(t), key(t), key(t), key(t)
	away := must[*Trust](t)(Found(c.raw, c.Company()))
	byBob := c.remove(t, x.PublicKey(), c.bob)
	two := must[[]byte](t)(c.Propose(pubs(c.ann, cat), []ssh.Signer{c.ann, c.bob})) // they hadn't seen Bob's removal
	if err := c.Advance(two); err != nil {
		t.Fatal(err)
	}
	byCat := c.remove(t, y.PublicKey(), cat)
	byBobLate := c.remove(t, c.dev.PublicKey(), c.bob) // to a Mac that knows he left, it's nothing
	refused(t, c.Take(News{Removals: [][]byte{byBobLate}}), "signed by one of the admins")
	n := News{Lists: [][]byte{c.raw, two}, Removals: [][]byte{byCat, byBob}}
	if err := away.Take(n); err != nil {
		t.Fatal(err)
	}
	if away.Version() != 2 {
		t.Fatal(away.Version())
	}
	for _, k := range pubs(x, y) {
		if !away.removed[ssh.FingerprintSHA256(k)] {
			t.Error("a removal didn't count")
		}
	}
	woken := away.Changed()
	if err := away.Take(n); err != nil || changed(woken) {
		t.Fatal("the same news changed something", err)
	}
	// Bob himself can be removed once he's no longer an admin, in the same news.
	fresh := must[*Trust](t)(Found(c.raw, c.Company()))
	if err := fresh.Take(News{Lists: [][]byte{two}, Removals: [][]byte{c.remove(t, c.bob.PublicKey(), c.ann)}}); err != nil {
		t.Fatal(err)
	}
}

func TestOneBadPartDoesntKeepOutTheRest(t *testing.T) {
	c, o, x := start(t), start(t), key(t)
	two := must[[]byte](t)(c.Propose(pubs(c.ann, c.bob, x), []ssh.Signer{c.ann, c.bob}))
	alone := must[[]byte](t)(c.Propose(pubs(c.ann, x), []ssh.Signer{c.ann}))
	woken := c.Changed()
	err := c.Take(News{Lists: [][]byte{[]byte("{"), o.raw, alone, two},
		Removals: [][]byte{nil, o.remove(t, x.PublicKey(), o.ann), c.remove(t, x.PublicKey(), x), c.remove(t, c.dev.PublicKey(), c.ann)}})
	refused(t, err, "can't be read")
	refused(t, err, "another company's removal")
	refused(t, err, "takes 2")
	refused(t, err, "takes a new admin list") // x became an admin on the way, and an admin isn't removed like this
	if c.Version() != 2 || len(c.removed) != 1 || !c.removed[ssh.FingerprintSHA256(c.dev.PublicKey())] {
		t.Fatal(c.Version(), c.removed)
	}
	if !changed(woken) {
		t.Fatal("nobody was told")
	}
}

func TestChangedTellsOfEachChange(t *testing.T) {
	c := start(t)
	a, b := c.Changed(), c.Changed()
	refused(t, c.Remove(c.remove(t, c.dev.PublicKey(), c.dev)), "one of the admins")
	if changed(a) {
		t.Fatal("told of what was refused")
	}
	if err := c.Remove(c.remove(t, c.dev.PublicKey(), c.ann)); err != nil {
		t.Fatal(err)
	}
	next := c.Changed()
	if !changed(a) || !changed(b) || changed(next) {
		t.Fatal(changed(a), changed(b), changed(next))
	}
	if err := c.Advance(must[[]byte](t)(c.Propose(pubs(c.ann, c.bob, c.mac), []ssh.Signer{c.ann, c.bob}))); err != nil || !changed(next) {
		t.Fatal("not told of a new admin list", err)
	}
}

func TestAReceiptShowsWhatAMacKnows(t *testing.T) {
	c, o := start(t), start(t)
	mac := must[*Trust](t)(Found(c.raw, c.Company()))
	gone := c.remove(t, c.dev.PublicKey(), c.ann)
	before := must[[]byte](t)(mac.Receipt(c.mac, nil, now))
	if err := c.Remove(gone); err != nil {
		t.Fatal(err)
	}
	r := must[*Receipt](t)(c.CheckReceipt(before, c.mac.PublicKey()))
	if r.Removed(c.dev.PublicKey()) || c.UpToDate(r) || !r.At.Equal(now) || r.Version != 1 {
		t.Fatalf("%+v", r)
	}
	if err := mac.Remove(gone); err != nil {
		t.Fatal(err)
	}
	after := must[[]byte](t)(mac.Receipt(c.mac, nil, now.Add(time.Minute)))
	if r = must[*Receipt](t)(c.CheckReceipt(after, c.mac.PublicKey())); !r.Removed(c.dev.PublicKey()) || !c.UpToDate(r) {
		t.Fatalf("%+v", r)
	}
	if err := c.Advance(must[[]byte](t)(c.Propose(pubs(c.ann, c.bob, c.mac), []ssh.Signer{c.ann, c.bob}))); err != nil {
		t.Fatal(err)
	}
	if c.UpToDate(r) {
		t.Fatal("up to date with an old admin list")
	}

	// The service can't make one up.
	_, err := c.CheckReceipt(after, o.mac.PublicKey())
	refused(t, err, "didn't sign it")
	_, err = c.CheckReceipt(must[[]byte](t)(mac.Receipt(o.mac, nil, now)), c.mac.PublicKey())
	refused(t, err, "didn't sign it")
	_, err = c.CheckReceipt(must[[]byte](t)(seal(receiptKind, receipt{c.Company(), 1, []string{}, "", 1}, []ssh.Signer{c.mac, o.mac})), c.mac.PublicKey())
	refused(t, err, "didn't sign it")
	_, err = c.CheckReceipt(must[[]byte](t)(o.Receipt(c.mac, nil, now)), c.mac.PublicKey())
	refused(t, err, "another company's")
	_, err = c.CheckReceipt(gone, c.mac.PublicKey())
	refused(t, err, "can't be read")
	var s signed
	json.Unmarshal(before, &s)
	s.Body = bytes.Replace(s.Body, []byte(`"removed":[]`), []byte(`"removed":["x"]`), 1)
	forged, _ := json.Marshal(s)
	_, err = c.CheckReceipt(forged, c.mac.PublicKey())
	refused(t, err, "signature is wrong")
	_, err = mac.Receipt(noSigner{c.mac}, nil, now)
	refused(t, err, "cancelled")
}

func TestTheServiceSendsOnlyWhatIsMissing(t *testing.T) {
	c, x := start(t), key(t)
	mac := must[*Trust](t)(Found(c.raw, c.Company()))
	cert := must[*ssh.Certificate](t)(SignMac(c.ann, c.mac.PublicKey(), now))
	n := News{Lists: [][]byte{c.raw}, Removals: [][]byte{c.remove(t, c.dev.PublicKey(), c.ann)}, Cert: cert.Marshal()}
	for _, junk := range [][]byte{nil, []byte("{"), []byte(`{"body":"","sigs":[]}`)} {
		if m := n.Missing(junk); len(m.Lists) != 1 || len(m.Removals) != 1 {
			t.Fatalf("%q: %+v", junk, m)
		}
	}
	if err := mac.Take(n); err != nil {
		t.Fatal(err)
	}
	n.Lists = append(n.Lists, must[[]byte](t)(c.Propose(pubs(c.ann, c.bob, x), []ssh.Signer{c.ann, c.bob})))
	n.Removals = append(n.Removals, c.remove(t, c.mac.PublicKey(), c.ann))
	m := n.Missing(must[[]byte](t)(mac.Receipt(c.mac, nil, now)))
	if len(m.Lists) != 1 || !bytes.Equal(m.Lists[0], n.Lists[1]) || len(m.Removals) != 1 || !bytes.Equal(m.Removals[0], n.Removals[1]) || !bytes.Equal(m.Cert, n.Cert) {
		t.Fatalf("%+v", m)
	}
	// The certificate is sent until the Mac shows it.
	old := must[*ssh.Certificate](t)(SignMac(c.bob, c.mac.PublicKey(), now))
	for shows, sent := range map[*ssh.Certificate]bool{old: true, cert: false} {
		raw := must[[]byte](t)(mac.Receipt(c.mac, shows, now))
		if got := len(n.Missing(raw).Cert) > 0; got != sent {
			t.Fatal("sent:", got)
		}
		if r := must[*Receipt](t)(c.CheckReceipt(raw, c.mac.PublicKey())); r.Shows(cert) == sent {
			t.Fatal("the admin is told the wrong thing about the certificate")
		}
	}
}

func TestNewsThatIsntRead(t *testing.T) {
	for raw, why := range map[string]string{"": "can't be read", `{"more":1}`: "can't be read", string(make([]byte, MaxNews+1)): "too long",
		string(News{Lists: make([][]byte, maxLists+1)}.Bytes()): "too much", string(News{Removals: make([][]byte, maxRemoved+1)}.Bytes()): "too much"} {
		_, err := ReadNews([]byte(raw))
		refused(t, err, why)
	}
}

// The most removals there can be still fit in one News, and in a receipt.
func TestAsManyRemovalsAsThereCanBe(t *testing.T) {
	c := start(t)
	one, n := c.remove(t, c.dev.PublicKey(), c.ann), News{Lists: [][]byte{c.raw}}
	for range maxRemoved {
		n.Removals = append(n.Removals, one)
	}
	if _, err := ReadNews(n.Bytes()); err != nil {
		t.Fatal(err)
	}
	for i := range maxRemoved {
		c.removed[fmt.Sprintf("SHA256:%043d", i)] = true
	}
	r := must[*Receipt](t)(c.CheckReceipt(must[[]byte](t)(c.Receipt(c.mac, nil, now)), c.mac.PublicKey()))
	if len(r.removed) != maxRemoved || !c.UpToDate(r) {
		t.Fatal(len(r.removed))
	}
	next := must[[]byte](t)(c.Propose(pubs(c.ann, c.bob, c.mac), []ssh.Signer{c.ann, c.bob}))
	if err := c.Advance(next); err != nil {
		t.Fatal(err)
	}
}

// However the news is split up and mixed, a Mac ends up knowing the same.
func TestNewsInAnyOrder(t *testing.T) {
	c, cat := start(t), key(t)
	lists := [][]byte{must[[]byte](t)(c.Propose(pubs(c.ann, c.bob, cat), []ssh.Signer{c.ann, c.bob}))}
	first := must[*Trust](t)(Found(c.raw, c.Company()))
	if err := first.Advance(lists[0]); err != nil {
		t.Fatal(err)
	}
	lists = append(lists, must[[]byte](t)(first.Propose(pubs(c.ann, c.bob, cat, c.mac), []ssh.Signer{c.ann, cat})))
	var removals [][]byte
	for i := range 12 {
		removals = append(removals, c.remove(t, key(t).PublicKey(), []ssh.Signer{c.ann, c.bob, cat}[i%3]))
	}
	for seed := range uint64(200) {
		r := rand.New(rand.NewPCG(seed, 0))
		mac := must[*Trust](t)(Found(c.raw, c.Company()))
		for range 30 { // some of it, again and again, and at last all of it
			n := News{}
			for _, x := range removals {
				if r.IntN(6) == 0 {
					n.Removals = append(n.Removals, x)
				}
			}
			if r.IntN(10) == 0 {
				n.Lists = lists[r.IntN(2):]
			}
			before := len(mac.removed)
			mac.Take(n)
			if len(mac.removed) < before {
				t.Fatal("forgot a removal")
			}
		}
		r.Shuffle(len(removals), func(i, j int) { removals[i], removals[j] = removals[j], removals[i] })
		if err := mac.Take(News{Lists: lists, Removals: removals}); err != nil {
			t.Fatal(seed, err)
		}
		if mac.Version() != 3 || len(mac.removed) != len(removals) {
			t.Fatal(seed, mac.Version(), len(mac.removed))
		}
	}
}

// Run it with -fuzzminimizetime 10x: the fuzzer otherwise spends its time on making examples shorter.
// Whatever a carrier does to the news, only what the admins signed counts.
func FuzzNews(f *testing.F) {
	ann, bob, dev, x := fixed(1), fixed(2), fixed(3), fixed(4)
	raw, id, err := NewCompany([]ssh.Signer{ann, bob})
	if err != nil {
		f.Fatal(err)
	}
	c := must[*Trust](f)(Found(raw, id))
	gone := must[[]byte](f)(c.SignRemoval(dev.PublicKey(), ann, now))
	two := must[[]byte](f)(c.Propose(pubs(ann, bob, x), []ssh.Signer{ann, bob}))
	alone := must[[]byte](f)(c.Propose(pubs(bob, x), []ssh.Signer{bob}))
	f.Add(News{Lists: [][]byte{raw, two}, Removals: [][]byte{gone}}.Bytes())
	f.Add(News{Lists: [][]byte{alone}, Removals: [][]byte{two, gone}, Cert: []byte("x")}.Bytes())
	good := texts(pubs(ann, bob, x))
	if tr := must[*Trust](f)(Found(raw, id)); tr.Take(News{Lists: [][]byte{two}, Removals: [][]byte{gone}}) != nil {
		f.Fatal("the examples aren't good ones")
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		n, err := ReadNews(b)
		if err != nil {
			return
		}
		tr := must[*Trust](t)(Found(raw, id))
		tr.Take(n)
		n.Missing(b)
		if v := tr.list.Version; v > 2 || v == 2 && !slices.Equal(tr.list.Admins, good) {
			t.Fatal("the admins changed", tr.list)
		}
		for r := range tr.removed {
			if r != ssh.FingerprintSHA256(dev.PublicKey()) {
				t.Fatal("removed", r)
			}
		}
	})
}
