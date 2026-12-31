package permit

import (
	"bytes"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestOneBadPartDoesntKeepOutTheRest(t *testing.T) {
	c, o := start(t), start(t)
	err := c.Take(News{Record: []byte("{"), List: must[[]byte](t)(o.app.Current()),
		Removals: [][]byte{nil, o.removalBy(t, o.ann, c.mine.PublicKey()), c.removalBy(t, key(t), c.mine.PublicKey()), c.removalBy(t, c.ann, c.dev.PublicKey())}}, now)
	for _, why := range []string{"can't be read", "recovery key", "another company's removal", "one of the admins"} {
		refused(t, err, why)
	}
	refused(t, c.ask(c.grantBy(t, c.bob, now, nil), now), "an admin removed that device")
}

// Codex, third design, 14: a receipt names exactly what the Mac has saved, and answers a question so that it's fresh.
func TestAReceiptShowsWhatAMacKnows(t *testing.T) {
	c, o, mac := start(t), start(t), (*Trust)(nil)
	mac = c.joins(t)
	receipt := func(ask string) *Receipt {
		return must[*Receipt](t)(c.CheckReceipt(must[[]byte](t)(mac.Receipt(c.mac, []byte(ask), now)), c.mac.PublicKey()))
	}
	if r := receipt(""); c.UpToDate(r) || r.List != 0 {
		t.Fatalf("%+v", r)
	}
	ok(t, mac.Take(c.News(), now))
	r := receipt("q1")
	if owner, list := c.Known(); !c.UpToDate(r) || r.Owner != owner || r.List != list || !r.At.Equal(now) || r.Clash || r.More {
		t.Fatalf("%+v", r)
	}
	if !r.Answers([]byte("q1")) || r.Answers([]byte("q2")) || receipt("").Answers(nil) {
		t.Fatal("it answers the wrong question")
	}
	gone := News{Removals: [][]byte{c.removalBy(t, c.ann, c.dev.PublicKey())}}
	ok(t, c.Take(gone, now))
	if r := receipt(""); c.UpToDate(r) || r.Waiting(c.dev.PublicKey()) {
		t.Fatalf("%+v", r)
	}
	ok(t, mac.Take(gone, now))
	if r := receipt(""); !c.UpToDate(r) || !r.Waiting(c.dev.PublicKey()) {
		t.Fatalf("%+v", r)
	}
	c.change(t, now, func(*Draft) error { return nil })
	if c.UpToDate(receipt("")) {
		t.Fatal("up to date with an old list")
	}
	mac.clash = true
	ok(t, c.Take(News{}, now))
	if r := receipt(""); !r.Clash || c.UpToDate(r) {
		t.Fatal("a clash isn't shown")
	}

	// The service can't make one up.
	good := must[[]byte](t)(mac.Receipt(c.mac, nil, now))
	_, err := c.CheckReceipt(good, o.mac.PublicKey())
	refused(t, err, "didn't sign it")
	_, err = c.CheckReceipt(must[[]byte](t)(o.Receipt(c.mac, nil, now)), c.mac.PublicKey())
	refused(t, err, "another company's")
	_, err = c.CheckReceipt(gone.Removals[0], c.mac.PublicKey())
	refused(t, err, "signature is wrong")
	short := mac.receipt()
	short.Hashes = nil
	_, err = c.CheckReceipt(must[[]byte](t)(receiptKind.seal(short, c.mac)), c.mac.PublicKey())
	refused(t, err, "can't be read")
	_, err = mac.Receipt(no{c.mac}, nil, now)
	refused(t, err, "no")
}

func TestTheServiceSendsOnlyWhatIsMissing(t *testing.T) {
	c, mac := start(t), (*Trust)(nil)
	mac = c.joins(t)
	r := c.removalBy(t, c.ann, c.dev.PublicKey())
	n := News{}.Merge(News{Record: c.app.Record(), List: c.first}).Merge(News{List: must[[]byte](t)(c.app.Current()), Removals: [][]byte{r, r, []byte("x")}, Macs: [][]byte{[]byte("m")}})
	if len(n.Removals) != 1 || len(n.Macs) != 1 {
		t.Fatalf("%+v", n)
	}
	if again := n.Merge(News{Record: c.app.Record(), List: c.first}); !bytes.Equal(again.List, n.List) {
		t.Fatal("an older list took its place")
	}
	for _, junk := range [][]byte{nil, []byte("{"), []byte(`{"body":"","key":"","sig":""}`), must[[]byte](t)(receiptKind.seal(record{}, c.mac))} {
		if m := n.Missing(junk); m.List == nil || m.Record == nil || len(m.Removals) != 1 || m.Macs != nil {
			t.Fatalf("%q: %+v", junk, m)
		}
	}
	receipt := func() []byte { return must[[]byte](t)(mac.Receipt(c.mac, nil, now)) }
	// A removal that comes before the list which names its admin isn't kept, so the two are sent together.
	refused(t, mac.Take(News{Removals: n.Removals}, now), "one of the admins")
	ok(t, mac.Take(News{Record: n.Record, List: n.List}, now))
	m := n.Missing(receipt())
	if m.Record != nil || m.List == nil || len(m.Removals) != 1 {
		t.Fatalf("%+v", m)
	}
	ok(t, mac.Take(m, now))
	if m := n.Missing(receipt()); !m.Empty() {
		t.Fatalf("%+v", m)
	}
	next := must[*Owner](t)(Recover(c.paper, key(t), n, filepath.Join(t.TempDir(), "o"), now.Add(time.Hour)))
	defer next.Close()
	with := n.Merge(News{Record: next.Record()})
	if m := with.Missing(receipt()); !bytes.Equal(m.Record, next.Record()) {
		t.Fatal("a new owner isn't sent")
	}
	other := c.joins(t)
	ok(t, other.Take(News{Record: next.Record()}, now))
	if m := other.News(); !bytes.Equal(m.Record, next.Record()) || m.List != nil {
		t.Fatal("a device doesn't pass on a new owner")
	}
	if m := with.Missing(must[[]byte](t)(other.Receipt(c.mac, nil, now))); m.Record != nil {
		t.Fatal("it's sent again")
	}
	// Once it's on the owner's list the service keeps the list only.
	n = n.Merge(News{List: must[[]byte](t)(c.app.Change(now, func(d *Draft) error { return d.ApproveRemoval(r) }))})
	if m := n.Missing(receipt()); len(n.Removals) != 0 || m.List == nil || m.Empty() {
		t.Fatalf("%+v", n)
	}
	ok(t, mac.Take(n, now))
	if m := n.Missing(receipt()); !m.Empty() {
		t.Fatalf("%+v", m)
	}
}

func TestNewsThatIsntRead(t *testing.T) {
	for raw, why := range map[string]string{"": "can't be read", `{"more":1}`: "can't be read", `{} `: "can't be read", `{"ask":"","ask":"eA=="}`: "can't be read",
		string(make([]byte, MaxNews+1)): "too long", string(News{Removals: make([][]byte, maxRemovals+1)}.Bytes()): "too much", string(News{Ask: make([]byte, maxAsk+1)}.Bytes()): "too much"} {
		_, err := ReadNews([]byte(raw))
		refused(t, err, why)
	}
}

// Codex, third design, 9: the fullest list and as many removals as there can be still fit in one News and one receipt.
func TestAsMuchAsThereCanBe(t *testing.T) {
	c, path := start(t), filepath.Join(t.TempDir(), "trust")
	ok(t, c.KeepIn(path))
	fill := func(n int) func(*Draft) error {
		return func(d *Draft) error {
			for i := len(d.Removed); i < n; i++ {
				b := make([]byte, 32)
				b[0], b[1], b[2] = byte(i), byte(i>>8), 1
				d.Removed = append(d.Removed, "SHA256:"+b64std(b)[:43])
			}
			slices.Sort(d.Removed)
			return nil
		}
	}
	c.change(t, now, fill(MaxRemoved/2))
	if f := c.app.List().Full(); f < 0.5 {
		t.Fatal(f)
	}
	raw := c.change(t, now, fill(MaxRemoved))
	_, err := c.app.Change(now, fill(MaxRemoved+1))
	refused(t, err, "too much")
	_, err = c.app.Change(now, func(d *Draft) error {
		for range 1900 {
			k := key(t).PublicKey()
			if err := errors.Join(d.AddMac(k, strings.Repeat("n", 21)+fingerprint(k)[7:]), d.Keep(key(t).PublicKey())); err != nil {
				return err
			}
		}
		return nil
	})
	refused(t, err, "is full")
	n := News{Record: c.app.Record(), List: raw, Removals: slices.Repeat([][]byte{c.removalBy(t, c.ann, c.dev.PublicKey())}, maxRemovals)}
	ok(t, c.Take(must[News](t)(ReadNews(n.Bytes())), now))
	for _, a := range []ssh.Signer{c.ann, c.bob} {
		of := map[string][]byte{}
		for i := range MaxWaiting {
			b := make([]byte, 32)
			b[0], b[1], b[3] = byte(i), byte(i>>8), 2
			of["SHA256:"+b64std(b)[:43]] = n.Removals[0]
		}
		c.waiting[keyText(a.PublicKey())] = of
	}
	r := must[*Receipt](t)(c.CheckReceipt(must[[]byte](t)(c.Receipt(c.mac, nil, now)), c.mac.PublicKey()))
	if !c.UpToDate(r) || len(r.r.Waiting) != 2*MaxWaiting { // each admin's, though they are for the same keys
		t.Fatal(len(r.r.Waiting))
	}
	for range 5 {
		c.waiting[keyText(key(t).PublicKey())] = c.waiting[keyText(c.ann.PublicKey())]
	}
	if n := must[News](t)(ReadNews(c.News().Bytes())); len(n.Removals) != maxRemovals { // the rest comes another time
		t.Fatal(len(n.Removals))
	}
	from := time.Now()
	restart(t, c.Trust, path)
	t.Logf("the fullest list is %d KB, and reading it takes %v", len(raw)>>10, time.Since(from).Round(time.Millisecond))
}

// However the news is split up and mixed, and whatever is sent again, every Mac ends up knowing the same.
func TestNewsInAnyOrder(t *testing.T) {
	c := start(t)
	var parts []News
	for i := range 12 {
		by := []ssh.Signer{c.ann, c.bob}[i%2]
		r := c.removalBy(t, by, key(t).PublicKey())
		parts = append(parts, News{Removals: [][]byte{r}})
		if i%4 == 3 {
			parts = append(parts, News{List: must[[]byte](t)(c.app.Change(now, func(d *Draft) error { return d.ApproveRemoval(r) }))})
		}
	}
	all := News{Record: c.app.Record()}
	for _, p := range parts {
		all = all.Merge(p)
	}
	var want []byte
	for seed := range uint64(100) {
		r := rand.New(rand.NewPCG(seed, 0))
		mac := c.joins(t)
		for range 25 {
			mac.Take(parts[r.IntN(len(parts))], now)
		}
		for range 3 { // what the service does: until the receipt has it all
			n := all.Missing(must[[]byte](t)(mac.Receipt(c.mac, nil, now)))
			r.Shuffle(len(n.Removals), func(i, j int) { n.Removals[i], n.Removals[j] = n.Removals[j], n.Removals[i] })
			ok(t, mac.Take(n, now))
		}
		got := marshal(mac.receipt())
		if want == nil {
			want = got
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("seed %d:\n%s\n%s", seed, got, want)
		}
	}
}

// Run it with -fuzzminimizetime 10x: the fuzzer otherwise spends its time on making examples shorter.
// Whatever a carrier does to the news, only what the owner and the admins signed counts.
func FuzzNews(f *testing.F) {
	c, eve := start(f), key(f)
	gone := c.removalBy(f, c.ann, c.dev.PublicKey())
	good := c.News()
	second := must[[]byte](f)(c.app.Renew(now))
	f.Add(News{Record: good.Record, List: second, Removals: [][]byte{gone}}.Bytes())
	f.Add(News{List: good.List, Removals: [][]byte{second, gone}, Ask: []byte("x")}.Bytes())
	var s signed
	ok(f, json.Unmarshal(second, &s))
	f.Add(s.Body)
	hashes := []string{"", must[*ownersList](f)(readList(good.List, c.Company())).hash, must[*ownersList](f)(readList(second, c.Company())).hash}
	f.Fuzz(func(t *testing.T, b []byte) {
		n, err := ReadNews(b)
		if err != nil {
			n = News{List: must[[]byte](t)(listKind.sealBody(b, eve)), Record: must[[]byte](t)(recordKind.sealBody(b, eve)), Removals: [][]byte{must[[]byte](t)(removalKind.sealBody(b, eve))}}
		}
		for _, mac := range []*Trust{c.joins(t), c.joins(t)} {
			mac.Take(n, now)
			n.Missing(b)
			News{}.Merge(n)
			r := mac.receipt()
			if !slices.Contains(hashes, r.Hashes[1]) || r.Clash {
				t.Fatal("a list that the owner didn't sign", r)
			}
			for _, k := range r.Waiting {
				if !strings.HasPrefix(k, fingerprint(c.dev.PublicKey())+" ") {
					t.Fatal("removed", k)
				}
			}
		}
	})
}
