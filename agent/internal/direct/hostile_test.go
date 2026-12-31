//go:build darwin

// The attacks of a relay that is wholly in an attacker's hands. The table in the plan names each of them.
package direct_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/config"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/direct"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/direct/proving"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/permit"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/tunnel"
	"golang.org/x/crypto/ssh"
)

// ---- Open a terminal using every secret the relay holds ----

func TestHostileRelayHasNoSecretThatOpensTheMac(t *testing.T) {
	w := world(t, never)
	own, dev, mac, now := w.RelayKey(), w.Device.PublicKey(), w.Mac.PublicKey(), time.Now()
	good, err := w.Grant(permit.Terminal)
	if err != nil {
		t.Fatal(err)
	}
	if err := signIn(w, showing{w.Device, good}); err != nil {
		t.Fatal("the device, tried the same way:", err)
	}
	forged := func(for_ ssh.PublicKey) ssh.PublicKey {
		c, err := permit.Grant(own, for_, mac, "ada", []permit.Use{permit.Terminal}, now, now.Add(time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	macs, err := permit.SignMac(own, mac, now)
	if err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]ssh.Signer{
		"its own key":                            own,
		"a permission that it signed for itself": showing{own, forged(own.PublicKey())},
		"a permission that it signed for Ada":    showing{own, forged(dev)},
		"Ada's real permission, without her key": showing{own, good},
		"a Mac's certificate":                    showing{own, macs},
		"an admin's public key":                  showing{own, w.Admins[0].PublicKey()},
	} {
		if err := signIn(w, s); err == nil {
			t.Errorf("%s opened the Mac", name)
		}
	}
	// What opens terminals on a Mac today, through its web port, isn't there. The agent's key is the relay's to use.
	hc := http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(context.Context, string, string) (net.Conn, error) {
		return w.Service.Dial(w.Studio, proving.Ports.Web)
	}}}
	for _, path := range []string{"/", "/ws", "/ws?session=new", "/status", "/display", "/token", "/sessions"} {
		r, _ := http.NewRequest("GET", "http://mac"+path, nil)
		r.Header = http.Header{"Authorization": {"Bearer unused"}, "X-Fleet-Agent-Key": {"unused"}, "Connection": {"Upgrade"}, "Upgrade": {"websocket"},
			"Sec-Websocket-Version": {"13"}, "Sec-Websocket-Key": {"dGhlIHNhbXBsZSBub25jZQ=="}}
		a, err := hc.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		a.Body.Close()
		if a.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("GET %s: %d", path, a.StatusCode)
		}
	}
}

// keeper is a device's key that remembers the last signature it made, which whoever it signed in to has seen.
type keeper struct {
	ssh.Signer
	last *ssh.Signature
}

func (k *keeper) Sign(r io.Reader, data []byte) (*ssh.Signature, error) {
	s, err := k.Signer.Sign(r, data)
	k.last = s
	return s, err
}

// again gives one signature for everything.
type again struct {
	ssh.Signer
	sig *ssh.Signature
}

func (a again) Sign(io.Reader, []byte) (*ssh.Signature, error) { return a.sig, nil }

// A device signs in to the relay with the same key, and to other Macs. None of those signatures works here.
func TestHostileRelayCantUseASignatureAgain(t *testing.T) {
	w := world(t, never)
	good, err := w.Grant(permit.Terminal)
	if err != nil {
		t.Fatal(err)
	}
	for name, as := range map[string]ssh.PublicKey{"to this Mac before": good, "to the relay": w.Device.PublicKey()} {
		k := &keeper{Signer: w.Device}
		if name == "to the relay" {
			nc, err := net.Dial("tcp", falseMac(t, w.RelayKey()))
			if err != nil {
				t.Fatal(err)
			}
			c, _, _, err := ssh.NewClientConn(nc, "", &ssh.ClientConfig{User: "fleet", Auth: []ssh.AuthMethod{ssh.PublicKeys(k)}, HostKeyCallback: ssh.InsecureIgnoreHostKey()})
			if err != nil {
				t.Fatal(err)
			}
			c.Close()
		} else if err := signIn(w, showing{k, as}); err != nil {
			t.Fatal(err)
		}
		if k.last == nil {
			t.Fatal("no signature to use")
		}
		if err := signIn(w, showing{again{w.Device, k.last}, good}); err == nil {
			t.Errorf("a signature made to sign in %s opened the Mac", name)
		}
	}
}

// ---- Change, drop or repeat bytes in a session ----

// once does f to the first piece after go is set, and leaves the rest alone.
func once(armed *atomic.Bool, f proving.Meddler) proving.Meddler {
	return func(b []byte) ([]byte, bool) {
		if armed.CompareAndSwap(true, false) {
			return f(b)
		}
		return b, true
	}
}

func TestHostileRelayCantAlterASession(t *testing.T) {
	flip := func(at func(n int) int) proving.Meddler {
		return func(b []byte) ([]byte, bool) { b[at(len(b))] ^= 1; return b, true }
	}
	var held []byte
	for name, f := range map[string]proving.Meddler{
		"changes the first byte": flip(func(int) int { return 0 }),
		"changes a middle byte":  flip(func(n int) int { return n / 2 }),
		"changes the last byte":  flip(func(n int) int { return n - 1 }),
		"drops a piece":          func([]byte) ([]byte, bool) { return nil, true },
		"drops one byte":         func(b []byte) ([]byte, bool) { return b[1:], true },
		"repeats a piece":        func(b []byte) ([]byte, bool) { return append(b, b...), true },
		"adds a byte":            func(b []byte) ([]byte, bool) { return append(b, 0), true },
		"puts zeros in place":    func(b []byte) ([]byte, bool) { return make([]byte, len(b)), true },
		"swaps two pieces":       nil,
	} {
		for _, toMac := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, to the Mac: %v", name, toMac), func(t *testing.T) {
				w := world(t, never)
				var armed atomic.Bool
				meddler := once(&armed, f)
				if f == nil {
					held = nil
					meddler = func(b []byte) ([]byte, bool) {
						if armed.CompareAndSwap(true, false) {
							held = b
							return nil, true
						}
						b, held = append(b, held...), nil
						return b, true
					}
				}
				w.Meddle(func(in bool) proving.Meddler {
					if in == toMac {
						return meddler
					}
					return nil
				})
				c := connect(t, w, permit.Terminal)
				x := open(t, c)
				ran := filepath.Join(t.TempDir(), "ran")
				io.WriteString(x.in, "echo before >>"+ran+"; echo rea''dy\n")
				x.until(t, "ready")
				time.Sleep(50 * time.Millisecond) // the prompt, so that the next piece is an answer to what comes next
				armed.Store(true)
				io.WriteString(x.in, "echo after >>"+ran+"\n")
				time.Sleep(30 * time.Millisecond)
				// More has to come for a gap to show. Without its first byte, a packet's length reads as up to 64 KB, and the
				// other end waits for that much: until then the session stands still, as when a relay just stops.
				for range 200 {
					if _, err := io.WriteString(x.in, "echo later >>"+ran+" # "+strings.Repeat("x", 800)+"\n"); err != nil {
						break
					}
					time.Sleep(2 * time.Millisecond)
				}
				ends(t, c)
				if armed.Load() {
					t.Fatal("nothing was altered, so this tests nothing")
				}
				b, err := os.ReadFile(ran)
				if err != nil {
					t.Fatal(err)
				}
				lines := strings.Fields(string(b))
				if lines[0] != "before" || strings.Count(string(b), "after") > 1 {
					t.Fatalf("%q ran", lines)
				}
				if toMac && name != "repeats a piece" && name != "adds a byte" && len(lines) != 1 {
					t.Fatalf("what was altered ran, or what came after it: %q", lines)
				}
			})
		}
	}
}

// Every part of the handshake in turn. The only bytes that may change without ending it are padding, which means
// nothing: the connection then has the same algorithms and works.
func TestHostileRelayCantAlterTheHandshake(t *testing.T) {
	defer direct.SetHandshakeTime(direct.SetHandshakeTime(400 * time.Millisecond))
	w := world(t, never)
	p, err := w.Grant(permit.Terminal)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := w.Connect(p)
	if err != nil {
		t.Fatal(err)
	}
	usual := plain.Conn.(ssh.AlgorithmsConnMetadata).Algorithms()
	plain.Close()
	tried, survived := 0, 0
	for _, toMac := range []bool{true, false} {
		for at := 0; ; at += 11 {
			var reached atomic.Bool
			w.Meddle(func(in bool) proving.Meddler {
				if in != toMac {
					return nil
				}
				seen := 0
				return func(b []byte) ([]byte, bool) {
					if i := at - seen; i >= 0 && i < len(b) {
						b[i] ^= 0x04
						reached.Store(true)
					}
					seen += len(b)
					return b, true
				}
			})
			c, err := w.Connect(p)
			if !reached.Load() {
				if err != nil {
					t.Fatal("nothing was altered, and yet it failed:", err)
				}
				c.Close()
				break // past the end of the handshake
			}
			tried++
			if err != nil {
				continue
			}
			survived++
			if got := c.Conn.(ssh.AlgorithmsConnMetadata).Algorithms(); got != usual {
				t.Errorf("byte %d, to the Mac %v: the algorithms changed to %+v", at, toMac, got)
			}
			c.Close()
		}
	}
	t.Logf("%d bytes changed, one at a time; %d made no difference", tried, survived)
	if tried < 100 || survived > tried/10 {
		t.Fatal("that isn't what padding alone would do")
	}
}

// packet is an SSH packet as it is before encryption starts.
func packet(payload ...byte) []byte {
	pad := 8 - (5+len(payload))%8
	if pad < 4 {
		pad += 8
	}
	b := binary.BigEndian.AppendUint32(nil, uint32(1+len(payload)+pad))
	b = append(append(b, byte(pad)), payload...)
	return append(b, make([]byte, pad)...)
}

// The Terrapin attack adds a packet before encryption starts, so that one can be dropped after. And a relay can try to
// have both ends agree on less than they would.
func TestHostileRelayCantWeakenTheHandshake(t *testing.T) {
	defer direct.SetHandshakeTime(direct.SetHandshakeTime(time.Second))
	w := world(t, never)
	p, err := w.Grant(permit.Terminal)
	if err != nil {
		t.Fatal(err)
	}
	both := func(f func() proving.Meddler) func(bool) proving.Meddler {
		return func(bool) proving.Meddler { return f() }
	}
	var hit atomic.Int32
	swap := func(from, to string) func(bool) proving.Meddler {
		return both(func() proving.Meddler {
			return func(b []byte) ([]byte, bool) {
				if bytes.Contains(b, []byte(from)) {
					hit.Add(1)
				}
				return bytes.ReplaceAll(b, []byte(from), []byte(to)), true
			}
		})
	}
	insert := func(toMac bool) func(bool) proving.Meddler {
		return func(in bool) proving.Meddler {
			if in != toMac {
				return nil
			}
			done := false
			return func(b []byte) ([]byte, bool) {
				if i := bytes.IndexByte(b, '\n'); i >= 0 && !done {
					done = true
					hit.Add(1)
					return slices.Concat(b[:i+1], packet(2, 0, 0, 0, 0), b[i+1:]), true // SSH_MSG_IGNORE
				}
				return b, true
			}
		}
	}
	for name, f := range map[string]func(bool) proving.Meddler{
		"a packet added on the way to the Mac":    insert(true),
		"a packet added on the way to the device": insert(false),
		"strict key exchange hidden":              swap("kex-strict-", "kex-strikt-"),
		"another first choice of key exchange":    swap("mlkem768x25519-sha256", "mlkem768x25519-sha999"),
		"another first choice of cipher":          swap("aes128-gcm@openssh.com", "aes128-gcm@openssh.org"),
		"an older SSH version":                    swap("SSH-2.0-", "SSH-1.5-"),
	} {
		hit.Store(0)
		w.Meddle(f)
		if c, err := w.Connect(p); err == nil {
			c.Close()
			t.Errorf("%s: connected", name)
		}
		if hit.Load() == 0 {
			t.Errorf("%s: nothing was altered, so this tests nothing", name)
		}
	}
	w.Meddle(nil)
	c, err := w.Connect(p)
	if err != nil {
		t.Fatal("left alone:", err)
	}
	c.Close()
}

// A whole session is recorded, and what the device sent is sent again.
func TestHostileRelayCantReplayASession(t *testing.T) {
	w := world(t, never)
	var mu sync.Mutex
	var sent []byte
	w.Meddle(func(in bool) proving.Meddler {
		if !in {
			return nil
		}
		return func(b []byte) ([]byte, bool) {
			mu.Lock()
			defer mu.Unlock()
			sent = append(sent, b...)
			return b, true
		}
	})
	ran := filepath.Join(t.TempDir(), "ran")
	c := connect(t, w, permit.Terminal)
	x := open(t, c)
	io.WriteString(x.in, "echo once >>"+ran+"; echo do''ne\n")
	x.until(t, "done")
	c.Close()
	w.Meddle(nil)
	nc, err := w.Service.Dial(w.Studio, proving.Ports.SSH)
	if err != nil {
		t.Fatal(err)
	}
	defer nc.Close()
	mu.Lock()
	again := slices.Clone(sent)
	mu.Unlock()
	nc.Write(again)
	hungUp := make(chan struct{})
	go func() { io.Copy(io.Discard, nc); close(hungUp) }()
	select {
	case <-hungUp:
	case <-time.After(5 * time.Second):
		t.Fatal("the Mac is still listening to it")
	}
	if b, _ := os.ReadFile(ran); string(b) != "once\n" {
		t.Fatalf("it ran again: %q", b)
	}
}

// The relay holds back what a person typed, and lets it go after they were removed.
func TestHostileRelayCantDeliverLateWhatARemovedPersonTyped(t *testing.T) {
	w := world(t, never)
	var hold atomic.Bool
	letGo := make(chan struct{})
	w.Meddle(func(in bool) proving.Meddler {
		if !in {
			return nil
		}
		return func(b []byte) ([]byte, bool) {
			if hold.Load() {
				<-letGo
			}
			return b, true
		}
	})
	c := connect(t, w, permit.Terminal)
	x := open(t, c)
	pid := x.pid(t)
	ran := filepath.Join(t.TempDir(), "ran")
	hold.Store(true)
	io.WriteString(x.in, "touch "+ran+"\n")
	time.Sleep(50 * time.Millisecond)
	if err := w.OnMac.Take(remove(t, w, w.Device.PublicKey())); err != nil {
		t.Fatal(err)
	}
	gone(t, pid)
	close(letGo)
	time.Sleep(200 * time.Millisecond)
	if _, err := os.Stat(ran); err == nil {
		t.Fatal("it ran")
	}
}

// ---- Older lists, old removals, too few signatures ----

func TestHostileRelayCantChangeWhatTheMacKnows(t *testing.T) {
	w := world(t, never)
	ann, bob, own, cat := w.Admins[0], w.Admins[1], w.RelayKey(), proving.NewKey()
	lost := proving.NewKey().PublicKey() // a device that was removed
	news := remove(t, w, lost)
	first := w.Service.News().Lists[0]
	two, err := w.OnAdmin.Propose([]ssh.PublicKey{ann.PublicKey(), bob.PublicKey(), cat.PublicKey()}, []ssh.Signer{ann, bob})
	if err != nil {
		t.Fatal(err)
	}
	if err := w.OnAdmin.Advance(two); err != nil {
		t.Fatal(err)
	}
	news.Lists = [][]byte{two}
	w.Service.Publish(news)
	eventually(t, "the Mac has it all", func() bool { return confirmed(t, w, w.Studio) })
	w.Service.Withhold() // from here on only this test speaks for the relay

	propose := func(by ...ssh.Signer) []byte {
		b, err := w.OnAdmin.Propose([]ssh.PublicKey{ann.PublicKey(), own.PublicKey()}, by)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	forged, err := w.OnAdmin.SignRemoval(w.Device.PublicKey(), own, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	theirs, _, err := permit.NewCompany([]ssh.Signer{own, proving.NewKey()})
	if err != nil {
		t.Fatal(err)
	}
	c := connect(t, w, permit.Terminal)
	for name, n := range map[string]permit.News{
		"an older admin list":               {Lists: [][]byte{first}},
		"the same admin list":               {Lists: [][]byte{two, two}},
		"an old removal":                    {Removals: news.Removals},
		"a new admin, signed by one":        {Lists: [][]byte{propose(ann)}},
		"a new admin, signed by itself":     {Lists: [][]byte{propose(own)}},
		"one admin's signature and its own": {Lists: [][]byte{propose(ann, own)}},
		"one admin's signature, twice":      {Lists: [][]byte{propose(ann, ann)}},
		"a company of its own":              {Lists: [][]byte{theirs}},
		"a removal it signed":               {Removals: [][]byte{forged}},
		"a list as a removal":               {Lists: news.Removals, Removals: [][]byte{first, two}},
	} {
		raw, err := w.Service.Post(w.Studio, n)
		if err != nil {
			t.Fatal(name, err)
		}
		r, err := w.OnAdmin.CheckReceipt(raw, w.Mac.PublicKey())
		if err != nil {
			t.Fatal(name, err)
		}
		if r.Version != 2 || w.OnMac.Version() != 2 || !r.Removed(lost) || r.Removed(w.Device.PublicKey()) || !w.OnAdmin.UpToDate(r) {
			t.Errorf("%s changed what the Mac knows: %+v", name, r)
		}
	}
	if _, _, err := c.SendRequest("still there?", true, nil); err != nil {
		t.Fatal("one of them ended a session:", err)
	}
}

// Bad admin lists take time to check. The relay can't use that to hold up a removal that comes another way.
func TestHostileRelayCantKeepTheMacBusy(t *testing.T) {
	w := world(t, never)
	many := make([]ssh.Signer, 32)
	for i := range many {
		many[i] = proving.NewKey()
	}
	bad, err := w.OnAdmin.Propose([]ssh.PublicKey{many[0].PublicKey(), many[1].PublicKey()}, many)
	if err != nil {
		t.Fatal(err)
	}
	n := permit.News{Lists: slices.Repeat([][]byte{bad}, 500)}
	from := time.Now()
	if _, err := w.Service.Post(w.Studio, n); err != nil {
		t.Fatal(err)
	}
	alone := time.Since(from)
	c, other := connect(t, w, permit.Terminal), colleague(t, w, permit.Screen)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	for range 8 {
		go func() {
			for ctx.Err() == nil {
				w.Service.Post(w.Studio, n)
			}
		}()
	}
	time.Sleep(100 * time.Millisecond)
	from = time.Now()
	if _, err := direct.Bring(other, remove(t, w, w.Device.PublicKey())); err != nil {
		t.Fatal(err)
	}
	ends(t, c)
	took := time.Since(from)
	t.Logf("500 bad lists took %v; a removal during a flood of them took %v", alone.Round(time.Millisecond), took.Round(time.Millisecond))
	if took > 3*time.Second {
		t.Fatal("too long")
	}
}

func TestHostileRelayCantFillTheMacWithConnections(t *testing.T) {
	w := world(t, never)
	c := connect(t, w, permit.Terminal)
	x := open(t, c)
	var idle []net.Conn
	defer func() {
		for _, nc := range idle {
			nc.Close()
		}
	}()
	for range 3 * direct.MaxStrangers {
		nc, err := w.Service.Dial(w.Studio, proving.Ports.SSH)
		if err != nil {
			t.Fatal(err)
		}
		idle = append(idle, nc)
		if _, err := io.ReadFull(nc, make([]byte, 4)); err != nil { // the Mac speaks first
			t.Fatal(err)
		}
	}
	for i, nc := range idle {
		over := make(chan struct{})
		go func() { io.Copy(io.Discard, nc); close(over) }()
		select {
		case <-over:
			if i >= 2*direct.MaxStrangers {
				t.Fatal("a newer one was dropped:", i)
			}
		case <-time.After(300 * time.Millisecond):
			if i < 2*direct.MaxStrangers {
				t.Fatal("an older one is still there:", i)
			}
			i = len(idle)
		}
		if i == len(idle) {
			break
		}
	}
	io.WriteString(x.in, "echo un''touched\n") // those who are in don't notice
	x.until(t, "untouched")
	connect(t, w, permit.Terminal) // and others still get in

	// The same for news: uploads that never end.
	var posts []net.Conn
	defer func() {
		for _, nc := range posts {
			nc.Close()
		}
	}()
	for range direct.MaxPosts {
		nc, err := w.Service.Dial(w.Studio, proving.Ports.Web)
		if err != nil {
			t.Fatal(err)
		}
		posts = append(posts, nc)
		io.WriteString(nc, "POST / HTTP/1.1\r\nHost: mac\r\nContent-Length: 1000\r\n\r\n{")
	}
	eventually(t, "one more is refused", func() bool {
		_, err := w.Service.Post(w.Studio, permit.News{})
		return err != nil && strings.Contains(err.Error(), "503")
	})
	if _, err := direct.Bring(c, permit.News{}); err != nil {
		t.Fatal("the relay kept out news from inside a session:", err)
	}
}

// ---- Swap keys while a Mac is joining ----

func TestHostileRelayCantComeBetweenWhileSomeoneJoins(t *testing.T) {
	w := world(t, never)
	own := w.RelayKey()
	theirs, theirID, err := permit.NewCompany([]ssh.Signer{own, proving.NewKey()})
	if err != nil {
		t.Fatal(err)
	}
	they, err := permit.Found(theirs, theirID)
	if err != nil {
		t.Fatal(err)
	}
	// What the relay can make itself, with an invitation to a company of its own.
	inv, err := they.Invite(permit.JoinMac, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	j, err := permit.Answer(inv.Code(), own, "Studio")
	if err != nil {
		t.Fatal(err)
	}
	request, err := j.Request()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := inv.Receive(request, time.Now()); err != nil {
		t.Fatal(err)
	}
	approval, err := inv.Approve(they, own, j.Compare(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string][]byte{} // and what it saw when another Mac joined
	w.MeddleWithJoining(func(what string, b []byte) []byte { seen[what] = b; return b })
	if _, _, err := w.Join(permit.JoinMac, proving.NewKey(), "Mini"); err != nil {
		t.Fatal(err)
	}
	put := func(which string, in []byte) func(string, []byte) []byte {
		return func(what string, b []byte) []byte {
			if what == which {
				return in
			}
			return b
		}
	}
	for name, f := range map[string]func(string, []byte) []byte{
		"its own key in the request": put("request", request),
		"another Mac's request":      put("request", seen["request"]),
		"an approval it made":        put("approval", approval),
		"another Mac's approval":     put("approval", seen["approval"]),
		"its own company's list":     put("list", theirs),
		"its own company, all through": func(what string, _ []byte) []byte {
			return map[string][]byte{"request": request, "approval": approval, "list": theirs}[what]
		},
		"nothing for an approval": put("approval", nil),
		"the request as the approval": func() func(string, []byte) []byte {
			var was []byte
			return func(what string, b []byte) []byte {
				if what == "request" {
					was = b
				}
				if what == "approval" {
					return was
				}
				return b
			}
		}(),
	} {
		w.MeddleWithJoining(f)
		if _, _, err := w.Join(permit.JoinMac, proving.NewKey(), "Laptop"); err == nil {
			t.Errorf("%s: it joined", name)
		}
	}
	// One byte at a time. Where it makes no difference, such as the unused bits at the end of a text, the outcome is the same.
	tried := 0
	for _, which := range []string{"request", "approval", "list"} {
		for at := 0; at < len(seen[which]); at += 13 {
			w.MeddleWithJoining(func(what string, b []byte) []byte {
				if what == which && at < len(b) {
					b[at] ^= 1
				}
				return b
			})
			tried++
			key := proving.NewKey()
			trust, cert, err := w.Join(permit.JoinMac, key, "Laptop")
			if err == nil && (trust.Company() != w.OnAdmin.Company() || w.OnAdmin.CheckMac(cert, permit.MacName(key.PublicKey()), time.Now()) != nil) {
				t.Fatalf("byte %d of the %s changed who joined what", at, which)
			}
		}
	}
	w.MeddleWithJoining(nil)
	if _, _, err := w.Join(permit.JoinMac, proving.NewKey(), "Laptop"); err != nil || tried < 50 {
		t.Fatal("left alone:", tried, err)
	}
}

// ---- Ask the Mac for a raw SSH or screen port ----

// The relay speaks to the Mac's tunnel directly, and asks for whatever it likes.
func TestHostileRelayGetsNoOtherPort(t *testing.T) {
	canary := func() (string, *atomic.Int32) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		var n atomic.Int32
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				n.Add(1)
				c.Close()
			}
		}()
		return ln.Addr().String(), &n
	}
	sshAt, sshHits := canary()
	vncAt, vncHits := canary()
	wasSSH, wasVNC := tunnel.LocalSSH, tunnel.LocalVNC
	defer func() { tunnel.LocalSSH, tunnel.LocalVNC = wasSSH, wasVNC }()
	tunnel.LocalSSH, tunnel.LocalVNC = sshAt, vncAt

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	relay, mac := proving.NewKey(), proving.NewKey()
	conns := make(chan *ssh.ServerConn, 1)
	asked := make(chan uint32, 8)
	go func() {
		nc, err := ln.Accept()
		if err != nil {
			return
		}
		cfg := &ssh.ServerConfig{PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) { return nil, nil }}
		cfg.AddHostKey(relay)
		c, chans, reqs, err := ssh.NewServerConn(nc, cfg)
		if err != nil {
			return
		}
		go func() {
			for ch := range chans {
				ch.Reject(ssh.Prohibited, "no")
			}
		}()
		go func() {
			for r := range reqs {
				var f struct {
					Addr string
					Port uint32
				}
				if r.Type == "tcpip-forward" && ssh.Unmarshal(r.Payload, &f) == nil {
					asked <- f.Port
				}
				r.Reply(true, nil)
			}
		}()
		conns <- c
	}()
	ctx, cancel := context.WithCancel(context.Background())
	up, over := make(chan struct{}, 1), make(chan struct{})
	defer func() { cancel(); <-over }()
	go func() {
		defer close(over)
		tunnel.Run(ctx, &config.Config{ID: "x", Mode: config.ModeNative, Ports: proving.Ports, AgentKey: "unused",
			Relay: config.Relay{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, User: "tunnel", HostKey: string(ssh.MarshalAuthorizedKey(relay.PublicKey()))}},
			mac, (&direct.Server{Key: mac}).News(), func(s tunnel.State) {
				if s.Connected {
					up <- struct{}{}
				}
			})
	}()
	select {
	case <-up:
	case <-time.After(5 * time.Second):
		t.Fatal("no tunnel")
	}
	c := <-conns
	defer c.Close()
	offered := map[uint32]bool{<-asked: true, <-asked: true}
	if len(asked) != 0 || !offered[uint32(proving.Ports.SSH)] || !offered[uint32(proving.Ports.Web)] {
		t.Fatal("the Mac offers", offered, "and", len(asked), "more")
	}
	type to struct {
		Addr       string
		Port       uint32
		From       string
		OriginPort uint32
	}
	port := func(at string) uint32 {
		a, _ := net.ResolveTCPAddr("tcp", at)
		return uint32(a.Port)
	}
	if ch, reqs, err := c.OpenChannel("forwarded-tcpip", ssh.Marshal(to{"localhost", uint32(proving.Ports.SSH), "x", 1})); err != nil {
		t.Fatal("the one it does offer, asked the same way:", err)
	} else {
		go ssh.DiscardRequests(reqs)
		io.Copy(io.Discard, ch)
		ch.Close()
	}
	for _, kind := range []string{"forwarded-tcpip", "direct-tcpip"} {
		for _, p := range []uint32{0, 22, 80, 445, 3283, 5900, 5902, 2222, 7682 + 1<<16, 2223 + 1<<16, 1<<32 - 1, port(sshAt), port(vncAt)} {
			for _, addr := range []string{"localhost", "127.0.0.1", "192.168.1.1"} {
				if ch, _, err := c.OpenChannel(kind, ssh.Marshal(to{addr, p, "x", 1})); err == nil {
					ch.Close()
					t.Errorf("%s to %s:%d was opened", kind, addr, p)
				}
			}
		}
	}
	for _, kind := range []string{"session", "x11", "auth-agent@openssh.com", "tun@openssh.com", "forwarded-streamlocal@openssh.com", "direct-streamlocal@openssh.com", "news@fleet"} {
		if ch, _, err := c.OpenChannel(kind, nil); err == nil {
			ch.Close()
			t.Errorf("a %s channel was opened", kind)
		}
	}
	for _, kind := range []string{"tcpip-forward", "streamlocal-forward@openssh.com", "exec", "shell"} {
		if ok, _, err := c.SendRequest(kind, true, ssh.Marshal(struct {
			A string
			P uint32
		}{"localhost", 22})); ok || err != nil {
			t.Errorf("a %s request: %v, %v", kind, ok, err)
		}
	}
	if sshHits.Load() != 1 || vncHits.Load() != 0 {
		t.Fatal("ports reached on the Mac: ssh", sshHits.Load(), "screen", vncHits.Load())
	}
}

// ---- Hide a new removal: the known limit ----

func TestHostileRelayCanHideARemovalOnlyUntilThePermissionEnds(t *testing.T) {
	w := world(t, func(w *proving.World) { w.Server.Recheck = 50 * time.Millisecond })
	until := time.Now().Add(3 * time.Second)
	p, err := permit.Grant(w.Admins[0], w.Device.PublicKey(), w.Mac.PublicKey(), "ada", []permit.Use{permit.Terminal}, time.Now(), until)
	if err != nil {
		t.Fatal(err)
	}
	c, err := w.Connect(p)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	w.Service.Withhold()
	w.Service.Publish(remove(t, w, w.Device.PublicKey()))
	removed := time.Now()
	c.Wait()
	ended := time.Now()
	t.Logf("removed, and still in for %v, until %v after the permission's end", ended.Sub(removed).Round(time.Millisecond), ended.Sub(until).Round(time.Millisecond))
	if ended.Sub(removed) < time.Second {
		t.Fatal("the removal arrived after all: update the design, which says that it doesn't")
	}
	if ended.After(until.Add(time.Second)) {
		t.Fatal("still in after the permission's end")
	}
	if _, err := w.Connect(p); err == nil {
		t.Fatal("let in after the permission's end")
	}
}
