//go:build darwin

package direct_test

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/direct"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/direct/proving"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/permit"
	"golang.org/x/crypto/ssh"
)

func never(w *proving.World) { w.Server.Recheck = time.Hour } // so that only news can end a connection

// remove has the second admin remove the device, and gives back what they publish.
func remove(t *testing.T, w *proving.World, k ssh.PublicKey) permit.News {
	t.Helper()
	r, err := w.OnAdmin.SignRemoval(k, w.Admins[1], time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := w.OnAdmin.Remove(r); err != nil {
		t.Fatal(err)
	}
	return permit.News{Removals: [][]byte{r}}
}

func ends(t *testing.T, c *ssh.Client) {
	t.Helper()
	ended := make(chan struct{})
	go func() { c.Wait(); close(ended) }()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("still connected")
	}
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(8 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("never: " + what)
		}
	}
}

// colleague is someone else with a device and a permission of their own.
func colleague(t *testing.T, w *proving.World, uses ...permit.Use) *ssh.Client {
	t.Helper()
	dev := proving.NewKey()
	trust, _, err := w.Join(permit.JoinDevice, dev, "Cy's laptop")
	if err != nil {
		t.Fatal(err)
	}
	p, err := permit.Grant(w.Admins[1], dev.PublicKey(), w.Mac.PublicKey(), "cy", uses, time.Now(), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	nc, err := direct.Through(w.Relay, proving.Ports.SSH)
	if err != nil {
		t.Fatal(err)
	}
	c, err := direct.Connect(nc, trust, permit.MacName(w.Mac.PublicKey()), dev, p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func confirmed(t *testing.T, w *proving.World, m *proving.Mac) bool {
	t.Helper()
	raw := w.Service.Receipt(m)
	if raw == nil {
		return false
	}
	r, err := w.OnAdmin.CheckReceipt(raw, m.Key)
	if err != nil {
		t.Fatal(err)
	}
	return w.OnAdmin.UpToDate(r)
}

func TestARemovalEndsOpenSessionsAtOnce(t *testing.T) {
	w := world(t, never)
	c, other := connect(t, w, permit.Terminal), colleague(t, w, permit.Terminal)
	x, y := open(t, c), open(t, other)
	busy := open(t, c)
	pids := []int{x.pid(t), busy.pid(t)}
	y.pid(t)
	flood, err := c.NewSession() // a terminal whose output nobody reads mustn't hold things up
	if err != nil {
		t.Fatal(err)
	}
	out, _ := flood.StdoutPipe()
	flood.RequestPty("xterm", 30, 100, nil)
	in, _ := flood.StdinPipe()
	if err := flood.Shell(); err != nil {
		t.Fatal(err)
	}
	io.WriteString(in, "yes\n")
	io.ReadFull(out, make([]byte, 100))

	from := time.Now()
	w.Service.Publish(remove(t, w, w.Device.PublicKey()))
	ends(t, c)
	t.Logf("the session ended %v after the admin published the removal", time.Since(from).Round(time.Millisecond))
	for _, pid := range pids {
		gone(t, pid)
	}
	p, err := w.Grant(permit.Terminal) // not even with a new permission
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Connect(p); err == nil {
		t.Fatal("a removed device got back in")
	}
	io.WriteString(y.in, "echo un''touched\n")
	y.until(t, "untouched")
	eventually(t, "the Mac confirms it", func() bool { return confirmed(t, w, w.Studio) })
}

func TestARemovalReachesEveryMacAndTheAdminSeesWhichHaveIt(t *testing.T) {
	w := world(t, never)
	mini, err := w.AddMac("Mini")
	if err != nil {
		t.Fatal(err)
	}
	laptop, err := w.AddMac("Laptop")
	if err != nil {
		t.Fatal(err)
	}
	if err := mini.Online(); err != nil {
		t.Fatal(err)
	}
	p, err := w.Grant(permit.Terminal)
	if err != nil {
		t.Fatal(err)
	}
	w.Studio.Offline()
	w.Service.Publish(remove(t, w, w.Device.PublicKey()))
	eventually(t, "Mini confirms it", func() bool { return confirmed(t, w, mini) })
	for _, away := range []*proving.Mac{w.Studio, laptop} { // one had confirmed what came before, and one nothing yet
		if confirmed(t, w, away) {
			t.Fatal(away.Name, "is away, and yet it's confirmed")
		}
		if err := away.Online(); err != nil {
			t.Fatal(err)
		}
		eventually(t, away.Name+" confirms it", func() bool { return confirmed(t, w, away) })
	}
	if _, err := w.Connect(p); err == nil {
		t.Fatal("let in after it came back")
	}
}

// The known limit: a relay that keeps a removal back leaves the removed person in, until the permission ends. But the
// admin sees that it isn't confirmed, and any colleague's session can bring it where the relay can't see.
func TestARelayCanKeepARemovalBackButNotHideThatItDoes(t *testing.T) {
	w := world(t, never)
	eventually(t, "a first receipt", func() bool { return confirmed(t, w, w.Studio) })
	c, other := connect(t, w, permit.Terminal), colleague(t, w, permit.Screen)
	w.Service.Withhold()
	news := remove(t, w, w.Device.PublicKey())
	w.Service.Publish(news)
	time.Sleep(300 * time.Millisecond)
	if _, _, err := c.SendRequest("still there?", true, nil); err != nil {
		t.Fatal("the removal arrived, so this tests nothing:", err)
	}
	if confirmed(t, w, w.Studio) {
		t.Fatal("the admin thinks that it arrived")
	}
	receipt, err := direct.Bring(other, news)
	if err != nil {
		t.Fatal(err)
	}
	ends(t, c)
	r, err := w.OnAdmin.CheckReceipt(receipt, w.Mac.PublicKey())
	if err != nil || !r.Removed(w.Device.PublicKey()) {
		t.Fatal(r, err)
	}
}

// Ann leaves. The list and new certificates go out together, and no Mac is lost.
func TestTheServiceCarriesAChangeOfAdmins(t *testing.T) {
	w := world(t, never)
	mini, err := w.AddMac("Mini")
	if err != nil {
		t.Fatal(err)
	}
	if err := mini.Online(); err != nil {
		t.Fatal(err)
	}
	c := connect(t, w, permit.Terminal) // Ann's permission
	bob, cat := w.Admins[1], proving.NewKey()
	next, err := w.OnAdmin.Propose([]ssh.PublicKey{bob.PublicKey(), cat.PublicKey()}, w.Admins[:])
	if err != nil {
		t.Fatal(err)
	}
	if err := w.OnAdmin.Advance(next); err != nil {
		t.Fatal(err)
	}
	certs := map[*proving.Mac]*ssh.Certificate{}
	for _, m := range []*proving.Mac{w.Studio, mini} {
		if certs[m], err = permit.SignMac(cat, m.Key, time.Now()); err != nil { // new on the same list
			t.Fatal(err)
		}
		w.Service.PublishCertificate(m, certs[m])
	}
	time.Sleep(100 * time.Millisecond) // the certificates arrive first, and are refused: nobody knows Cat yet
	w.Service.Publish(permit.News{Lists: [][]byte{next}})
	ends(t, c)
	for m, cert := range certs {
		eventually(t, m.Name+" confirms both", func() bool {
			r, err := w.OnAdmin.CheckReceipt(w.Service.Receipt(m), m.Key)
			return err == nil && w.OnAdmin.UpToDate(r) && r.Shows(cert)
		})
	}
	if err := w.OnDevice.Take(w.Service.News()); err != nil {
		t.Fatal(err)
	}
	p, err := permit.Grant(bob, w.Device.PublicKey(), w.Mac.PublicKey(), "ada", []permit.Use{permit.Terminal}, time.Now(), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	again, err := w.Connect(p) // confirmed, so it has to work the first time
	if err != nil {
		t.Fatal(err)
	}
	again.Close()
}

// A stolen Mac is removed. Devices then refuse it, though it still shows a certificate an admin signed.
func TestADeviceRefusesAMacThatWasRemoved(t *testing.T) {
	w := world(t, never)
	p, err := w.Grant(permit.Terminal)
	if err != nil {
		t.Fatal(err)
	}
	w.Service.Withhold() // the Mac doesn't matter here
	w.Service.Publish(remove(t, w, w.Mac.PublicKey()))
	if err := w.OnDevice.Take(w.Service.News()); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Connect(p); err == nil || !strings.Contains(err.Error(), "access was removed") {
		t.Fatal(err)
	}
}

func TestNewsTheMacDoesntTake(t *testing.T) {
	w := world(t, never)
	w.Studio.Offline() // so that only this test talks to it
	var logged []string
	w.Server.Logf = func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) }
	says := func(want string) {
		t.Helper()
		if !strings.Contains(strings.Join(logged, "\n"), want) {
			t.Errorf("the log doesn't say %q: %q", want, logged)
		}
		logged = nil
	}
	h := w.Server.News()
	ask := func(method, body string) *httptest.ResponseRecorder {
		r := httptest.NewRecorder()
		h.ServeHTTP(r, httptest.NewRequest(method, "/", strings.NewReader(body)))
		return r
	}
	if r := ask("GET", ""); r.Code != http.StatusMethodNotAllowed {
		t.Error(r.Code)
	}
	for _, bad := range []string{"", "{", `{"more":1}`, strings.Repeat(" ", permit.MaxNews+1)} {
		if r := ask("POST", bad); r.Code != http.StatusBadRequest || strings.Contains(r.Body.String(), "sigs") {
			t.Error(r.Code, r.Body)
		}
	}
	// A bad certificate is left out, and what came with it still counts.
	eve := proving.NewKey()
	forged, err := permit.SignMac(eve, w.Mac.PublicKey(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	p, _ := w.Grant(permit.Terminal)
	for _, cert := range [][]byte{[]byte("x"), eve.PublicKey().Marshal(), forged.Marshal(), p.Marshal()} {
		if r := ask("POST", string(permit.News{Cert: cert}.Bytes())); r.Code != http.StatusOK {
			t.Error(r.Code, r.Body)
		}
		says("left out a certificate")
	}
	if r := ask("POST", string(permit.News{Removals: [][]byte{[]byte("x")}}.Bytes())); r.Code != http.StatusOK {
		t.Error(r.Code, r.Body)
	}
	says("left out some news")
	news := remove(t, w, eve.PublicKey())
	news.Cert = forged.Marshal()
	r, err := w.OnAdmin.CheckReceipt(ask("POST", string(news.Bytes())).Body.Bytes(), w.Mac.PublicKey())
	if err != nil || !r.Removed(eve.PublicKey()) {
		t.Fatal(r, err)
	}
	w.Server.Logf = nil
	if err := w.Studio.Online(); err != nil {
		t.Fatal(err)
	}
	connect(t, w, permit.Terminal) // with the certificate it had
}

func TestOneConnectionBringsNewsOneAtATime(t *testing.T) {
	w := world(t, never)
	c := connect(t, w, permit.Screen)
	first, reqs, err := c.OpenChannel("news@fleet", nil)
	if err != nil {
		t.Fatal(err)
	}
	go ssh.DiscardRequests(reqs)
	if _, err := direct.Bring(c, permit.News{}); err == nil || !strings.Contains(err.Error(), "one at a time") {
		t.Fatal(err)
	}
	io.WriteString(first, "junk")
	first.CloseWrite()
	if b, _ := io.ReadAll(first); len(b) != 0 {
		t.Fatalf("%q", b)
	}
	eventually(t, "the next one is read", func() bool {
		r, err := direct.Bring(c, permit.News{})
		return err == nil && bytes.Contains(r, []byte("sigs"))
	})
}
