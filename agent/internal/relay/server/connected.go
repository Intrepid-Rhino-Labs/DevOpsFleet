package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/auth"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/httpx"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/machines"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/store"
)

// Fleet Terminal relays that a person connected to this dashboard: it lists their Macs there, with links. Their terminals
// open at that relay and never pass through this one. Each person sees only what they connected.
//
// The address is a person's to choose and this relay fetches it, so it goes only to public addresses, only over https on
// its usual port, and follows no redirect; what comes back is a short list of names, and an error says no more than that
// it failed.

const (
	maxConnected  = 5 // of one person
	connectedWait = 6 * time.Second
	connectedKeep = 15 * time.Second // an answer, for the dashboards that ask again
)

type connected struct {
	ID     string `json:"id"`
	Person string `json:"person"`
	Host   string `json:"host"`
	Key    string `json:"key"` // it can only list
	At     int64  `json:"at"`
}

type connectedView struct {
	ID      string      `json:"id"`
	Host    string      `json:"host"`
	Problem string      `json:"problem,omitempty"`
	Macs    []listedMac `json:"macs"`
}

type heard struct {
	at   time.Time
	macs []listedMac
	err  error
}

var (
	relayName = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$`)
	listKeyIs = regexp.MustCompile(`^` + listKeyPrefix + `[A-Za-z0-9_-]{43}$`)
	errKey    = errors.New("it no longer takes this key: make a new one there")
	errAway   = errors.New("it didn't answer as a Fleet Terminal relay")
)

func (s *Server) connectedPath() string { return s.Dir.Path("connected.json") }

func (s *Server) loadConnected() ([]connected, error) {
	var cs []connected
	_, err := store.Load(s.connectedPath(), &cs)
	return cs, err
}

func (s *Server) changeConnected(f func([]connected) ([]connected, error)) error {
	s.listMu.Lock()
	defer s.listMu.Unlock()
	cs, err := s.loadConnected()
	if err != nil {
		return err
	}
	kept := []connected{}
	for _, c := range cs {
		if s.exists(c.Person) {
			kept = append(kept, c)
		}
	}
	if kept, err = f(kept); err != nil {
		return err
	}
	return store.Save(s.connectedPath(), kept, 0o600)
}

func (s *Server) myConnected(w http.ResponseWriter, r *http.Request) {
	cs, err := s.loadConnected()
	if err != nil {
		httpx.Error(w, err)
		return
	}
	out := []*connectedView{}
	var wg sync.WaitGroup
	for _, c := range cs {
		if c.Person != s.person(r).ID {
			continue
		}
		v := &connectedView{ID: c.ID, Host: c.Host, Macs: []listedMac{}}
		out = append(out, v)
		wg.Add(1)
		go func() {
			defer wg.Done()
			macs, err := s.askConnected(r.Context(), c)
			if err != nil {
				v.Problem = err.Error()
				return
			}
			v.Macs = macs
		}()
	}
	wg.Wait()
	httpx.Reply(w, 200, out)
}

func (s *Server) askConnected(ctx context.Context, c connected) ([]listedMac, error) {
	if v, ok := s.heard.Load(c.ID); ok && time.Since(v.(heard).at) < connectedKeep {
		return v.(heard).macs, v.(heard).err
	}
	macs, err := s.askList(ctx, c.Host, c.Key)
	if ctx.Err() == nil { // else the browser left, which says nothing of the relay
		s.heard.Store(c.ID, heard{time.Now(), macs, err})
	}
	return macs, err
}

func (s *Server) connect(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Address string `json:"address"`
		Key     string `json:"key"`
	}
	if err := httpx.ReadJSON(r, 4096, &b); err != nil {
		httpx.Error(w, err)
		return
	}
	host, err := relayHost(b.Address)
	if err == nil && (host == auth.Hostname(s.Host) || host == s.OldHost) {
		err = httpx.Fail(400, "that is this relay itself")
	}
	key := strings.TrimSpace(b.Key)
	if err == nil && !listKeyIs.MatchString(key) {
		err = httpx.Fail(400, "that isn't a key from a Fleet Terminal relay: it starts with "+listKeyPrefix)
	}
	if err != nil {
		httpx.Error(w, err)
		return
	}
	p, id := s.person(r), make([]byte, 8)
	rand.Read(id)
	c := connected{ID: hex.EncodeToString(id), Person: p.ID, Host: host, Key: key, At: time.Now().Unix()}
	room := func(cs []connected) error { // one of the same relay is replaced
		n := 0
		for _, have := range cs {
			if have.Person == p.ID && have.Host != host {
				n++
			}
		}
		if n >= maxConnected {
			return httpx.Fail(409, "you have five connected already: disconnect one first")
		}
		return nil
	}
	cs, err := s.loadConnected()
	if err == nil {
		err = room(cs)
	}
	if err == nil {
		if _, asked := s.askList(r.Context(), host, key); asked != nil {
			err = httpx.Fail(400, asked.Error())
		}
	}
	if err == nil {
		err = s.changeConnected(func(cs []connected) ([]connected, error) {
			if err := room(cs); err != nil {
				return nil, err
			}
			kept := []connected{}
			for _, have := range cs {
				if have.Person != p.ID || have.Host != host {
					kept = append(kept, have)
				}
			}
			return append(kept, c), nil
		})
	}
	if err != nil {
		httpx.Error(w, err)
		return
	}
	s.logf("connected: %s (%s) connected %s", p.Name, p.ID, host)
	httpx.Reply(w, 200, map[string]any{"id": c.ID, "host": host})
}

func (s *Server) disconnect(w http.ResponseWriter, r *http.Request) {
	p, id := s.person(r), r.PathValue("id")
	err := s.changeConnected(func(cs []connected) ([]connected, error) {
		for i, c := range cs {
			if c.ID == id && c.Person == p.ID {
				s.heard.Delete(id)
				return append(cs[:i], cs[i+1:]...), nil
			}
		}
		return nil, httpx.Fail(404, "that isn't connected")
	})
	if err != nil {
		httpx.Error(w, err)
		return
	}
	httpx.Reply(w, 200, map[string]any{"ok": true})
}

// relayHost is the DNS name in what a person typed or copied from the address bar.
func relayHost(typed string) (string, error) {
	typed = strings.TrimSpace(typed)
	if !strings.Contains(typed, "://") {
		typed = "https://" + typed
	}
	u, err := url.Parse(typed)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Port() != "" || len(u.Host) > 253 || !relayName.MatchString(strings.ToLower(u.Host)) {
		return "", httpx.Fail(400, "that isn't a relay's address: it looks like terminals.example.com")
	}
	return strings.ToLower(u.Host), nil
}

func (s *Server) askList(ctx context.Context, host, key string) ([]listedMac, error) {
	ctx, cancel := context.WithTimeout(ctx, connectedWait)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", "https://"+host+"/api/list", nil)
	if err != nil {
		return nil, errAway
	}
	req.Header.Set("Authorization", "Bearer "+key)
	out := s.Outside
	if out == nil {
		out = outside
	}
	res, err := out.Do(req)
	if err != nil {
		return nil, errAway
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusUnauthorized {
		return nil, errKey
	}
	var l listed
	if res.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(res.Body, statusMaxBytes)).Decode(&l) != nil || l.Macs == nil || len(l.Macs) > listAnswersMost {
		return nil, errAway
	}
	for _, m := range l.Macs {
		// The id becomes part of a link.
		if !machines.MachineID.MatchString(m.ID) || utf8.RuneCountInString(m.Label) > 64 {
			return nil, errAway
		}
	}
	return l.Macs, nil
}

// outside fetches from the internet, and never from this host's own network.
var outside = outsideClient(publicAddr)

func outsideClient(allowed func(netip.Addr) bool) *http.Client {
	d := &net.Dialer{Timeout: 4 * time.Second,
		// Control sees the address that is really dialed, after the name was looked up, so a name can't lead elsewhere.
		Control: func(_, addr string, _ syscall.RawConn) error {
			a, err := netip.ParseAddrPort(addr)
			if err != nil || !allowed(a.Addr().Unmap()) {
				return errors.New("not a public address")
			}
			return nil
		}}
	return &http.Client{
		Transport: &http.Transport{DialContext: d.DialContext, DisableKeepAlives: true, TLSHandshakeTimeout: 4 * time.Second,
			ResponseHeaderTimeout: connectedWait, MaxResponseHeaderBytes: 16 << 10}, // and no proxy from the environment
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Ranges that Go's own questions about an address don't cover: shared, test and reserved ones, and those that carry an
// IPv4 address inside, which could be a private one.
var notPublic = func() (out []netip.Prefix) {
	for _, p := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24",
		"203.0.113.0/24", "240.0.0.0/4", "::/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "2002::/16", "fec0::/10"} {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}()

func publicAddr(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() || a.Zone() != "" {
		return false
	}
	for _, p := range notPublic {
		if p.Contains(a) {
			return false
		}
	}
	return true
}
