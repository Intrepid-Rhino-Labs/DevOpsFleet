//go:build darwin

package proving

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/config"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/direct"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/permit"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/relay/sshgw"
	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/tunnel"
	"golang.org/x/crypto/ssh"
)

// Service is the honest hosted service's part: it keeps what admins publish, and passes it on to every Mac until the
// Mac's receipt shows that it has it. It holds no key that a Mac or a device believes.
type Service struct {
	gw *sshgw.Gateway

	mu       sync.Mutex
	news     permit.News
	macs     []*Mac
	withhold bool
}

// Mac is a Mac as the service knows it.
type Mac struct {
	Name    string
	Key     ssh.PublicKey
	Server  *direct.Server
	w       *World
	tunKey  ssh.Signer
	ports   config.Ports
	cancel  context.CancelFunc
	ended   chan struct{}
	cert    []byte // the newest an admin signed for it
	receipt []byte // the newest
}

// Withhold makes it a relay that keeps back all that's published from now on.
func (s *Service) Withhold() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.withhold = true
}

// Publish takes what an admin made.
func (s *Service) Publish(n permit.News) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.news.Lists = append(s.news.Lists, n.Lists...)
	s.news.Removals = append(s.news.Removals, n.Removals...)
}

// PublishCertificate takes a certificate that an admin signed for one Mac.
func (s *Service) PublishCertificate(m *Mac, c *ssh.Certificate) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m.cert = c.Marshal()
}

// News is all that was published, for a device or an admin that asks.
func (s *Service) News() permit.News {
	s.mu.Lock()
	defer s.mu.Unlock()
	return permit.News{Lists: slices.Clone(s.news.Lists), Removals: slices.Clone(s.news.Removals)}
}

// Receipt is the newest receipt from m, for an admin to check. It's nil if there's none.
func (s *Service) Receipt(m *Mac) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return m.receipt
}

// missing is what m still needs, going by a receipt. s.mu is held.
func (s *Service) missing(m *Mac, receipt []byte) permit.News {
	n := s.news
	n.Cert = m.cert
	return n.Missing(receipt)
}

func (s *Service) all() []*Mac {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.macs)
}

// ports are those of every Mac, for the device to open.
func (s *Service) ports() map[int]bool {
	all := map[int]bool{}
	for _, m := range s.all() {
		for _, p := range []int{m.ports.SSH, m.ports.Web, m.ports.VNC} {
			if p > 0 {
				all[p] = true
			}
		}
	}
	return all
}

// Dial opens a stream to one of m's ports, as only the relay can.
func (s *Service) Dial(m *Mac, port int) (net.Conn, error) { return s.gw.Dial(port, sshgw.Meta{}) }

// Post sends m any news at all, as a hostile relay could, and gives back m's receipt.
func (s *Service) Post(m *Mac, n permit.News) ([]byte, error) { return s.post(m, n) }

// deliver looks after every Mac on its own, so that one that hangs can't delay the others.
func (s *Service) deliver(ctx context.Context) {
	busy := map[*Mac]chan struct{}{}
	for ; ctx.Err() == nil; time.Sleep(10 * time.Millisecond) {
		for _, m := range s.all() {
			if c := busy[m]; c != nil {
				select {
				case <-c:
				default:
					continue
				}
			}
			s.mu.Lock()
			n := s.missing(m, m.receipt)
			keep := s.withhold
			s.mu.Unlock()
			if keep || len(n.Lists)+len(n.Removals)+len(n.Cert) == 0 || !s.gw.Online(m.ports.Web) {
				continue
			}
			done := make(chan struct{})
			busy[m] = done
			go func() {
				defer close(done)
				r, err := s.post(m, n)
				if err != nil {
					time.Sleep(200 * time.Millisecond) // then it's tried again
					return
				}
				s.mu.Lock()
				m.receipt = r
				left := s.missing(m, r)
				s.mu.Unlock()
				if len(left.Lists)+len(left.Removals)+len(left.Cert) > 0 {
					time.Sleep(200 * time.Millisecond) // something the Mac won't take, or that came just now
				}
			}()
		}
	}
}

func (s *Service) post(m *Mac, n permit.News) ([]byte, error) {
	c := http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true,
		DialContext: func(context.Context, string, string) (net.Conn, error) { return s.gw.Dial(m.ports.Web, sshgw.Meta{}) }}}
	r, err := c.Post("http://mac/", "application/json", bytes.NewReader(n.Bytes()))
	if err != nil {
		return nil, err
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", r.StatusCode)
	}
	return io.ReadAll(io.LimitReader(r.Body, permit.MaxNews))
}

func (w *World) plug(name string, srv *direct.Server, ports config.Ports) *Mac {
	m := &Mac{Name: name, Key: srv.Key.PublicKey(), Server: srv, w: w, tunKey: NewKey(), ports: ports}
	w.Service.mu.Lock()
	w.Service.macs = append(w.Service.macs, m)
	w.Service.mu.Unlock()
	w.stop = append(w.stop, m.Offline)
	return m
}

// AddMac joins one more Mac, offline until its Online. It gets news like any other, but no terminals: the tunnel knows
// only one place for those in a process.
func (w *World) AddMac(name string) (*Mac, error) {
	key := NewKey()
	trust, cert, err := w.Join(permit.JoinMac, key, name)
	if err != nil {
		return nil, err
	}
	srv := &direct.Server{Key: key, Trust: trust, Logf: w.Server.Logf}
	if err := srv.UseCertificate(cert); err != nil {
		return nil, err
	}
	n := 10 * len(w.Service.all())
	return w.plug(name, srv, config.Ports{SSH: Ports.SSH + n, Web: Ports.Web + n}), nil
}

// Online connects the Mac's tunnel to the relay.
func (m *Mac) Online() error {
	ctx, cancel := context.WithCancel(context.Background())
	m.cancel, m.ended = cancel, make(chan struct{})
	go func() {
		defer close(m.ended)
		tunnel.Run(ctx, &config.Config{ID: "proving", Mode: config.ModeNative, Ports: m.ports, AgentKey: "unused",
			Relay: config.Relay{Host: m.w.at.IP.String(), Port: m.w.at.Port, User: "tunnel", HostKey: string(ssh.MarshalAuthorizedKey(m.w.relayKey.PublicKey()))}},
			m.tunKey, m.Server.News(), func(tunnel.State) {})
	}()
	return m.until(true)
}

// Offline takes the Mac's tunnel down, as when the Mac sleeps.
func (m *Mac) Offline() {
	if m.cancel != nil {
		m.cancel()
		<-m.ended
		m.cancel = nil
		m.until(false)
	}
}

func (m *Mac) until(up bool) error {
	for end := time.Now().Add(10 * time.Second); m.w.Service.gw.Online(m.ports.SSH) != up; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			return errors.New("the Mac's tunnel didn't change")
		}
	}
	return nil
}
