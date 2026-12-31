package tunnel

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/config"
	"golang.org/x/crypto/ssh"
)

// fakeRelay accepts one client key, grants tcpip-forward for "localhost:<allowed ports>", and lets
// the test open forwarded-tcpip channels back to the client, as the real relay's sshd does.
type fakeRelay struct {
	t        *testing.T
	ln       net.Listener
	hostKey  ssh.Signer
	allowed  map[uint32]bool
	mu       sync.Mutex
	conn     *ssh.ServerConn
	forwards []forwardRequest
	ready    chan struct{}
	want     int    // forwards to grant before signalling ready
	apiAddr  string // where a direct-tcpip to localhost:7700 leads ("" refuses)
	opened   []string
	wrap     func(net.Conn) net.Conn    // what the relay puts around each connection, if anything
	byPort   map[uint32]*ssh.ServerConn // the connection that holds each granted forward
}

func newFakeRelay(t *testing.T, clientKey ssh.PublicKey, allowed ...uint32) *fakeRelay {
	_, hk, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(hk)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &fakeRelay{t: t, ln: ln, hostKey: signer, allowed: map[uint32]bool{}, ready: make(chan struct{}, 4), want: 3,
		byPort: map[uint32]*ssh.ServerConn{}}
	for _, p := range allowed {
		r.allowed[p] = true
	}
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if string(k.Marshal()) == string(clientKey.Marshal()) {
			return nil, nil
		}
		return nil, io.EOF
	}}
	cfg.AddHostKey(signer)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go r.serve(c, cfg)
		}
	}()
	return r
}

func (r *fakeRelay) serve(c net.Conn, cfg *ssh.ServerConfig) {
	r.mu.Lock()
	wrap := r.wrap
	r.mu.Unlock()
	if wrap != nil {
		c = wrap(c)
	}
	sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(nil)
	go func() {
		for nc := range chans {
			var d struct {
				Host       string
				Port       uint32
				OriginHost string
				OriginPort uint32
			}
			ssh.Unmarshal(nc.ExtraData(), &d)
			r.mu.Lock()
			r.opened = append(r.opened, fmt.Sprintf("%s %s:%d", nc.ChannelType(), d.Host, d.Port))
			api := r.apiAddr
			r.mu.Unlock()
			if nc.ChannelType() != "direct-tcpip" || d.Host != "localhost" || d.Port != 7700 || api == "" {
				nc.Reject(ssh.Prohibited, "no")
				continue
			}
			up, err := net.Dial("tcp", api)
			if err != nil {
				nc.Reject(ssh.ConnectionFailed, err.Error())
				continue
			}
			ch, rq, _ := nc.Accept()
			go ssh.DiscardRequests(rq)
			go func() { io.Copy(ch, up); ch.CloseWrite() }()
			go func() { io.Copy(up, ch); up.Close() }()
		}
	}()
	r.mu.Lock()
	r.conn = sc
	r.mu.Unlock()
	granted := 0
	for req := range reqs {
		switch req.Type {
		case "tcpip-forward":
			var f forwardRequest
			ssh.Unmarshal(req.Payload, &f)
			r.mu.Lock()
			ok := f.Addr == "localhost" && r.allowed[f.Port]
			r.forwards = append(r.forwards, f)
			if ok {
				r.byPort[f.Port] = sc
			}
			r.mu.Unlock()
			req.Reply(ok, nil)
			if ok {
				if granted++; granted == r.want {
					r.ready <- struct{}{}
				}
			}
		default:
			req.Reply(true, nil)
		}
	}
}

// openOn opens a forwarded-tcpip channel for port on one connection.
func (r *fakeRelay) openOn(sc *ssh.ServerConn, port uint32) (ssh.Channel, error) {
	ch, reqs, err := sc.OpenChannel("forwarded-tcpip", ssh.Marshal(&forwardedPayload{"localhost", port, "127.0.0.1", 50000}))
	if err != nil {
		return nil, err
	}
	go ssh.DiscardRequests(reqs)
	return ch, nil
}

// open simulates a connection arriving at the relay's localhost:<port>.
func (r *fakeRelay) open(port uint32) (ssh.Channel, error) {
	r.mu.Lock()
	sc := r.conn
	if c := r.byPort[port]; c != nil {
		sc = c
	}
	r.mu.Unlock()
	ch, reqs, err := sc.OpenChannel("forwarded-tcpip", ssh.Marshal(&forwardedPayload{"localhost", port, "127.0.0.1", 50000}))
	if err != nil {
		return nil, err
	}
	go ssh.DiscardRequests(reqs)
	return ch, nil
}

func setup(t *testing.T, allowed ...uint32) (*fakeRelay, *config.Config, ssh.Signer) {
	_, ck, _ := ed25519.GenerateKey(rand.Reader)
	client, _ := ssh.NewSignerFromKey(ck)
	r := newFakeRelay(t, client.PublicKey(), allowed...)
	host, port, _ := net.SplitHostPort(r.ln.Addr().String())
	var p int
	for _, c := range port {
		p = p*10 + int(c-'0')
	}
	cfg := &config.Config{ID: "t", Relay: config.Relay{Host: host, Port: p, User: "tunnel",
		HostKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(r.hostKey.PublicKey())))},
		Ports: config.Ports{SSH: 2223, Web: 7682, VNC: 5902}}
	return r, cfg, client
}

func TestForwardsRouteToSSHVNCAndWeb(t *testing.T) {
	// "SSH" and "VNC" on this Mac: banner servers.
	banner := func(text string) string {
		ln, _ := net.Listen("tcp", "127.0.0.1:0")
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				c.Write([]byte(text))
				c.Close()
			}
		}()
		return ln.Addr().String()
	}
	LocalSSH, LocalVNC = banner("SSH-2.0-test\r\n"), banner("RFB 003.889\n")

	relay, cfg, signer := setup(t, 2223, 7682, 5902)
	web := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("web:" + r.URL.Path)) })
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	states := make(chan State, 10)
	go Run(ctx, cfg, signer, web, func(s State) { states <- s })

	select {
	case <-relay.ready:
	case <-time.After(5 * time.Second):
		t.Fatal("forwards were not requested")
	}
	if s := <-states; !s.Connected {
		t.Fatalf("state %+v", s)
	}
	for _, f := range relay.forwards {
		if f.Addr != "localhost" {
			t.Fatalf("asked for %q, the relay allows only localhost", f.Addr)
		}
	}
	for port, want := range map[uint32]string{2223: "SSH-2.0-test", 5902: "RFB 003.889"} {
		ch, err := relay.open(port)
		if err != nil {
			t.Fatal(err)
		}
		line, _ := bufio.NewReader(ch).ReadString('\n')
		if !strings.HasPrefix(line, want) {
			t.Fatalf("port %d: %q", port, line)
		}
		ch.Close()
	}
	ch, err := relay.open(7682)
	if err != nil {
		t.Fatal(err)
	}
	ch.Write([]byte("GET /mini/status HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"))
	body, _ := io.ReadAll(ch)
	if !strings.Contains(string(body), "web:/mini/status") {
		t.Fatalf("web: %q", body)
	}
	if _, err := relay.open(9999); err == nil {
		t.Fatal("a port that isn't ours must be rejected")
	}
}

func TestRefusedPortReconnects(t *testing.T) {
	relay, cfg, signer := setup(t, 2223, 5902) // 7682 still held elsewhere
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	states := make(chan State, 10)
	go Run(ctx, cfg, signer, http.NotFoundHandler(), func(s State) { states <- s })
	select {
	case s := <-states:
		if s.Connected || !strings.Contains(s.Error, "refused port 7682") {
			t.Fatalf("%+v", s)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no state")
	}
	relay.mu.Lock()
	relay.allowed[7682] = true // the old connection let go
	relay.mu.Unlock()
	select {
	case s := <-states:
		if !s.Connected {
			t.Fatalf("%+v", s)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("did not reconnect after backoff")
	}
}

func TestWrongHostKeyIsRefused(t *testing.T) {
	_, cfg, signer := setup(t, 2223, 7682, 5902)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	os, _ := ssh.NewSignerFromKey(other)
	cfg.Relay.HostKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(os.PublicKey())))
	err := session(context.Background(), cfg, signer, http.NotFoundHandler(), func() { t.Fatal("connected to an impostor") })
	if err == nil || !strings.Contains(err.Error(), "host key") {
		t.Fatalf("err %v", err)
	}
}

func TestRemovedMacIsToldSo(t *testing.T) {
	_, cfg, _ := setup(t, 2223, 7682, 5902)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	stranger, _ := ssh.NewSignerFromKey(other) // a key the relay doesn't accept
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	states := make(chan State, 4)
	go Run(ctx, cfg, stranger, http.NotFoundHandler(), func(s State) { states <- s })
	select {
	case s := <-states:
		if s.Connected || !strings.Contains(s.Error, "removed from the fleet") {
			t.Fatalf("%+v", s)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no state")
	}
}

func TestContainerModeForwardsVMAndAgentsAPI(t *testing.T) {
	// The agents API, as the relay publishes it on its localhost:7700.
	api, _ := net.Listen("tcp", "127.0.0.1:0")
	defer api.Close()
	go func() {
		for {
			c, err := api.Accept()
			if err != nil {
				return
			}
			line, _ := bufio.NewReader(c).ReadString('\n')
			c.Write([]byte("api heard " + line))
			c.Close()
		}
	}()
	vm, _ := net.Listen("tcp", "127.0.0.1:0") // the VM's sshd
	defer vm.Close()
	go func() {
		for {
			c, err := vm.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("SSH-2.0-vm\r\n"))
			c.Close()
		}
	}()
	DialVMSSH = dialTCP(vm.Addr().String())
	defer func() { DialVMSSH = func() (net.Conn, error) { return nil, errors.New("no VM") } }()
	probe, _ := net.Listen("tcp", "127.0.0.1:0")
	APIListen = probe.Addr().String()
	probe.Close()

	relay, cfg, signer := setup(t, 7682, 3223) // a container-only Mac may listen on web and vmssh only
	relay.want = 2
	relay.apiAddr = api.Addr().String()
	cfg.Mode, cfg.Ports = config.ModeContainer, config.Ports{Web: 7682, VMSSH: 3223}
	cfg.Compute = &config.Compute{AgentsPubkey: "x", APIPort: 7700}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	states := make(chan State, 10)
	go Run(ctx, cfg, signer, http.NotFoundHandler(), func(s State) { states <- s })
	select {
	case <-relay.ready:
	case <-time.After(5 * time.Second):
		t.Fatal("forwards were not requested")
	}
	if s := <-states; !s.Connected {
		t.Fatalf("state %+v", s)
	}
	relay.mu.Lock()
	ports := []uint32{}
	for _, f := range relay.forwards {
		ports = append(ports, f.Port)
	}
	relay.mu.Unlock()
	if fmt.Sprint(ports) != "[7682 3223]" {
		t.Fatalf("forwards %v, want web and vmssh only", ports)
	}

	ch, err := relay.open(3223)
	if err != nil {
		t.Fatal(err)
	}
	if line, _ := bufio.NewReader(ch).ReadString('\n'); !strings.HasPrefix(line, "SSH-2.0-vm") {
		t.Fatalf("vmssh led to %q", line)
	}

	c, err := net.Dial("tcp", APIListen)
	if err != nil {
		t.Fatal(err)
	}
	c.Write([]byte("GET /v1/instance/heartbeat\n"))
	got, _ := io.ReadAll(c)
	if string(got) != "api heard GET /v1/instance/heartbeat\n" {
		t.Fatalf("API forward: %q", got)
	}
	relay.mu.Lock()
	defer relay.mu.Unlock()
	if fmt.Sprint(relay.opened) != "[direct-tcpip localhost:7700]" {
		t.Fatalf("channels the Mac opened: %v", relay.opened)
	}
}

func TestNativeMacHasNoVMPort(t *testing.T) {
	relay, cfg, signer := setup(t, 2223, 7682, 5902)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go Run(ctx, cfg, signer, http.NotFoundHandler(), func(State) {})
	<-relay.ready
	if _, err := relay.open(3223); err == nil {
		t.Fatal("a native Mac has no VM port")
	}
	if _, err := net.Dial("tcp", APIListen); err == nil {
		t.Fatal("a native Mac must not listen for the agents API")
	}
}

// Lima's forwarder takes a half-close and never closes its own side. splice must not wait for it
// for good, or every finished docker call leaves a connection open on the Mac and in Lima.
func TestSpliceClosesAPeerThatIgnoresHalfClose(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	sawEOF := make(chan struct{})
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		io.Copy(io.Discard, c) // the half-close arrives, and like Lima this side never closes
		close(sawEOF)
		time.Sleep(5 * time.Second)
	}()
	vm, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	relaySide, far := net.Pipe()
	returned := make(chan struct{})
	go func() { spliceWithin(relaySide, vm, 100*time.Millisecond); close(returned) }()
	far.Close() // the relay's end of the channel finishes
	select {
	case <-sawEOF:
	case <-time.After(2 * time.Second):
		t.Fatal("the VM side never got the half-close")
	}
	select {
	case <-returned:
	case <-time.After(2 * time.Second):
		t.Fatal("splice still waits on a peer that never closes")
	}
	if _, err := vm.Write([]byte("x")); err == nil {
		t.Fatal("the connection to the VM is still open after splice returned")
	}
}
