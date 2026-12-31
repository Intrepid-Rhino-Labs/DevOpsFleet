// Package tunnel keeps a reverse SSH tunnel to the fleet relay (what autossh did): the relay's
// localhost ports for this Mac lead to its SSH server, its Screen Sharing, and the agent's own
// web handler (terminals, status, display).
package tunnel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/config"
	"golang.org/x/crypto/ssh"
)

const (
	keepaliveEvery = 30 * time.Second
	keepaliveMiss  = 3
	backoffMin     = time.Second
	backoffMax     = 30 * time.Second
)

// Local services the relay's ports lead to; tests point these elsewhere.
var (
	LocalSSH = "127.0.0.1:22"
	LocalVNC = "127.0.0.1:5900"
	// DialVMSSH connects to the compute VM's SSH server, or fails while the VM isn't running.
	DialVMSSH = func() (net.Conn, error) { return nil, errors.New("no VM") }
	// APIListen is where the VM's containers reach the agents API: each connection is carried
	// over this Mac's tunnel to the relay's API port. Lima's host.lima.internal leads here.
	APIListen = "127.0.0.1:17700"
)

// State is reported on every change, for the menu bar app.
type State struct {
	Connected bool      `json:"connected"`
	Since     time.Time `json:"since"`
	Error     string    `json:"error,omitempty"`
}

// Run keeps the tunnel up until ctx ends, reconnecting with backoff.
func Run(ctx context.Context, cfg *config.Config, signer ssh.Signer, web http.Handler, report func(State)) {
	backoff := backoffMin
	for ctx.Err() == nil {
		started := time.Now()
		err := session(ctx, cfg, signer, web, func() {
			backoff = backoffMin
			report(State{Connected: true, Since: time.Now()})
		})
		if ctx.Err() != nil {
			return
		}
		msg := describe(err)
		log.Printf("tunnel: %s; retrying in %s", msg, backoff)
		report(State{Connected: false, Since: time.Now(), Error: msg})
		if time.Since(started) > backoffMax {
			backoff = backoffMin // a long session: retry quickly
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, backoffMax)
	}
}

// describe turns a session error into what the menu bar should say.
func describe(err error) string {
	switch {
	case err == nil:
		return "disconnected"
	case strings.Contains(err.Error(), "unable to authenticate"):
		return "The relay no longer accepts this Mac's key: it was probably removed from the fleet. Leave and join again."
	case strings.Contains(err.Error(), "host key mismatch"):
		return "The relay's identity changed (host key mismatch); not connecting. Ask the fleet admin."
	default:
		return err.Error()
	}
}

type forwardRequest struct {
	Addr string
	Port uint32
}

type forwardedPayload struct {
	Addr       string
	Port       uint32
	OriginAddr string
	OriginPort uint32
}

func dialConfig(cfg *config.Config, signer ssh.Signer) (*ssh.ClientConfig, error) {
	hostKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(cfg.Relay.HostKey))
	if err != nil {
		return nil, fmt.Errorf("relay host key: %w", err)
	}
	return &ssh.ClientConfig{
		User:              cfg.Relay.User,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback:   ssh.FixedHostKey(hostKey),
		HostKeyAlgorithms: []string{hostKey.Type()},
		Timeout:           15 * time.Second,
	}, nil
}

// session runs one connection: request the three forwards, then serve connections until it drops.
func session(ctx context.Context, cfg *config.Config, signer ssh.Signer, web http.Handler, up func()) error {
	cc, err := dialConfig(cfg, signer)
	if err != nil {
		return err
	}
	addr := net.JoinHostPort(cfg.Relay.Host, strconv.Itoa(cfg.Relay.Port))
	d := net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	conn, chans, reqs, err := ssh.NewClientConn(raw, addr, cc)
	if err != nil {
		raw.Close()
		return err
	}
	client := ssh.NewClient(conn, nil, reqs) // chans handled below, not by the client
	defer client.Close()

	// Ask for "localhost:<port>", as OpenSSH's own -R does: the relay allows exactly that.
	for _, p := range []int{cfg.Ports.SSH, cfg.Ports.Web, cfg.Ports.VNC, cfg.Ports.VMSSH} {
		if p == 0 {
			continue // not in this mode
		}
		ok, _, err := client.SendRequest("tcpip-forward", true, ssh.Marshal(&forwardRequest{"localhost", uint32(p)}))
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("relay refused port %d (still held by an old connection, or not this Mac's)", p)
		}
	}
	if cfg.HasVM() {
		ln, err := net.Listen("tcp", APIListen)
		if err != nil {
			return fmt.Errorf("agents API listener: %w", err)
		}
		defer ln.Close()
		go forwardAPI(ln, client, cfg.Compute.APIPort)
	}
	up()

	webL := newChanListener()
	srv := &http.Server{Handler: web, ReadHeaderTimeout: 15 * time.Second}
	go srv.Serve(webL)
	defer srv.Close()

	stop := make(chan struct{})
	defer close(stop)
	go func() {
		misses := 0
		t := time.NewTicker(keepaliveEvery)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ctx.Done():
				client.Close()
				return
			case <-t.C:
				if _, _, err := client.SendRequest("keepalive@openssh.com", true, nil); err != nil {
					if misses++; misses >= keepaliveMiss {
						client.Close()
						return
					}
				} else {
					misses = 0
				}
			}
		}
	}()

	room := newRoom()
	for nc := range chans {
		if nc.ChannelType() != "forwarded-tcpip" {
			nc.Reject(ssh.UnknownChannelType, "unexpected channel")
			continue
		}
		var p forwardedPayload
		if err := ssh.Unmarshal(nc.ExtraData(), &p); err != nil {
			nc.Reject(ssh.ConnectionFailed, "bad payload")
			continue
		}
		switch port := int(p.Port); {
		case port == 0:
			nc.Reject(ssh.Prohibited, "unknown port")
		case port == cfg.Ports.SSH:
			go room.pipe(nc, dialTCP(LocalSSH))
		case port == cfg.Ports.VNC:
			go room.pipe(nc, dialTCP(LocalVNC))
		case port == cfg.Ports.VMSSH:
			go room.pipe(nc, DialVMSSH)
		case port == cfg.Ports.Web:
			if !room.enter(nc) {
				continue
			}
			ch, gone, err := accept(nc)
			if err != nil {
				room.leave()
				continue
			}
			webL.push(bridge(ch, gone, room.leave))
		default:
			nc.Reject(ssh.Prohibited, "unknown port")
		}
	}
	return errors.New("connection closed")
}

// forwardAPI carries each connection on ln to the relay's localhost:<port> (the agents API, which
// the agents server publishes there) as a direct-tcpip channel on this Mac's tunnel.
func forwardAPI(ln net.Listener, client *ssh.Client, port int) {
	target := ssh.Marshal(&forwardedPayload{"localhost", uint32(port), "0.0.0.0", 0})
	for {
		local, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer local.Close()
			remote, reqs, err := client.OpenChannel("direct-tcpip", target)
			if err != nil {
				log.Printf("agents API forward: %v", err)
				return
			}
			gone := attend(remote, reqs)
			splice(local, remote)
			discard(remote, gone)
		}()
	}
}

// halfCloseGrace is how long splice waits, after one direction ends, for the other to end too.
// Lima's SSH port forwarder never passes a half-close on to the VM, so the VM's sshd never
// answers it: without a limit each finished connection stays open for good, and Lima's
// forwarder stops taking new ones once enough are stuck.
const halfCloseGrace = 5 * time.Second

// splice copies both ways. When either direction ends it half-closes the other side, waits up
// to halfCloseGrace for the rest, then closes both.
func splice(a, b io.ReadWriteCloser) { spliceWithin(a, b, halfCloseGrace) }

func spliceWithin(a, b io.ReadWriteCloser, grace time.Duration) {
	done := make(chan struct{}, 2)
	cp := func(dst, src io.ReadWriteCloser) {
		io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		}
		done <- struct{}{}
	}
	go cp(a, b)
	go cp(b, a)
	<-done
	select {
	case <-done:
	case <-time.After(grace):
	}
	a.Close()
	b.Close()
}

func dialTCP(addr string) func() (net.Conn, error) {
	return func() (net.Conn, error) { return net.DialTimeout("tcp", addr, 5*time.Second) }
}

// maxStreams is how many streams one connection to the relay carries at once. A stream counts until the relay has closed
// it too, since until then it takes some memory.
var maxStreams = 500

// room counts the streams of one connection.
type room chan struct{}

func newRoom() room { return make(room, maxStreams) }

// enter takes a place for nc, or turns it away. leave gives the place back.
func (r room) enter(nc ssh.NewChannel) bool {
	select {
	case r <- struct{}{}:
		return true
	default:
		nc.Reject(ssh.ResourceShortage, "too many streams are open")
		return false
	}
}

func (r room) leave() { <-r }

// accept takes a stream on. gone is closed once the relay has closed it, or the connection has ended.
func accept(nc ssh.NewChannel) (ch ssh.Channel, gone <-chan struct{}, err error) {
	ch, reqs, err := nc.Accept()
	if err != nil {
		return nil, nil, err
	}
	return ch, attend(ch, reqs), nil
}

func attend(ch ssh.Channel, reqs <-chan *ssh.Request) (gone <-chan struct{}) {
	over := make(chan struct{})
	go func() { ssh.DiscardRequests(reqs); close(over) }()
	go discard(ch.Stderr(), over) // no forward uses it, but what is sent on it is kept until it's read
	return over
}

// discard throws away what still comes on a stream until gone. Closing a stream only asks the relay to close it: until
// it does, up to 2 MB that it sent stays in memory unless it's read.
func discard(r io.Reader, gone <-chan struct{}) {
	for {
		io.Copy(io.Discard, r)
		select {
		case <-gone:
			return
		case <-time.After(time.Second): // it said that it had no more, but it can send more all the same
		}
	}
}

func (r room) pipe(nc ssh.NewChannel, dial func() (net.Conn, error)) {
	if !r.enter(nc) {
		return
	}
	defer r.leave()
	local, err := dial()
	if err != nil {
		nc.Reject(ssh.ConnectionFailed, err.Error())
		return
	}
	ch, gone, err := accept(nc)
	if err != nil {
		local.Close()
		return
	}
	splice(ch, local)
	discard(ch, gone)
}

// chanListener hands SSH channels to an http.Server as connections.
type chanListener struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newChanListener() *chanListener {
	return &chanListener{conns: make(chan net.Conn), closed: make(chan struct{})}
}

func (l *chanListener) push(c net.Conn) {
	select {
	case l.conns <- c:
	case <-l.closed:
		c.Close()
	}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error   { l.once.Do(func() { close(l.closed) }); return nil }
func (l *chanListener) Addr() net.Addr { return tunnelAddr{} }

type tunnelAddr struct{}

func (tunnelAddr) Network() string { return "ssh" }
func (tunnelAddr) String() string  { return "relay" }

// bridge hands an SSH channel to the HTTP server through net.Pipe, which supports the read
// deadlines net/http relies on (it ends its background read with a past deadline after each
// response; without deadlines that read, and the connection, would hang). leave is called when the stream is gone.
func bridge(ch ssh.Channel, gone <-chan struct{}, leave func()) net.Conn {
	server, ours := net.Pipe()
	go func() { // browser -> server
		defer leave()
		io.Copy(ours, ch)
		ours.Close()
		discard(ch, gone)
	}()
	go func() { io.Copy(ch, ours); ch.Close() }() // server -> browser
	return server
}
