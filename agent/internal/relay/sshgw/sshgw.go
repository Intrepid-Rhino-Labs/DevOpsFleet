// Package sshgw is the relay's own SSH server. It replaces sshd's restricted logins, the authorized_keys files
// fleet-helper wrote, and websockify.
//
// A relay port is a route, not a listener. A Mac's tunnel asks for tcpip-forward localhost:P, as OpenSSH's -R
// does, and the gateway records "P leads to this connection". Whoever needs P (the relay's web side, or another
// login's direct-tcpip) gets a forwarded-tcpip channel on that connection. Nothing listens on P, so nothing else
// on the host can reach a Mac, and taking access away closes connections at once instead of waiting for a
// session to end.
package sshgw

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"slices"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// Grant is what one login with one key may do: listen on (hold routes for) some ports, and open others.
type Grant struct {
	// Who names the holder, such as "machine:studio". A new connection with the same Who takes over the
	// routes of an older one: a Mac that reconnects after a network change doesn't wait for its old,
	// dead connection to time out.
	Who string
	// Person is whose login it is, for a person's own key.
	Person string
	Listen map[int]bool
	Open   map[int]bool
	// Tags names what a port is for now, such as the lease a slot port belongs to. A route held, or a
	// stream opened, under one tag ends at the next Recheck once the port's tag differs: the port has been
	// handed to something else, though the same login may still use it.
	Tags map[int]string
	// Exec, when set, answers an exec request on a session channel with the command's output and exit
	// status. ctx ends when the client closes the channel or the connection ends. Nothing else on a
	// session (a shell, a PTY, env, a subsystem) is served to any login.
	Exec func(ctx context.Context, command string) (out []byte, status int)
}

// Authorizer decides what user with key may do, or refuses with an error. It is asked again by Recheck.
type Authorizer func(user string, key ssh.PublicKey) (*Grant, error)

// Meta describes a stream to a port, for the dashboard's list of screens.
type Meta struct {
	Kind string // "web" (the browser, through the relay), "native" (an SSH login's own forward), …
	From string // the remote address it came from
	// Person, when set, is whose stream this is, and Use what they use the Mac for. Gateway.Allowed is asked about
	// them when the stream opens and at each Recheck.
	Person, Use string
}

// Stream is one open connection to a port through the gateway.
type Stream struct {
	ID    int       `json:"id"`
	Kind  string    `json:"kind"`
	From  string    `json:"from"`
	Since time.Time `json:"since"`
	// Person is whose it is, or "".
	Person string `json:"-"`
}

const (
	keepaliveEvery = 30 * time.Second
	keepaliveMiss  = 3
	// Dial gives up on a Mac that doesn't answer a channel open in this long.
	openTimeout = 10 * time.Second
	// maxStreams is how many streams one connection carries at once, to a Mac or from a login. A stream counts until
	// the other end has closed it too, since until then it takes some memory.
	maxStreams = 200
	// closeGrace is how long a closed stream may go on writing what it had begun to.
	closeGrace = 5 * time.Second
)

type Gateway struct {
	HostKey   ssh.Signer
	Authorize Authorizer
	// Allowed says whether a stream with a Person may be open to port. nil refuses them all.
	Allowed func(m Meta, port int) bool
	Logf    func(format string, args ...any)

	mu      sync.Mutex
	conns   map[*conn]bool
	routes  map[int]*conn
	tags    map[int]string  // the tag each route was taken under
	streams map[int]*stream // by id
	nextID  int
	origin  uint32 // the originator port of the last forwarded-tcpip channel
	closed  bool
	lns     []net.Listener

	most int // maxStreams, unless a test sets it
}

type conn struct {
	sc    *ssh.ServerConn
	user  string
	key   ssh.PublicKey
	from  string
	grant *Grant // guarded by Gateway.mu
	room  room
}

// room counts the streams of one connection.
type room chan struct{}

func (r room) enter() bool {
	select {
	case r <- struct{}{}:
		return true
	default:
		return false
	}
}

func (r room) leave() { <-r }

type stream struct {
	Stream
	port  int
	c     io.Closer
	meta  Meta
	owner *conn  // the login whose direct-tcpip this is, if any
	tag   string // its owner's tag for the port when it was opened
}

func (g *Gateway) logf(format string, args ...any) {
	if g.Logf != nil {
		g.Logf(format, args...)
	} else {
		log.Printf(format, args...)
	}
}

func (g *Gateway) init() {
	if g.conns == nil {
		g.conns, g.routes, g.streams, g.tags = map[*conn]bool{}, map[int]*conn{}, map[int]*stream{}, map[int]string{}
	}
}

// Serve accepts SSH connections on ln until it is closed.
func (g *Gateway) Serve(ln net.Listener) error {
	g.mu.Lock()
	g.init()
	if g.closed {
		g.mu.Unlock()
		return net.ErrClosed
	}
	g.lns = append(g.lns, ln)
	g.mu.Unlock()
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(md ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if _, err := g.Authorize(md.User(), key); err != nil {
				return nil, err
			}
			return &ssh.Permissions{Extensions: map[string]string{"key": string(key.Marshal())}}, nil
		},
		ServerVersion: "SSH-2.0-fleet-relay",
	}
	cfg.AddHostKey(g.HostKey)
	for {
		nc, err := ln.Accept()
		if err != nil {
			return err
		}
		go g.handshake(nc, cfg)
	}
}

func (g *Gateway) handshake(nc net.Conn, cfg *ssh.ServerConfig) {
	nc.SetDeadline(time.Now().Add(30 * time.Second))
	sc, chans, reqs, err := ssh.NewServerConn(nc, cfg)
	if err != nil {
		nc.Close()
		return
	}
	nc.SetDeadline(time.Time{})
	key, err := ssh.ParsePublicKey([]byte(sc.Permissions.Extensions["key"]))
	if err != nil {
		sc.Close()
		return
	}
	grant, err := g.Authorize(sc.User(), key)
	if err != nil {
		sc.Close()
		return
	}
	c := &conn{sc: sc, user: sc.User(), key: key, from: hostOf(nc.RemoteAddr()), grant: grant}
	g.mu.Lock()
	c.room = make(room, cmp.Or(g.most, maxStreams))
	if g.closed {
		g.mu.Unlock()
		sc.Close()
		return
	}
	g.conns[c] = true
	g.mu.Unlock()

	done := make(chan struct{})
	go g.keepalive(c, done)
	go g.channels(c, chans)
	g.requests(c, reqs) // returns when the connection ends
	close(done)
	sc.Close()
	g.forget(c)
}

func hostOf(a net.Addr) string {
	if h, _, err := net.SplitHostPort(a.String()); err == nil {
		return h
	}
	return a.String()
}

// forget drops a closed connection's routes and the streams it carried or opened.
func (g *Gateway) forget(c *conn) {
	g.mu.Lock()
	delete(g.conns, c)
	var ends []io.Closer
	for p, rc := range g.routes {
		if rc == c {
			delete(g.routes, p)
			for id, s := range g.streams {
				if s.port == p {
					ends = append(ends, s.c)
					delete(g.streams, id)
				}
			}
		}
	}
	for id, s := range g.streams {
		if s.owner == c {
			ends = append(ends, s.c)
			delete(g.streams, id)
		}
	}
	g.mu.Unlock()
	for _, e := range ends {
		e.Close()
	}
}

func (g *Gateway) keepalive(c *conn, done <-chan struct{}) {
	t := time.NewTicker(keepaliveEvery)
	defer t.Stop()
	misses := 0
	for {
		select {
		case <-done:
			return
		case <-t.C:
			answered := make(chan bool, 1)
			go func() {
				_, _, err := c.sc.SendRequest("keepalive@openssh.com", true, nil)
				answered <- err == nil
			}()
			select {
			case ok := <-answered:
				if ok {
					misses = 0
					continue
				}
			case <-time.After(keepaliveEvery):
			case <-done:
				return
			}
			if misses++; misses >= keepaliveMiss {
				c.sc.Close()
				return
			}
		}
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

type directPayload struct {
	Host       string
	Port       uint32
	OriginAddr string
	OriginPort uint32
}

func localhost(h string) bool { return h == "localhost" || h == "127.0.0.1" || h == "::1" }

func (g *Gateway) requests(c *conn, reqs <-chan *ssh.Request) {
	for r := range reqs {
		switch r.Type {
		case "tcpip-forward":
			var f forwardRequest
			ok := ssh.Unmarshal(r.Payload, &f) == nil && localhost(f.Addr) && g.listen(c, int(f.Port))
			r.Reply(ok, nil)
		case "cancel-tcpip-forward":
			var f forwardRequest
			if ssh.Unmarshal(r.Payload, &f) == nil {
				g.unlisten(c, int(f.Port))
			}
			r.Reply(true, nil)
		case "keepalive@openssh.com":
			r.Reply(true, nil)
		default:
			r.Reply(false, nil)
		}
	}
}

// listen gives c the route for port, if its grant allows. A route held by an older connection of the same
// holder moves to c, and that older connection is closed: it is a Mac's previous tunnel.
func (g *Gateway) listen(c *conn, port int) bool {
	g.mu.Lock()
	if !c.grant.Listen[port] || !g.conns[c] {
		g.mu.Unlock()
		return false
	}
	old := g.routes[port]
	if old != nil && old != c && old.grant.Who != c.grant.Who {
		g.mu.Unlock()
		return false // another holder's port
	}
	g.routes[port] = c
	g.tags[port] = c.grant.Tags[port]
	if old != nil && old != c {
		// All of the older connection's routes move now, not one by one as c asks for them: closing it would
		// otherwise leave its other ports free for a moment.
		for p, rc := range g.routes {
			if rc == old && c.grant.Listen[p] {
				g.routes[p] = c
				g.tags[p] = c.grant.Tags[p]
			}
		}
	}
	g.mu.Unlock()
	if old != nil && old != c {
		g.logf("sshgw: %s reconnected from %s; closing its older connection from %s", c.grant.Who, c.from, old.from)
		old.sc.Close()
	}
	return true
}

func (g *Gateway) unlisten(c *conn, port int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.routes[port] == c {
		delete(g.routes, port)
	}
}

func (g *Gateway) channels(c *conn, chans <-chan ssh.NewChannel) {
	for nc := range chans {
		if nc.ChannelType() == "session" {
			g.mu.Lock()
			exec := c.grant.Exec
			g.mu.Unlock()
			if exec != nil {
				if !c.room.enter() {
					nc.Reject(ssh.ResourceShortage, ErrFull.Error())
					continue
				}
				go func() { defer c.room.leave(); session(nc, exec) }()
				continue
			}
		}
		if nc.ChannelType() != "direct-tcpip" {
			// No shell, subsystem or agent forwarding for any login, and exec only where a grant answers it.
			nc.Reject(ssh.Prohibited, "this relay only forwards ports")
			continue
		}
		var d directPayload
		if err := ssh.Unmarshal(nc.ExtraData(), &d); err != nil || !localhost(d.Host) {
			nc.Reject(ssh.Prohibited, "only localhost ports")
			continue
		}
		port := int(d.Port)
		g.mu.Lock()
		allowed := c.grant.Open[port]
		g.mu.Unlock()
		if !allowed {
			nc.Reject(ssh.Prohibited, fmt.Sprintf("port %d is not open to this key", port))
			continue
		}
		if !c.room.enter() {
			nc.Reject(ssh.ResourceShortage, ErrFull.Error())
			continue
		}
		go func() { defer c.room.leave(); g.direct(c, nc, port) }()
	}
}

func (g *Gateway) direct(c *conn, nc ssh.NewChannel, port int) {
	g.mu.Lock()
	person := c.grant.Person
	g.mu.Unlock()
	remote, err := g.dialAs(port, Meta{Kind: "native", From: c.from}, c, person)
	if err != nil {
		nc.Reject(ssh.ConnectionFailed, err.Error())
		return
	}
	ch, reqs, err := nc.Accept()
	if err != nil {
		remote.Close()
		return
	}
	gone := attend(ch, reqs)
	splice(ch, remote)
	discard(ch, gone)
}

// attend looks after what a stream doesn't use. gone is closed once the other end has closed the stream, or its
// connection has ended.
func attend(ch ssh.Channel, reqs <-chan *ssh.Request) (gone <-chan struct{}) {
	over := make(chan struct{})
	go func() { ssh.DiscardRequests(reqs); close(over) }()
	go discard(ch.Stderr(), over) // no forward uses it, but what is sent on it is kept until it's read
	return over
}

// discard throws away what still comes on a stream until gone. Closing a stream only asks the other end to close it:
// until it does, up to 2 MB that it sent stays in memory unless it's read.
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

// ErrOffline is Dial's error when nobody holds the port's route.
var ErrOffline = errors.New("not connected")

// ErrFull is Dial's error when the connection has as many streams as it may.
var ErrFull = errors.New("too many streams are open")

// Dial opens a stream to port through the connection that holds its route.
func (g *Gateway) Dial(port int, m Meta) (net.Conn, error) { return g.dialAs(port, m, nil, m.Person) }

// ErrNotAllowed is Dial's error for a person who may not open the port.
var ErrNotAllowed = errors.New("not allowed")

func (g *Gateway) allowed(m Meta, port int) bool {
	return m.Person == "" || (g.Allowed != nil && g.Allowed(m, port))
}

func (g *Gateway) dialAs(port int, m Meta, owner *conn, person string) (net.Conn, error) {
	if !g.allowed(m, port) {
		return nil, ErrNotAllowed
	}
	g.mu.Lock()
	g.init()
	c := g.routes[port]
	// A real port number, 1-65535: Go's SSH client refuses a forwarded-tcpip channel from port 0.
	g.origin = g.origin%65535 + 1
	origin := g.origin
	g.mu.Unlock()
	if c == nil {
		return nil, ErrOffline
	}
	if !c.room.enter() {
		return nil, ErrFull
	}
	type opened struct {
		ch   ssh.Channel
		gone <-chan struct{}
		err  error
	}
	got := make(chan opened, 1)
	go func() {
		ch, reqs, err := c.sc.OpenChannel("forwarded-tcpip", ssh.Marshal(&forwardedPayload{
			Addr: "localhost", Port: uint32(port), OriginAddr: "127.0.0.1", OriginPort: origin}))
		if err != nil {
			c.room.leave()
			got <- opened{err: err}
			return
		}
		got <- opened{ch, attend(ch, reqs), nil}
	}()
	var ch ssh.Channel
	var gone <-chan struct{}
	select {
	case o := <-got:
		if o.err != nil {
			return nil, o.err
		}
		ch, gone = o.ch, o.gone
	case <-time.After(openTimeout):
		go func() {
			if o := <-got; o.ch != nil {
				o.ch.Close()
				discard(o.ch, o.gone)
				c.room.leave()
			}
		}()
		return nil, fmt.Errorf("port %d: no answer", port)
	}
	pc := pipeConn(ch, gone, c.room.leave)
	g.mu.Lock()
	g.nextID = g.nextID%65535 + 1
	for g.streams[g.nextID] != nil {
		g.nextID = g.nextID%65535 + 1
	}
	s := &stream{Stream: Stream{ID: g.nextID, Kind: m.Kind, From: m.From, Since: time.Now(), Person: person},
		port: port, c: pc, meta: m, owner: owner}
	open := true
	if owner != nil {
		s.tag, open = owner.grant.Tags[port], owner.grant.Open[port]
	}
	g.streams[s.ID] = s
	g.mu.Unlock()
	t := &tracked{Conn: pc, done: func() {
		g.mu.Lock()
		if g.streams[s.ID] == s {
			delete(g.streams, s.ID)
		}
		g.mu.Unlock()
	}}
	// Asked again now that a Recheck would find it: access may have ended while the Mac was answering.
	if !open || !g.allowed(m, port) {
		t.Close()
		return nil, ErrNotAllowed
	}
	return t, nil
}

type tracked struct {
	net.Conn
	once sync.Once
	done func()
}

func (t *tracked) Close() error {
	t.once.Do(t.done)
	return t.Conn.Close()
}

// pipeConn hands an SSH channel on as a net.Conn with working deadlines, which net/http and WebSocket code
// rely on, through net.Pipe. leave is called when the stream is gone.
func pipeConn(ch ssh.Channel, gone <-chan struct{}, leave func()) net.Conn {
	ours, theirs := net.Pipe()
	go func() {
		defer leave()
		io.Copy(ours, ch)
		ours.Close()
		discard(ch, gone)
	}()
	go func() { io.Copy(ch, ours); ch.CloseWrite(); ch.Close() }()
	return &piped{theirs, ch}
}

type piped struct {
	net.Conn
	ch ssh.Channel
}

// Close closes the stream even if a write is stuck, because the other end stopped reading.
func (p *piped) Close() error {
	time.AfterFunc(closeGrace, func() { p.ch.Close() }) // usually it's closed by then, and this does nothing
	return p.Conn.Close()
}

// Online says whether someone holds port's route.
func (g *Gateway) Online(port int) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.init()
	return g.routes[port] != nil
}

// Streams lists the open streams to port, oldest first.
func (g *Gateway) Streams(port int) []Stream {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.init()
	var out []Stream
	for _, s := range g.streams {
		if s.port == port {
			out = append(out, s.Stream)
		}
	}
	slices.SortFunc(out, func(a, b Stream) int { return a.Since.Compare(b.Since) })
	return out
}

// EndStream closes stream id to port. A stream from an SSH login's own forward (a native screen share) also
// closes that login's connection, so its client can't quietly open another.
func (g *Gateway) EndStream(port, id int) (ended, closedConn bool) {
	g.mu.Lock()
	g.init()
	s := g.streams[id]
	if s == nil || s.port != port {
		g.mu.Unlock()
		return false, false
	}
	delete(g.streams, id)
	g.mu.Unlock()
	s.c.Close()
	if s.owner != nil {
		s.owner.sc.Close()
		return true, true
	}
	return true, false
}

// Drop closes every connection of who. It returns how many it closed.
func (g *Gateway) Drop(who string) int {
	g.mu.Lock()
	var cs []*conn
	for c := range g.conns {
		if c.grant.Who == who {
			cs = append(cs, c)
		}
	}
	g.mu.Unlock()
	for _, c := range cs {
		c.sc.Close()
	}
	return len(cs)
}

// Recheck asks Authorize again for every connection. A key that is refused now, or a connection holding a
// route its grant no longer allows, is closed. Otherwise the new grant applies at once, and streams the
// connection opened to ports it may no longer open are closed. So are people's own streams that Allowed refuses now.
func (g *Gateway) Recheck() {
	g.mu.Lock()
	cs := slices.Collect(maps.Keys(g.conns))
	var people []*stream
	for _, s := range g.streams {
		if s.meta.Person != "" {
			people = append(people, s)
		}
	}
	g.mu.Unlock()
	for _, s := range people {
		if g.allowed(s.meta, s.port) {
			continue
		}
		g.mu.Lock()
		if g.streams[s.ID] == s {
			delete(g.streams, s.ID)
		}
		g.mu.Unlock()
		s.c.Close()
	}
	for _, c := range cs {
		grant, err := g.Authorize(c.user, c.key)
		g.mu.Lock()
		drop := err != nil || grant.Who != c.grant.Who
		if !drop {
			for p, rc := range g.routes {
				if rc == c && (!grant.Listen[p] || grant.Tags[p] != g.tags[p]) {
					drop = true
				}
			}
		}
		var ends []io.Closer
		if !drop {
			c.grant = grant
			for id, s := range g.streams {
				if s.owner == c && (!grant.Open[s.port] || grant.Tags[s.port] != s.tag) {
					ends = append(ends, s.c)
					delete(g.streams, id)
				}
			}
		}
		g.mu.Unlock()
		for _, e := range ends {
			e.Close()
		}
		if drop {
			g.logf("sshgw: %s@%s no longer has this access; closing", c.user, c.from)
			c.sc.Close()
		}
	}
}

// From is where each connected holder's newest connection comes from, by Who.
func (g *Gateway) From() map[string]string {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := map[string]string{}
	for c := range g.conns {
		out[c.grant.Who] = c.from
	}
	return out
}

// Connected lists who is connected, with the ports they hold.
func (g *Gateway) Connected() map[string][]int {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := map[string][]int{}
	for c := range g.conns {
		if _, ok := out[c.grant.Who]; !ok {
			out[c.grant.Who] = []int{}
		}
	}
	for p, c := range g.routes {
		out[c.grant.Who] = append(out[c.grant.Who], p)
	}
	for _, ps := range out {
		slices.Sort(ps)
	}
	return out
}

// Close stops the listeners and closes every connection.
func (g *Gateway) Close() {
	g.mu.Lock()
	g.init()
	g.closed = true
	lns := g.lns
	cs := slices.Collect(maps.Keys(g.conns))
	g.mu.Unlock()
	for _, ln := range lns {
		ln.Close()
	}
	for _, c := range cs {
		c.sc.Close()
	}
}

// splice copies both ways until either side ends, then closes both.
func splice(a, b io.ReadWriteCloser) {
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
	case <-time.After(5 * time.Second):
	}
	a.Close()
	b.Close()
}

// PortSet builds a Grant port set.
func PortSet(ports ...int) map[int]bool {
	m := map[int]bool{}
	for _, p := range ports {
		if p > 0 {
			m[p] = true
		}
	}
	return m
}

// String is for logs.
func (g *Grant) String() string {
	ls := slices.Sorted(maps.Keys(g.Listen))
	os := slices.Sorted(maps.Keys(g.Open))
	return g.Who + " listen=" + fmt.Sprint(ls) + " open=" + fmt.Sprint(os)
}

// session serves one exec on a session channel, and refuses every other request on it.
func session(nc ssh.NewChannel, exec func(context.Context, string) ([]byte, int)) {
	ch, reqs, err := nc.Accept()
	if err != nil {
		return
	}
	gone := make(chan struct{})
	defer close(gone)
	go discard(ch, gone) // no command reads what is sent to it
	go discard(ch.Stderr(), gone)
	defer func() { ch.Close(); ssh.DiscardRequests(reqs) }() // until the client has closed it too
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	started := false
	for {
		select {
		case <-done:
			return
		case req, ok := <-reqs:
			if !ok {
				return // the client closed the channel, or the connection ended: ctx ends with it
			}
			var cmd struct{ Command string }
			if req.Type != "exec" || started || ssh.Unmarshal(req.Payload, &cmd) != nil {
				req.Reply(false, nil)
				continue
			}
			started = true
			req.Reply(true, nil)
			go func() {
				defer close(done)
				out, status := exec(ctx, cmd.Command)
				ch.Write(out)
				ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(status)}))
			}()
		}
	}
}
