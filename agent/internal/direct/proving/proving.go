//go:build darwin

// Package proving sets up a company, a Mac and a relay on this one machine, for the prototype's tests and its
// fleet-proto command. The relay and the tunnel to it are Fleet's real ones. It never contacts anything else.
package proving

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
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

// Ports are the Mac's routes in the relay. They aren't listened on.
// The Mac offers no screen sharing port: a screen would go inside the sessions, as terminals do.
var Ports = config.Ports{SSH: 2223, Web: 7682}

// RawPort is where Options.Raw is.
const RawPort = 5902

// NewKey makes a key that is kept only in memory.
func NewKey() ssh.Signer {
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	s, err := ssh.NewSignerFromSigner(k)
	if err != nil {
		panic(err)
	}
	return s
}

// World is one company with two admins, one Mac and one person's device, and the relay between them.
type World struct {
	Admins          [2]ssh.Signer
	Mac, Device     ssh.Signer
	OnAdmin         *permit.Trust // what the admins' devices know
	OnMac, OnDevice *permit.Trust // what each side knows, learned from an admin and never from the relay
	Server          *direct.Server
	Studio          *Mac        // its place in the relay
	Relay           *ssh.Client // the device, signed in to the relay
	Service         *Service
	relayKey        ssh.Signer
	at              *net.TCPAddr // the relay

	mu      sync.Mutex
	carried []byte
	meddle  func(toMac bool) Meddler
	mail    func(what string, b []byte) []byte
	viewers []ssh.PublicKey // devices on other machines
	viewing int             // their connections
	stop    []func()
}

// Options are what Start can do differently. All of them can be left out.
type Options struct {
	Logf   func(string, ...any)
	NewKey func() (ssh.Signer, error) // for the admins and the device; in memory if nil
	Change func(*World)               // alters the Mac's end before it starts
	Listen string                     // where the relay listens; this machine only if ""
	Raw    string                     // also offers this address the way screens go today, to compare with
}

// Start sets everything up. The Mac and the person's device both join by invitation.
func Start(o Options) (w *World, err error) {
	if o.NewKey == nil {
		o.NewKey = func() (ssh.Signer, error) { return NewKey(), nil }
	}
	logf := o.Logf
	w = &World{Mac: NewKey(), relayKey: NewKey(), Service: &Service{}}
	for _, k := range []*ssh.Signer{&w.Admins[0], &w.Admins[1], &w.Device} {
		if *k, err = o.NewKey(); err != nil {
			return w, err
		}
	}
	defer func() {
		if err != nil {
			w.Close()
		}
	}()
	first, id, err := permit.NewCompany(w.Admins[:])
	if err != nil {
		return w, err
	}
	w.Service.news.Lists = [][]byte{first}
	admin, err := permit.Found(first, id)
	if err != nil {
		return w, err
	}
	w.OnAdmin = admin
	var cert *ssh.Certificate
	if w.OnMac, cert, err = w.Join(permit.JoinMac, w.Mac, "Studio"); err != nil {
		return w, err
	}
	if w.OnDevice, _, err = w.Join(permit.JoinDevice, w.Device, "Ada's laptop"); err != nil {
		return w, err
	}
	w.Server = &direct.Server{Key: w.Mac, Trust: w.OnMac, Logf: logf}
	if err = w.Server.UseCertificate(cert); err != nil {
		return w, err
	}
	if o.Change != nil {
		o.Change(w)
	}

	inner, err := w.listen()
	if err != nil {
		return w, err
	}
	go w.Server.Serve(inner)
	tap, err := w.listen()
	if err != nil {
		return w, err
	}
	go w.tap(tap, inner.Addr().String())
	tunnel.LocalSSH = tap.Addr().String() // what the relay's streams lead to on the Mac: the server above

	gwL, err := w.listenAt(o.Listen)
	if err != nil {
		return w, err
	}
	isKey := func(k ssh.PublicKey, s ssh.Signer) bool { return slices.Equal(k.Marshal(), s.PublicKey().Marshal()) }
	gw := &sshgw.Gateway{HostKey: w.relayKey, Logf: logf, Authorize: func(user string, key ssh.PublicKey) (*sshgw.Grant, error) {
		if user == "admin" && (isKey(key, w.Device) || w.views(key)) {
			return &sshgw.Grant{Who: "device", Open: w.Service.ports()}, nil
		}
		for _, m := range w.Service.all() {
			if user == "tunnel" && isKey(key, m.tunKey) {
				return &sshgw.Grant{Who: m.Name, Listen: sshgw.PortSet(m.ports.SSH, m.ports.Web, m.ports.VNC)}, nil
			}
		}
		return nil, errors.New("not known here")
	}}
	w.Service.gw, w.at = gw, gwL.Addr().(*net.TCPAddr)
	go gw.Serve(gwL)
	w.stop = append(w.stop, gw.Close)
	delivering, stop := context.WithCancel(context.Background())
	w.stop = append(w.stop, stop)
	go w.Service.deliver(delivering)

	ports := Ports
	if o.Raw != "" {
		tunnel.LocalVNC, ports.VNC = o.Raw, RawPort
	}
	w.Studio = w.plug("Studio", w.Server, ports)
	if err = w.Studio.Online(); err != nil {
		return w, err
	}
	w.Relay, err = ssh.Dial("tcp", w.at.String(), &ssh.ClientConfig{User: "admin", Auth: []ssh.AuthMethod{ssh.PublicKeys(w.Device)},
		HostKeyCallback: ssh.FixedHostKey(w.relayKey.PublicKey()), Timeout: 10 * time.Second})
	if err != nil {
		return w, fmt.Errorf("the relay: %w", err)
	}
	return w, nil
}

// Join takes a new Mac or device through a whole invitation from the first admin.
func (w *World) Join(what permit.Joiner, key ssh.Signer, name string) (*permit.Trust, *ssh.Certificate, error) {
	now := time.Now()
	inv, err := w.OnAdmin.Invite(what, now)
	if err != nil {
		return nil, nil, err
	}
	j, err := permit.Answer(inv.Code(), key, name)
	if err != nil {
		return nil, nil, err
	}
	req, err := j.Request()
	if err != nil {
		return nil, nil, err
	}
	who, err := inv.Receive(w.post("request", req), now)
	if err != nil {
		return nil, nil, err
	}
	if who.Compare != j.Compare() {
		return nil, nil, errors.New("the codes are different")
	}
	ok, err := inv.Approve(w.OnAdmin, w.Admins[0], j.Compare(), now)
	if err != nil {
		return nil, nil, err
	}
	lists := [][]byte{}
	for _, l := range w.Service.News().Lists {
		lists = append(lists, w.post("list", l))
	}
	return j.Finish(w.post("approval", ok), lists, now)
}

func (w *World) listen() (net.Listener, error) { return w.listenAt("") }

func (w *World) listenAt(host string) (net.Listener, error) {
	if host == "" {
		host = "127.0.0.1"
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err == nil {
		w.stop = append(w.stop, func() { ln.Close() })
	}
	return ln, err
}

// Meddler is what a hostile relay does to one direction of one stream. It gets each piece as it comes, and what it gives
// back is sent on in its place. It cuts the stream by giving back false.
type Meddler func(piece []byte) ([]byte, bool)

// Meddle has the relay treat each stream from now on as f says. A nil Meddler leaves that direction alone.
func (w *World) Meddle(f func(toMac bool) Meddler) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.meddle = f
}

// MeddleWithJoining has the relay replace what it carries while someone joins: "request", "approval" or "list".
func (w *World) MeddleWithJoining(f func(what string, b []byte) []byte) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.mail = f
}

func (w *World) post(what string, b []byte) []byte {
	w.mu.Lock()
	f := w.mail
	w.mu.Unlock()
	if f == nil {
		return b
	}
	return f(what, slices.Clone(b))
}

// RelayKey is the relay's own key, which a hostile one can use as it likes.
func (w *World) RelayKey() ssh.Signer { return w.relayKey }

// tap passes streams on to addr and keeps a copy of both directions: all that the relay ever has of them.
func (w *World) tap(ln net.Listener, addr string) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			to, err := net.Dial("tcp", addr)
			if err != nil {
				return
			}
			defer to.Close()
			w.mu.Lock()
			f := w.meddle
			w.mu.Unlock()
			var in, out Meddler
			if f != nil {
				in, out = f(true), f(false)
			}
			go func() { w.copy(to, c, in); to.Close(); c.Close() }()
			w.copy(c, to, out)
		}()
	}
}

func (w *World) copy(to, from net.Conn, meddle Meddler) {
	buf := make([]byte, 32<<10)
	for {
		n, err := from.Read(buf)
		w.mu.Lock()
		w.carried = append(w.carried, buf[:n]...)
		w.mu.Unlock()
		piece, more := buf[:n], true
		if meddle != nil && n > 0 {
			piece, more = meddle(slices.Clone(piece))
		}
		if _, werr := to.Write(piece); err != nil || werr != nil || !more {
			return
		}
	}
}

// Carried is everything the relay has carried between the device and the Mac so far.
func (w *World) Carried() []byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.Clone(w.carried)
}

// Grant has the first admin permit the device to use the Mac for a day.
func (w *World) Grant(uses ...permit.Use) (*ssh.Certificate, error) {
	return permit.Grant(w.Admins[0], w.Device.PublicKey(), w.Mac.PublicKey(), "ada", uses, time.Now(), time.Now().Add(24*time.Hour))
}

// Connect goes from the device to the Mac, through the relay.
func (w *World) Connect(permission *ssh.Certificate) (*ssh.Client, error) {
	nc, err := direct.Through(w.Relay, Ports.SSH)
	if err != nil {
		return nil, err
	}
	return direct.Connect(nc, w.OnDevice, permit.MacName(w.Mac.PublicKey()), w.Device, permission)
}

func (w *World) Close() {
	if w.Relay != nil {
		w.Relay.Close()
	}
	for _, f := range slices.Backward(w.stop) {
		f()
	}
}
