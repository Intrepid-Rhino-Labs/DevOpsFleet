//go:build darwin

// Package proving sets up a company, a Mac and a relay on this one machine, for the prototype's tests and its
// fleet-proto command. The relay and the tunnel to it are Fleet's real ones. It never contacts anything else.
package proving

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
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

// World is one company with an owner and two admins, one Mac and one person's device, and the relay between them.
type World struct {
	Owner           ssh.Signer
	App             *permit.Owner // the owner's
	Paper           string        // the recovery key
	Admins          [2]ssh.Signer
	Mac, Device     ssh.Signer
	OnAdmin         *permit.Trust // what the admins' devices know
	OnMac, OnDevice *permit.Trust // what each side knows. All of it comes through the service
	Server          *direct.Server
	Studio          *Mac        // its place in the relay
	Relay           *ssh.Client // the device, signed in to the relay
	Service         *Service
	relayKey        ssh.Signer
	at              *net.TCPAddr // the relay

	mu      sync.Mutex
	carried []byte
	meddle  func(toMac bool) Meddler
	mail    func(b []byte) []byte
	viewers []ssh.PublicKey // devices on other machines
	viewing int             // their connections
	stop    []func()
}

// Options are what Start can do differently. All of them can be left out.
type Options struct {
	Logf   func(string, ...any)
	NewKey func() (ssh.Signer, error) // for the owner, the admins and the device; in memory if nil
	Change func(*World)               // alters the Mac's end before it starts
	Listen string                     // where the relay listens; this machine only if ""
	Raw    string                     // also offers this address the way screens go today, to compare with
}

// Start sets everything up. The admins, the Mac and the person's device all join by invitation.
func Start(o Options) (w *World, err error) {
	if o.NewKey == nil {
		o.NewKey = func() (ssh.Signer, error) { return NewKey(), nil }
	}
	logf := o.Logf
	w = &World{Mac: NewKey(), relayKey: NewKey(), Service: &Service{}}
	for _, k := range []*ssh.Signer{&w.Owner, &w.Admins[0], &w.Admins[1], &w.Device} {
		if *k, err = o.NewKey(); err != nil {
			return w, err
		}
	}
	defer func() {
		if err != nil {
			w.Close()
		}
	}()
	if err = w.found(); err != nil {
		return w, err
	}
	if w.OnMac, err = w.Join(permit.JoinMac, w.Mac, "Studio"); err != nil {
		return w, err
	}
	if w.OnDevice, err = w.Join(permit.JoinDevice, w.Device, "Ada's laptop"); err != nil {
		return w, err
	}
	for _, t := range []*permit.Trust{w.OnMac, w.OnDevice} {
		if err = t.Take(w.Service.News(), time.Now()); err != nil {
			return w, err
		}
	}
	w.Server = &direct.Server{Key: w.Mac, Trust: w.OnMac, Logf: logf}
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

// found starts the company: the owner prints the recovery key, and adds both admins.
func (w *World) found() error {
	dir, err := os.MkdirTemp("", "fleet-proving")
	if err != nil {
		return err
	}
	w.stop = append(w.stop, func() { os.RemoveAll(dir) })
	setup, err := permit.NewCompany()
	if err != nil {
		return err
	}
	w.Paper = setup.Paper
	var first []byte
	w.App, first, err = setup.Finish(w.Paper[strings.LastIndex(w.Paper, "-")+1:], w.Owner, NewKey().PublicKey(), filepath.Join(dir, "owner"), time.Now())
	if err != nil {
		return err
	}
	w.stop = append(w.stop, func() { w.App.Close() })
	w.Service.Publish(permit.News{Record: w.App.Record(), List: first})
	// The owner's own computer trusts the company without an invitation from anyone else.
	j, err := w.invite(nil, permit.JoinAdmin, w.Admins[0], "Ann")
	if err != nil {
		return err
	}
	if w.OnAdmin, err = j.Accept(permit.CompanyCode(w.App.Company()), time.Now()); err != nil {
		return err
	}
	if err = w.OnAdmin.Take(w.Service.News(), time.Now()); err != nil {
		return err
	}
	return w.Change(func(d *permit.Draft) error {
		return errors.Join(d.AddAdmin(w.Admins[0].PublicKey(), "Ann"), d.AddAdmin(w.Admins[1].PublicKey(), "Bob"))
	})
}

// Change has the owner change the list and publish it. The admins hear of it at once.
func (w *World) Change(f func(*permit.Draft) error) error {
	raw, err := w.App.Change(time.Now(), f)
	if err != nil {
		return err
	}
	n := permit.News{List: raw}
	w.Service.Publish(n)
	return w.OnAdmin.Take(n, time.Now())
}

// invite takes a newcomer through a whole invitation. With no trust to invite from, it's the owner's app that does.
func (w *World) invite(from *permit.Trust, what permit.Joiner, key ssh.Signer, name string) (*permit.Join, error) {
	now := time.Now()
	var inv *permit.Invite
	var err error
	if from == nil {
		inv, err = w.App.Invite(what, now)
	} else {
		inv, err = from.Invite(what, now)
	}
	if err != nil {
		return nil, err
	}
	j, err := permit.Answer(inv.Code(), key, name, now)
	if err != nil {
		return nil, err
	}
	req, err := j.Request()
	if err != nil {
		return nil, err
	}
	if _, err = inv.Receive(w.post(req), now); err != nil {
		return nil, err
	}
	who, err := inv.Approve(j.Compare(), now) // read at the newcomer itself
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(who.Key.Marshal(), key.PublicKey().Marshal()) {
		return nil, errors.New("someone else's key was approved")
	}
	return j, nil
}

// Join takes a new Mac or device through an invitation from the first admin. The owner approves a Mac at once.
func (w *World) Join(what permit.Joiner, key ssh.Signer, name string) (*permit.Trust, error) {
	j, err := w.invite(w.OnAdmin, what, key, name)
	if err != nil {
		return nil, err
	}
	if what == permit.JoinMac {
		raw, err := w.OnAdmin.SignNewMac(key.PublicKey(), name, w.Admins[0])
		if err != nil {
			return nil, err
		}
		if err := w.Change(func(d *permit.Draft) error { return d.ApproveMac(raw) }); err != nil {
			return nil, err
		}
	}
	return j.Accept(permit.CompanyCode(w.OnAdmin.Company()), time.Now()) // the code that the owner gave out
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

// MeddleWithJoining has the relay replace the answer that a newcomer sends.
func (w *World) MeddleWithJoining(f func(b []byte) []byte) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.mail = f
}

func (w *World) post(b []byte) []byte {
	w.mu.Lock()
	f := w.mail
	w.mu.Unlock()
	if f == nil {
		return b
	}
	return f(slices.Clone(b))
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
	return w.GrantBy(w.Admins[0], w.Device.PublicKey(), uses...)
}

// GrantBy has someone permit a device to use the Mac for a day.
func (w *World) GrantBy(by ssh.Signer, device ssh.PublicKey, uses ...permit.Use) (*ssh.Certificate, error) {
	return permit.Grant(by, w.OnAdmin.Company(), device, w.Mac.PublicKey(), "ada", uses, time.Now(), time.Now().Add(24*time.Hour))
}

// Connect goes from the device to the Mac, through the relay.
func (w *World) Connect(permission *ssh.Certificate) (*ssh.Client, error) {
	nc, err := direct.Through(w.Relay, Ports.SSH)
	if err != nil {
		return nil, err
	}
	mac, err := w.OnDevice.Choose("Studio")
	if err != nil {
		nc.Close()
		return nil, err
	}
	return direct.Connect(nc, w.OnDevice, mac, w.Device, permission)
}

func (w *World) Close() {
	if w.Relay != nil {
		w.Relay.Close()
	}
	for _, f := range slices.Backward(w.stop) {
		f()
	}
}
