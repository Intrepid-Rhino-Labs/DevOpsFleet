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

// Ports are the Mac's routes in the relay. They aren't listened on.
var Ports = config.Ports{SSH: 2223, Web: 7682, VNC: 5902}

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
	Admins           [2]ssh.Signer
	Mac, Device      ssh.Signer
	OnMac, OnDevice  *permit.Trust // what each side knows, learned from an admin and never from the relay
	Server           *direct.Server
	Relay            *ssh.Client // the device, signed in to the relay
	relayKey, tunKey ssh.Signer

	mu      sync.Mutex
	carried []byte
	stop    []func()
}

// Start sets everything up. change, if not nil, can alter the Mac's end before it starts.
func Start(logf func(string, ...any), change func(*World)) (w *World, err error) {
	w = &World{Admins: [2]ssh.Signer{NewKey(), NewKey()}, Mac: NewKey(), Device: NewKey(), relayKey: NewKey(), tunKey: NewKey()}
	defer func() {
		if err != nil {
			w.Close()
		}
	}()
	first, id, err := permit.NewCompany(w.Admins[:])
	if err != nil {
		return w, err
	}
	if w.OnMac, err = permit.Found(first, id); err != nil {
		return w, err
	}
	if w.OnDevice, err = permit.Found(first, id); err != nil {
		return w, err
	}
	cert, err := permit.SignMac(w.Admins[0], w.Mac.PublicKey(), time.Now())
	if err != nil {
		return w, err
	}
	host, err := ssh.NewCertSigner(cert, w.Mac)
	if err != nil {
		return w, err
	}
	w.Server = &direct.Server{Host: host, Mac: w.Mac.PublicKey(), Trust: w.OnMac, Logf: logf}
	if change != nil {
		change(w)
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
	// What the relay's streams lead to on the Mac: the server above, and nothing for screen sharing.
	tunnel.LocalSSH, tunnel.LocalVNC = tap.Addr().String(), "127.0.0.1:1"

	gwL, err := w.listen()
	if err != nil {
		return w, err
	}
	isKey := func(k ssh.PublicKey, s ssh.Signer) bool { return slices.Equal(k.Marshal(), s.PublicKey().Marshal()) }
	gw := &sshgw.Gateway{HostKey: w.relayKey, Logf: logf, Authorize: func(user string, key ssh.PublicKey) (*sshgw.Grant, error) {
		switch {
		case user == "tunnel" && isKey(key, w.tunKey):
			return &sshgw.Grant{Who: "mac", Listen: sshgw.PortSet(Ports.SSH, Ports.Web, Ports.VNC)}, nil
		case user == "admin" && isKey(key, w.Device):
			return &sshgw.Grant{Who: "device", Open: sshgw.PortSet(Ports.SSH, Ports.Web, Ports.VNC)}, nil
		}
		return nil, errors.New("not known here")
	}}
	go gw.Serve(gwL)
	w.stop = append(w.stop, gw.Close)

	at := gwL.Addr().(*net.TCPAddr)
	ctx, cancel := context.WithCancel(context.Background())
	w.stop = append(w.stop, cancel)
	go tunnel.Run(ctx, &config.Config{ID: "proving", Mode: config.ModeNative, Ports: Ports, AgentKey: "unused",
		Relay: config.Relay{Host: "127.0.0.1", Port: at.Port, User: "tunnel", HostKey: string(ssh.MarshalAuthorizedKey(w.relayKey.PublicKey()))}},
		w.tunKey, http.NotFoundHandler(), func(tunnel.State) {})
	for end := time.Now().Add(10 * time.Second); !gw.Online(Ports.SSH); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			return w, errors.New("the Mac's tunnel didn't come up")
		}
	}
	w.Relay, err = ssh.Dial("tcp", at.String(), &ssh.ClientConfig{User: "admin", Auth: []ssh.AuthMethod{ssh.PublicKeys(w.Device)},
		HostKeyCallback: ssh.FixedHostKey(w.relayKey.PublicKey()), Timeout: 10 * time.Second})
	if err != nil {
		return w, fmt.Errorf("the relay: %w", err)
	}
	return w, nil
}

func (w *World) listen() (net.Listener, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err == nil {
		w.stop = append(w.stop, func() { ln.Close() })
	}
	return ln, err
}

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
			go func() { w.copy(to, c); to.Close() }()
			w.copy(c, to)
		}()
	}
}

func (w *World) copy(to, from net.Conn) {
	buf := make([]byte, 32<<10)
	for {
		n, err := from.Read(buf)
		w.mu.Lock()
		w.carried = append(w.carried, buf[:n]...)
		w.mu.Unlock()
		if _, werr := to.Write(buf[:n]); err != nil || werr != nil {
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
