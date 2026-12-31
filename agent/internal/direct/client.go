// Package direct is the prototype's connection from a person's device to a Mac: SSH from end to end, inside whatever
// the relay carries. The Mac lets in only a device that its owner or an admin permits, and the device goes on
// only with the Mac it meant. Nothing here is part of a Fleet release.
package direct

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/permit"
	"golang.org/x/crypto/ssh"
)

var handshakeTime = 20 * time.Second

const recheck = 5 * time.Second

// Through opens a stream to port through a relay's SSH gateway. What comes back is not trusted: Connect checks it.
func Through(relay *ssh.Client, port int) (net.Conn, error) {
	ctx, stop := context.WithTimeout(context.Background(), handshakeTime)
	defer stop()
	return relay.DialContext(ctx, "tcp", fmt.Sprintf("localhost:%d", port))
}

// local puts nc behind a pipe on this device. Closing a stream through a relay only asks the relay to close it; closing
// the pipe ends it here at once, whatever the relay does.
func local(nc net.Conn) net.Conn {
	near, far := net.Pipe()
	both := func(to, from net.Conn) {
		io.Copy(to, from)
		far.Close()
		nc.Close()
	}
	go both(nc, far)
	go both(far, nc)
	return near
}

// Connect signs in to mac over nc, showing permission. The permission is checked here first, on the device: a false Mac
// would accept any. The connection ends when the permission does, or when this device learns that the Mac was removed. nc
// is closed if it fails.
func Connect(nc net.Conn, trust *permit.Trust, mac permit.Choice, device ssh.Signer, permission *ssh.Certificate) (*ssh.Client, error) {
	nc = local(nc)
	fail := func(err error) (*ssh.Client, error) { nc.Close(); return nil, err }
	pass, err := trust.Accompany(permission, device.PublicKey(), mac.Key, time.Now, recheck, func(error) { nc.Close() })
	if err != nil {
		return fail(err)
	}
	me, err := ssh.NewCertSigner(permission, device)
	if err != nil { // backstop: Accompany has compared the key
		pass.Close()
		return fail(err)
	}
	// The check of the Mac comes before anything is sent about the device, the permission included.
	cfg := &ssh.ClientConfig{User: "fleet", Auth: []ssh.AuthMethod{ssh.PublicKeys(me)},
		HostKeyAlgorithms: []string{mac.Key.Type()}, HostKeyCallback: ssh.FixedHostKey(mac.Key)}
	// A stream through the relay has no deadlines of its own, and the relay could leave it hanging.
	late := time.AfterFunc(handshakeTime, func() { nc.Close() })
	conn, chans, reqs, err := ssh.NewClientConn(nc, "", cfg)
	if !late.Stop() && err == nil { // backstop: both at the same moment
		conn.Close()
		err = errors.New("the Mac took too long to answer")
	}
	if err == nil { // backstop: it may have ended while they were signing in, and then nc is closed, or soon will be
		err = pass.Start(func(*permit.Permission) error { return nil })
	}
	if err != nil {
		pass.Close()
		return fail(err)
	}
	go func() { conn.Wait(); pass.Close() }()
	return ssh.NewClient(conn, chans, reqs), nil
}

const (
	newsChannel   = "news@fleet"
	screenChannel = "screen@fleet"
)

// Bring gives the Mac news inside c, and gets its receipt.
func Bring(c *ssh.Client, n permit.News) (receipt []byte, err error) {
	ch, reqs, err := c.OpenChannel(newsChannel, nil)
	if err != nil {
		return nil, err
	}
	defer ch.Close()
	go ssh.DiscardRequests(reqs)
	if _, err := ch.Write(n.Bytes()); err != nil { // backstop: then there is no receipt either
		return nil, err
	}
	if err := ch.CloseWrite(); err != nil { // backstop: the same
		return nil, err
	}
	receipt, err = io.ReadAll(io.LimitReader(ch, permit.MaxNews))
	if err == nil && len(receipt) == 0 {
		err = errors.New("the Mac gave no receipt")
	}
	return receipt, err
}

// Tell brings the Mac all that t knows and the Mac doesn't, in as many parts as it takes.
func Tell(c *ssh.Client, t *permit.Trust) (receipt []byte, err error) {
	n := t.NewsFor(nil)
	for range 10 { // more than the fullest Trust needs
		if receipt, err = Bring(c, n); err != nil {
			return nil, err
		}
		next := t.NewsFor(receipt)
		if len(next.Removals) == 0 || slices.EqualFunc(next.Removals, n.Removals, bytes.Equal) { // backstop: the Mac won't take them, and asking again changes nothing
			break
		}
		n = next
	}
	return receipt, nil
}

// Screen opens the Mac's screen inside c.
func Screen(c *ssh.Client) (io.ReadWriteCloser, error) {
	ch, reqs, err := c.OpenChannel(screenChannel, nil)
	if err != nil {
		return nil, err
	}
	go ssh.DiscardRequests(reqs)
	return ch, nil
}

// ServeScreen lets a screen sharing app on this device use c: each connection to ln is one screen. ln must be on this
// device's own address, and is for as long as the person looks: any program here can use it, and then meets the
// Mac's own sign-in.
func ServeScreen(c *ssh.Client, ln net.Listener) error {
	if a, ok := ln.Addr().(*net.TCPAddr); !ok || !a.IP.IsLoopback() {
		return errors.New("the screen is only for this device")
	}
	for {
		nc, err := ln.Accept()
		if err != nil {
			return err
		}
		go func() {
			defer nc.Close()
			s, err := Screen(c)
			if err != nil {
				return
			}
			defer s.Close()
			join(s, nc)
		}()
	}
}

// join carries both ways until either side ends. A screen has no use for half a connection.
func join(a, b io.ReadWriter) {
	done := make(chan struct{}, 2)
	go func() { io.Copy(a, b); done <- struct{}{} }()
	go func() { io.Copy(b, a); done <- struct{}{} }()
	<-done
}
