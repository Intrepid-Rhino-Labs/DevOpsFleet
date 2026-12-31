// Package direct is the prototype's connection from a person's device to a Mac: SSH from end to end, inside whatever
// the relay carries. The Mac lets in only a device its company's admins permit, and the device goes on only with the
// Mac it meant. Nothing here is part of a Fleet release.
package direct

import (
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/permit"
	"golang.org/x/crypto/ssh"
)

var handshakeTime = 20 * time.Second

// Through opens a stream to port through a relay's SSH gateway. What comes back is not trusted: Connect checks it.
func Through(relay *ssh.Client, port int) (net.Conn, error) {
	return relay.Dial("tcp", fmt.Sprintf("localhost:%d", port))
}

// Connect signs in to the Mac named mac (permit.MacName) over nc, showing permission. nc is closed if it fails.
func Connect(nc net.Conn, trust *permit.Trust, mac string, device ssh.Signer, permission *ssh.Certificate) (*ssh.Client, error) {
	me, err := ssh.NewCertSigner(permission, device)
	if err != nil {
		nc.Close()
		return nil, err
	}
	// The check of the Mac comes before anything is sent about the device, the permission included.
	cfg := &ssh.ClientConfig{User: "fleet", Auth: []ssh.AuthMethod{ssh.PublicKeys(me)},
		HostKeyAlgorithms: []string{ssh.CertAlgoED25519v01, ssh.CertAlgoECDSA256v01},
		HostKeyCallback:   func(_ string, _ net.Addr, k ssh.PublicKey) error { return trust.CheckMac(k, mac, time.Now()) }}
	// A stream through the relay has no deadlines of its own, and the relay could leave it hanging.
	late := time.AfterFunc(handshakeTime, func() { nc.Close() })
	conn, chans, reqs, err := ssh.NewClientConn(nc, mac, cfg)
	if !late.Stop() && err == nil {
		conn.Close()
		return nil, fmt.Errorf("the Mac took too long to answer")
	}
	if err != nil {
		nc.Close()
		return nil, err
	}
	return ssh.NewClient(conn, chans, reqs), nil
}

const (
	newsChannel   = "news@fleet"
	screenChannel = "screen@fleet"
)

var errNoCertificate = errors.New("that isn't a certificate")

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
