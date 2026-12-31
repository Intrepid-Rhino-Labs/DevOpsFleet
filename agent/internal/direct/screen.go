//go:build darwin

package direct

import (
	"net"
	"time"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/permit"
	"golang.org/x/crypto/ssh"
)

// LocalScreen is a Server.Screen for the Mac's own Screen Sharing.
func LocalScreen() (net.Conn, error) { return net.DialTimeout("tcp", "127.0.0.1:5900", 5*time.Second) }

// screen carries one screen on nc, inside the session. It ends with the session, so also with the permission: the Mac's
// side is cut off first, even if it has stalled.
func (g *guest) screen(nc ssh.NewChannel) {
	if g.s.Screen == nil {
		nc.Reject(ssh.Prohibited, "this Mac doesn't offer its screen")
		return
	}
	if !g.pass.Live() {
		nc.Reject(ssh.Prohibited, errOver.Error())
		return
	}
	local, err := g.s.Screen()
	if err != nil {
		g.s.logf("direct: no screen: %v", err)
		nc.Reject(ssh.ConnectionFailed, "Screen Sharing is off on this Mac")
		return
	}
	defer local.Close()
	// Opening it can take a while, so the permission is looked at once more before anything goes in.
	var forget func()
	if err := g.pass.Start(func(*permit.Permission) error { forget = g.during(func() { local.Close() }); return nil }); err != nil {
		nc.Reject(ssh.Prohibited, err.Error())
		return
	}
	defer forget()
	c, reqs, err := nc.Accept()
	if err != nil { // backstop: the connection is gone
		return
	}
	defer g.shut(c, discard(reqs))
	defer local.Close() // first
	done := make(chan struct{}, 2)
	go func() { g.passIn(local, c); done <- struct{}{} }()
	go func() { g.passOut(c, local); done <- struct{}{} }()
	<-done
}
