//go:build darwin

package direct

import (
	"net"
	"time"

	"golang.org/x/crypto/ssh"
)

// LocalScreen is a Server.Screen for the Mac's own Screen Sharing.
func LocalScreen() (net.Conn, error) { return net.DialTimeout("tcp", "127.0.0.1:5900", 5*time.Second) }

// screen carries one screen on nc, inside the session. It ends with the session, so also with the permission.
func (s *Server) screen(nc ssh.NewChannel) {
	if s.Screen == nil {
		nc.Reject(ssh.Prohibited, "this Mac doesn't offer its screen")
		return
	}
	local, err := s.Screen()
	if err != nil {
		s.logf("direct: no screen: %v", err)
		nc.Reject(ssh.ConnectionFailed, "Screen Sharing is off on this Mac")
		return
	}
	defer local.Close()
	c, reqs, err := nc.Accept()
	if err != nil { // backstop: the connection is gone
		return
	}
	defer c.Close()
	go ssh.DiscardRequests(reqs)
	join(c, local)
}
