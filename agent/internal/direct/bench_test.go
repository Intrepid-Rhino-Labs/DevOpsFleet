//go:build darwin

package direct_test

import (
	"testing"

	"github.com/Intrepid-Rhino-Labs/DevOpsFleet/agent/internal/tunnel"
)

func pointAt(b *testing.B, addr string) {
	was := tunnel.LocalVNC
	tunnel.LocalVNC = addr
	b.Cleanup(func() { tunnel.LocalVNC = was })
}
