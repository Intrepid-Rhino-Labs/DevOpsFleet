//go:build darwin

package direct

import "time"

// SetHandshakeTime is for tests that make many handshakes hang.
func SetHandshakeTime(d time.Duration) (was time.Duration) {
	was, handshakeTime = handshakeTime, d
	return was
}

const (
	MaxStrangers = maxStrangers
	MaxPosts     = maxPosts
)
