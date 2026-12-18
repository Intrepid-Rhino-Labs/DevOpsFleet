//go:build unix

package offload

import (
	"os"
	"syscall"
)

// links is how many names a file has. A second name could be in a protected place.
func links(st os.FileInfo) uint64 {
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		return uint64(s.Nlink)
	}
	return 2 // unknown, so refused
}

// mine says whether this user owns the file.
func mine(st os.FileInfo) bool {
	s, ok := st.Sys().(*syscall.Stat_t)
	return ok && int(s.Uid) == os.Getuid()
}
