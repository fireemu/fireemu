//go:build unix

package fireemu

import (
	"os"
	"syscall"
)

// judgesOwnership is true where the daemon checks owners and modes of discovered files.
const judgesOwnership = true

func fileOwner(info os.FileInfo) (uint32, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Uid, true
}
