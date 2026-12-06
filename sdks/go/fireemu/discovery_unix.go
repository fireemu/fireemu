//go:build unix

package fireemu

import (
	"os"
	"syscall"
)

// judgesOwnership is true where the daemon checks owners and modes of discovered files.
const judgesOwnership = true

// candidateOpenFlags open a discovered candidate as config_discovery::open does.
const candidateOpenFlags = os.O_RDONLY | syscall.O_NONBLOCK | syscall.O_NOCTTY

func fileOwner(info os.FileInfo) (uint32, bool) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Uid, true
}

// candidatePath names a file in dir as the daemon's working directory sees it. Not
// filepath.Join: it would clean "link/.." lexically, while Unix resolves ".." after the link.
func candidatePath(dir, name string) string { return dir + "/" + name }
