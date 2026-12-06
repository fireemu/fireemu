//go:build !unix

package fireemu

import (
	"os"
	"path/filepath"
)

// judgesOwnership is false off Unix: the daemon checks no owner or mode there.
const judgesOwnership = false

// candidateOpenFlags open a discovered candidate as config_discovery::open does.
const candidateOpenFlags = os.O_RDONLY

func fileOwner(os.FileInfo) (uint32, bool) { return 0, false }

// candidatePath names a file in dir. Windows resolves ".." lexically and reads a drive-relative
// "C:" as that drive's current directory, both as filepath.Join does.
func candidatePath(dir, name string) string { return filepath.Join(dir, name) }
