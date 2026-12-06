//go:build !unix

package fireemu

import "os"

// judgesOwnership is false off Unix: the daemon checks no owner or mode there.
const judgesOwnership = false

func fileOwner(os.FileInfo) (uint32, bool) { return 0, false }
