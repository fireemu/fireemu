//go:build windows

package fireemu

import "testing"

func TestCandidatePathKeepsADriveRelativeWorkDir(t *testing.T) {
	// "C:" is the current directory of drive C, where the daemon starts; not the drive root.
	if got := candidatePath("C:", "fireemu.toml"); got != "C:fireemu.toml" {
		t.Fatalf("candidatePath(C:) = %q, want C:fireemu.toml", got)
	}
	if got := candidatePath(`C:\project`, "fireemu.toml"); got != `C:\project\fireemu.toml` {
		t.Fatalf("candidatePath = %q", got)
	}
}
