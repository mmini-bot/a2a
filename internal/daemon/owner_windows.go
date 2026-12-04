//go:build windows

package daemon

// ownerOf has no Windows equivalent that this build needs: the Windows service
// unit is not written yet (SPEC 9), and a hand-started daemon runs as the same
// account as the operator.
func ownerOf(path string) (uid, gid int, ok bool) { return 0, 0, false }
