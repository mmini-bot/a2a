//go:build !linux

package config

// LockHolderPID is best-effort lock-owner identity. Platforms other than Linux
// do not expose a portable flock holder lookup here, so the owner is reported
// unknown and callers fall back to disk derivation instead of accepting a
// runtime record whose lock ownership cannot be proven.
func LockHolderPID(path string) (int, bool) { return 0, false }
