//go:build windows

package publicgateway

import "os"

// fileOwnedByCurrentUser trusts the platform ACL on Windows, where ownership
// is recorded in the DACL rather than a POSIX owner field.
func fileOwnedByCurrentUser(path string, info os.FileInfo) error {
	_ = path
	_ = info
	return nil
}
