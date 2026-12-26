//go:build !unix && !windows

package publicgateway

import (
	"errors"
	"os"
)

// fileOwnedByCurrentUser fails closed where the platform cannot report a file
// owner: a registry whose ownership cannot be verified is not trusted.
func fileOwnedByCurrentUser(path string, info os.FileInfo) error {
	_ = path
	_ = info
	return errors.New("owner cannot be verified on this platform")
}
