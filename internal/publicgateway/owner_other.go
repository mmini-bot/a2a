//go:build !unix && !windows

package publicgateway

import (
	"errors"
	"os"
)

// Fail closed where the platform cannot report an owner or access control
// list: private gateway material is not trusted without that evidence.
func checkFileProtection(*os.File, os.FileInfo, fileKind) error {
	return errors.New("file protection cannot be verified on this platform")
}

func checkDirectoryProtection(*os.File, os.FileInfo) error {
	return errors.New("directory protection cannot be verified on this platform")
}
