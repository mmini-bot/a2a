//go:build !unix && !windows

package mcp

import (
	"fmt"
	"os"
)

// ownedByCurrentUser refuses to start where the platform cannot say who owns a
// file: a bearer whose ownership cannot be checked is not a verified identity.
func ownedByCurrentUser(path string, info os.FileInfo) error {
	return fmt.Errorf("token file %s: this platform cannot report a file owner, so a bearer's ownership cannot be verified", path)
}

// openNonBlock is a Unix flag; this platform has no equivalent.
const openNonBlock = 0
