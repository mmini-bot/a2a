//go:build windows

package mcp

import "os"

// ownedByCurrentUser trusts the ACL check in readTokenFile: Windows records
// access in the DACL, not in a POSIX owner field, and secretfile.Check already
// refuses a file another local principal can rewrite.
func ownedByCurrentUser(path string, info os.FileInfo) error { return nil }

// openNonBlock is the Unix flag for opening a FIFO without waiting; Windows has
// no blocking device open here.
const openNonBlock = 0
