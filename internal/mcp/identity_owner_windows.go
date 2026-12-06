//go:build windows

package mcp

import "os"

// ownedByCurrentUser trusts the ACL check in tokenFileProblem: Windows records
// access in the DACL, not in a POSIX owner field, and secretfile.Check already
// refuses a file another local principal can rewrite.
func ownedByCurrentUser(path string, info os.FileInfo) error { return nil }
