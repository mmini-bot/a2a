//go:build unix

package mcp

import (
	"fmt"
	"os"
	"syscall"
)

// ownedByCurrentUser refuses a bearer this account does not own: another local
// principal's token file is not this server's identity, even if it is
// readable.
func ownedByCurrentUser(path string, info os.FileInfo) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("token file %s: cannot read its owner on this platform, so its ownership cannot be verified", path)
	}
	if int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("token file %s is owned by uid %d, not by this server's uid %d: a bearer belongs to the account that serves it", path, st.Uid, os.Geteuid())
	}
	return nil
}

// openNonBlock keeps a FIFO or device at the bearer path from blocking start-up.
const openNonBlock = syscall.O_NONBLOCK | syscall.O_NOCTTY
