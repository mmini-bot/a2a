//go:build unix

package publicgateway

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

func fileOwnedByCurrentUser(path string, info os.FileInfo) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("owner cannot be verified on this platform")
	}
	if int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("must be owned by the daemon account (uid %d), not uid %d", os.Geteuid(), st.Uid)
	}
	_ = path
	return nil
}
