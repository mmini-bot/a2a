//go:build unix

package publicgateway

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

func checkOwner(info os.FileInfo) error {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("owner cannot be verified on this platform")
	}
	if int(st.Uid) != os.Geteuid() {
		return fmt.Errorf("must be owned by the daemon account (uid %d), not uid %d", os.Geteuid(), st.Uid)
	}
	return nil
}

func checkFileProtection(_ *os.File, info os.FileInfo, kind fileKind) error {
	if kind == publicCertificate {
		return nil
	}
	if kind == trustRoots {
		// Trust anchors may be public, but only root or the daemon may write them.
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || (st.Uid != 0 && int(st.Uid) != os.Geteuid()) || info.Mode().Perm()&0o022 != 0 {
			return errUnsafeFile
		}
		return nil
	}
	if err := checkOwner(info); err != nil {
		return err
	}
	mode := info.Mode().Perm()
	if mode == 0o600 || (kind == privateKey && mode == 0o400) {
		return nil
	}
	return errUnsafeFile
}

func checkDirectoryProtection(_ *os.File, info os.FileInfo) error {
	if err := checkOwner(info); err != nil {
		return err
	}
	if info.Mode().Perm() != 0o700 {
		return errUnsafeFile
	}
	return nil
}
