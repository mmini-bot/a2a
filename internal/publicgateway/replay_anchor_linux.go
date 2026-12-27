package publicgateway

import (
	"os"

	"golang.org/x/sys/unix"
)

func exchangeReplayAnchor(root *os.Root, tmp string) error {
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	fd := int(dir.Fd())
	return unix.Renameat2(fd, tmp, fd, replayAnchorName, unix.RENAME_EXCHANGE)
}

func exchangeAuditAnchor(root *os.Root, tmp string) error {
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	fd := int(dir.Fd())
	return unix.Renameat2(fd, tmp, fd, auditAnchorName, unix.RENAME_EXCHANGE)
}
