//go:build !windows

package delegationstatus

import (
	"os"
	"syscall"
)

func lockJournal(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}

func singleLink(_ string, fi os.FileInfo) bool {
	return fi.Sys().(*syscall.Stat_t).Nlink == 1
}
