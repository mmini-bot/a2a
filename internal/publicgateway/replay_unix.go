//go:build linux || darwin || dragonfly || freebsd || netbsd || openbsd

package publicgateway

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

const replayLockSupported = true

func lockReplay(f *os.File, block bool) error {
	how := syscall.LOCK_EX | syscall.LOCK_NB
	if block {
		how = syscall.LOCK_EX
	}
	for {
		err := syscall.Flock(int(f.Fd()), how)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		return err
	}
}

// openRegularDir opens a protected regular file relative to the pinned
// directory descriptor, refusing symlinks and replacement races.
func openRegularDir(dir *os.File, hostDir, name string, kind fileKind) (*os.File, os.FileInfo, error) {
	if dir == nil {
		return nil, nil, errUnsafeFile
	}
	dirfd := int(dir.Fd())
	var before unix.Stat_t
	if err := unix.Fstatat(dirfd, name, &before, unix.AT_SYMLINK_NOFOLLOW); err != nil || before.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, nil, errUnsafeFile
	}
	fd, err := unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, errUnsafeFile
	}
	var after unix.Stat_t
	if err := unix.Fstat(fd, &after); err != nil || before.Dev != after.Dev || before.Ino != after.Ino || after.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = unix.Close(fd)
		return nil, nil, errUnsafeFile
	}
	f := os.NewFile(uintptr(fd), filepath.Join(hostDir, name))
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || checkFileProtection(f, info, kind) != nil {
		_ = f.Close()
		return nil, nil, errUnsafeFile
	}
	return f, info, nil
}

func createFileExclusiveDir(dir *os.File, hostDir, name string, data []byte, perm os.FileMode) error {
	if dir == nil {
		return ErrReplayUnavailable
	}
	dirfd := int(dir.Fd())
	fd, err := unix.Openat(dirfd, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, uint32(perm.Perm()))
	if err != nil {
		if errors.Is(err, unix.EEXIST) {
			return fs.ErrExist
		}
		return err
	}
	f := os.NewFile(uintptr(fd), filepath.Join(hostDir, name))
	created := true
	defer func() {
		if created {
			_ = unix.Unlinkat(dirfd, name, 0)
		}
	}()
	if err := writeSyncClose(f, data, perm); err != nil {
		return err
	}
	if err := syncDirFile(dir); err != nil {
		return err
	}
	created = false
	return nil
}

func writeFileAtomicDir(dir *os.File, hostDir, name string, data []byte, perm os.FileMode) error {
	if dir == nil {
		return ErrReplayUnavailable
	}
	dirfd := int(dir.Fd())
	var f *os.File
	var tmp string
	for attempt := 0; attempt < 8; attempt++ {
		var randBytes [12]byte
		if _, err := rand.Read(randBytes[:]); err != nil {
			return err
		}
		tmp = ".gateway-tmp-" + hex.EncodeToString(randBytes[:])
		fd, err := unix.Openat(dirfd, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, uint32(perm.Perm()))
		if err == nil {
			f = os.NewFile(uintptr(fd), filepath.Join(hostDir, tmp))
			break
		}
		if !errors.Is(err, unix.EEXIST) {
			return err
		}
	}
	if f == nil {
		return errUnsafeFile
	}
	renamed := false
	defer func() {
		if !renamed {
			_ = unix.Unlinkat(dirfd, tmp, 0)
		}
	}()
	if err := writeSyncClose(f, data, perm); err != nil {
		return err
	}
	if err := unix.Renameat(dirfd, tmp, dirfd, name); err != nil {
		return err
	}
	renamed = true
	return syncDirFile(dir)
}

func dirEntrySame(dir *os.File, name string, expected os.FileInfo) bool {
	if dir == nil || expected == nil {
		return false
	}
	var cur unix.Stat_t
	if err := unix.Fstatat(int(dir.Fd()), name, &cur, unix.AT_SYMLINK_NOFOLLOW); err != nil || cur.Mode&unix.S_IFMT != unix.S_IFREG {
		return false
	}
	sys, ok := expected.Sys().(*syscall.Stat_t)
	return ok && cur.Dev == sys.Dev && cur.Ino == sys.Ino
}

func syncDirFile(dir *os.File) error {
	if dir == nil {
		return ErrReplayUnavailable
	}
	return dir.Sync()
}
