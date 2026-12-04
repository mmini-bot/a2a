//go:build !windows

package secretfile

import (
	"fmt"
	"os"
)

// nativePlatform is the Unix answer: the file's mode is the protection, and
// group or other being able to write it is the failure.
func nativePlatform() Platform {
	return Platform{Name: "unix", Apply: unixApply, Check: unixCheck}
}

// unixApply sets the file's mode. On Unix the mode is exactly what unixCheck
// reads back, so there is nothing else to do.
func unixApply(path string, perm os.FileMode) error {
	return os.Chmod(path, perm)
}

// unixCheck refuses a file group or other can write. The wording is the one
// the node's start-up check has always used (batch thirteen): the caller adds
// which token the file belongs to, so the operator reads one sentence.
func unixCheck(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	mode := info.Mode().Perm()
	if mode&0o022 != 0 {
		return "", fmt.Errorf("%s is writable by group or other (mode %04o)", path, mode)
	}
	return fmt.Sprintf("mode %04o; group and other cannot write", mode), nil
}
