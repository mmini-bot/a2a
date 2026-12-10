//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly

package mcp

import "syscall"

// unixMkfifo makes a fifo for the bearer-type test.
func unixMkfifo(path string, mode uint32) error {
	return syscall.Mkfifo(path, mode)
}
