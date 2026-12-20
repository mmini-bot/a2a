//go:build unix

package credential

import "syscall"

// A FIFO or device substituted for a document must not stall the scan.
const openNonBlock = syscall.O_NONBLOCK | syscall.O_NOCTTY
