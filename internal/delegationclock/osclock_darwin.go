//go:build darwin

package delegationclock

import (
	"fmt"
	"math"
	"syscall"
	"time"
	"unsafe"
)

// darwinSYSntpAdjtime is SYS_ntp_adjtime from the Darwin syscall table
// (arm64 and amd64).
const darwinSYSntpAdjtime = 527

// Offsets into Darwin's struct timex (/usr/include/sys/timex.h), in bytes.
// Darwin is LP64 on both arm64 and amd64: unsigned int and int are 4 bytes,
// long is 8 bytes, and the struct is 8-byte aligned.
const (
	darwinTimexMaxerrorOffset = 24
	darwinTimexStatusOffset   = 40
	darwinTimexSize           = 136
)

// darwinTimex mirrors struct timex from /usr/include/sys/timex.h, including
// its C padding, so the kernel copies a complete struct in and out.
type darwinTimex struct {
	modes     uint32 // offset 0
	pad0      uint32 // offset 4
	offset    int64  // offset 8
	freq      int64  // offset 16
	maxerror  int64  // offset 24, microseconds
	esterror  int64  // offset 32
	status    int32  // offset 40
	pad1      int32  // offset 44
	constant  int64  // offset 48
	precision int64  // offset 56
	tolerance int64  // offset 64
	ppsfreq   int64  // offset 72
	jitter    int64  // offset 80
	shift     int32  // offset 88
	pad2      int32  // offset 92
	stabil    int64  // offset 96
	jitcnt    int64  // offset 104
	calcnt    int64  // offset 112
	errcnt    int64  // offset 120
	stbcnt    int64  // offset 128
}

// darwinTimexSample extracts the status word and maximum error from a
// populated Darwin struct timex. The maxerror field is in microseconds; a
// negative or unrepresentable value is refused rather than allowed to wrap
// into an apparently small uncertainty.
func darwinTimexSample(tx *darwinTimex) (int, time.Duration, error) {
	if tx == nil {
		return 0, 0, fmt.Errorf("delegation clock: nil timex")
	}
	if tx.maxerror < 0 || tx.maxerror > math.MaxInt64/int64(time.Microsecond) {
		return 0, 0, fmt.Errorf("delegation clock: invalid ntp_adjtime maxerror %d", tx.maxerror)
	}
	return int(tx.status), time.Duration(tx.maxerror) * time.Microsecond, nil
}

func readOSClockPlatform() (int, time.Duration, error) {
	var tx darwinTimex
	r1, _, errno := syscall.Syscall(darwinSYSntpAdjtime, uintptr(unsafe.Pointer(&tx)), 0, 0)
	if errno != 0 {
		return 0, 0, errno
	}
	if r1 != 0 {
		return 0, 0, fmt.Errorf("delegation clock: ntp_adjtime returned %d", r1)
	}
	return darwinTimexSample(&tx)
}

// checkOSClockReaderPlatform reports success because Darwin provides the
// ntp_adjtime syscall on both supported architectures.
func checkOSClockReaderPlatform() error { return nil }
