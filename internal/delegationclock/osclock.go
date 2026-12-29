package delegationclock

import (
	"errors"
	"fmt"
	"time"
)

// STAUnsync is the Linux adjtimex status flag that marks the clock as not
// synchronized with its time source.
const STAUnsync = 0x40

// ErrNoClockReader is the typed unsupported-platform error. A platform without
// an OS clock reader cannot initialize protected delegation.
var ErrNoClockReader = errors.New("delegation clock: no OS clock reader on this platform")

// ErrClockReader marks an OS clock reader call that failed. It is joined with
// ErrUnsynchronized so every protected time check fails closed with a typed
// error whether the reader failed, returned an unsynchronized state or is
// unavailable.
var ErrClockReader = errors.New("delegation clock: OS clock reader failed")

// OSClockReader returns the OS clock status word and maximum error. It is the
// injectable seam used by tests on every platform.
type OSClockReader func() (status int, maxError time.Duration, err error)

// EvaluateOSClock is the reader decision: a clock is synchronized only when
// STA_UNSYNC is clear and the reported maximum error fits within the
// configured uncertainty.
func EvaluateOSClock(status int, maxError, uncertainty time.Duration) bool {
	if uncertainty <= 0 || uncertainty > MaxUncertainty {
		return false
	}
	if status&STAUnsync != 0 {
		return false
	}
	return maxError >= 0 && maxError <= uncertainty
}

// readOSClock is a seam for the platform reader so tests can exercise a
// reader failure without changing the operating system clock.
var readOSClock OSClockReader = readOSClockPlatform

// checkOSClockReader is a seam for platform support so tests can exercise an
// unsupported platform on a supported host.
var checkOSClockReader = checkOSClockReaderPlatform

// SetOSClockForTest replaces the platform clock reader and availability check
// for the duration of a test and returns a restore function. Passing a nil
// reader resets the platform reader.
func SetOSClockForTest(reader OSClockReader, supported bool) func() {
	oldReader, oldSupported := readOSClock, checkOSClockReader
	if reader == nil {
		readOSClock = readOSClockPlatform
	} else {
		readOSClock = reader
	}
	if supported {
		checkOSClockReader = func() error { return nil }
	} else {
		checkOSClockReader = func() error { return ErrNoClockReader }
	}
	return func() {
		readOSClock, checkOSClockReader = oldReader, oldSupported
	}
}

// ReadOSClock evaluates a fresh OS clock sample for uncertainty. A reader
// failure is a typed unsynchronized error; there is no fallback to a previous
// reading.
func ReadOSClock(uncertainty time.Duration) error {
	status, maxError, err := readOSClock()
	if err != nil {
		return errors.Join(ErrUnsynchronized, ErrClockReader, err)
	}
	if !EvaluateOSClock(status, maxError, uncertainty) {
		return ErrUnsynchronized
	}
	return nil
}

// ReadOSClockSample reads the platform synchronization state and returns the
// decision for uncertainty. It is retained for existing callers; new protected
// time checks should use ReadOSClock or SampleOSClock to preserve the typed
// failure identity.
func ReadOSClockSample(uncertainty time.Duration) bool {
	return ReadOSClock(uncertainty) == nil
}

// ReadOSClockUncertainty returns the OS clock's reported maximum error when
// the sample is synchronized and fits within the configured limit. Callers
// that build a TrustedTime use the actual bound rather than the configured
// ceiling, so a clock that is synchronized more tightly than its ceiling does
// not shrink every credential's usable window.
func ReadOSClockUncertainty(limit time.Duration) (time.Duration, error) {
	status, maxError, err := readOSClock()
	if err != nil {
		return 0, errors.Join(ErrUnsynchronized, ErrClockReader, err)
	}
	if !EvaluateOSClock(status, maxError, limit) {
		return 0, ErrUnsynchronized
	}
	// Timestamps on the wire are millisecond-resolution, so even a perfectly
	// synchronized clock can compare one millisecond early after formatting.
	if maxError < time.Millisecond {
		return time.Millisecond, nil
	}
	return maxError, nil
}

// SampleOSClock samples the OS clock for uncertainty and returns a trusted time
// with that uncertainty. It fails closed with ErrNoClockReader on unsupported
// platforms and ErrUnsynchronized (also wrapping ErrClockReader for a failed
// reader call) when no usable synchronized sample is available.
func SampleOSClock(uncertainty time.Duration) (TrustedTime, error) {
	if err := CheckOSClockReader(); err != nil {
		return TrustedTime{}, err
	}
	if err := ReadOSClock(uncertainty); err != nil {
		return TrustedTime{}, err
	}
	now := time.Now().UTC()
	if now.IsZero() {
		return TrustedTime{}, fmt.Errorf("%w: sampled zero time", ErrUnsynchronized)
	}
	return NewTrusted(now, uncertainty)
}

// SetOSClockReaderForTest replaces only the injectable reader and keeps the
// platform support decision unchanged; it is an alias for callers that want to
// exercise reader failure on every platform.
func SetOSClockReaderForTest(reader OSClockReader) func() {
	old := readOSClock
	if reader == nil {
		readOSClock = readOSClockPlatform
	} else {
		readOSClock = reader
	}
	return func() { readOSClock = old }
}

// SetOSClockSupportForTest overrides whether the OS clock reader is supported
// on this platform; it is intended for unsupported-platform tests.
func SetOSClockSupportForTest(supported bool) func() {
	old := checkOSClockReader
	if supported {
		checkOSClockReader = func() error { return nil }
	} else {
		checkOSClockReader = func() error { return ErrNoClockReader }
	}
	return func() { checkOSClockReader = old }
}

// CheckOSClockReader reports whether this platform has an OS clock reader at
// all. A platform without one cannot initialize the clock.
func CheckOSClockReader() error { return checkOSClockReader() }
