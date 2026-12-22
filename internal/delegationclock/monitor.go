package delegationclock

import (
	"crypto/ed25519"
	"sync"
	"time"
)

var (
	ErrUnsynchronized    = invalid("unsynchronized")
	ErrUncertainty       = invalid("uncertainty out of range")
	ErrMonotonicRollback = invalid("monotonic rollback")
	ErrClockRollback     = invalid("clock rollback")
	ErrClockJump         = invalid("forward clock jump")
	ErrNoReading         = invalid("no accepted reading")
	ErrMissing           = invalid("missing clock storage")
	ErrCheckpoint        = invalid("invalid checkpoint")
	ErrStorageRollback   = invalid("storage rollback")
	ErrCorrupt           = invalid("corrupt clock storage")
	ErrClosed            = invalid("closed monitor")
)

// Sample.Monotonic measures elapsed time from a fixed origin for this monitor.
type Sample struct {
	Wall         time.Time
	Monotonic    time.Duration
	Uncertainty  time.Duration
	Synchronized bool
}

type Monitor struct {
	mu              sync.Mutex
	path, cpPath    string
	priv            ed25519.PrivateKey
	floor           time.Time
	seq             uint64
	raw, checkpoint []byte
	baseline        Sample
	current         TrustedTime
	closed          bool
}

func (m *Monitor) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	clear(m.priv)
	return nil
}

// Current reports the last acceptance, never evidence of continued synchronization.
func (m *Monitor) Current() (TrustedTime, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.current.Now.IsZero() {
		return TrustedTime{}, ErrNoReading
	}
	unlock, err := m.checkedLock()
	if err != nil {
		return TrustedTime{}, err
	}
	defer unlock()
	return m.current, nil
}

// Observe preserves the original instant. Only floor and elapsed wall comparisons
// truncate to milliseconds. A forward jump raises the durable floor and resets
// the baseline without accepting the sample. Recovery needs a consistent sample.
func (m *Monitor) Observe(s Sample) (TrustedTime, error) { return m.observe(s, false) }

// Recheck immediately before commit also forbids sub-millisecond regression.
func (m *Monitor) Recheck(s Sample) (TrustedTime, error) { return m.observe(s, true) }

func (m *Monitor) observe(s Sample, recheck bool) (TrustedTime, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var zero TrustedTime
	if m.closed {
		return zero, ErrClosed
	}
	unlock, err := m.checkedLock()
	if err != nil {
		return zero, err
	}
	defer unlock()
	if !s.Synchronized {
		return zero, ErrUnsynchronized
	}
	reading, err := NewTrusted(s.Wall, s.Uncertainty)
	if err != nil {
		return zero, ErrUncertainty
	}
	if s.Wall.IsZero() || s.Monotonic < 0 || s.Wall.UTC().Year() > 9999 {
		return zero, ErrInvalid
	}
	s.Wall = reading.Now.Truncate(time.Millisecond)
	if s.Wall.Before(m.floor) || (recheck && reading.Now.Before(m.current.Now)) {
		return zero, ErrClockRollback
	}
	jump := false
	if prev := m.baseline; prev.Synchronized {
		if s.Monotonic < prev.Monotonic {
			return zero, ErrMonotonicRollback
		}
		// Both endpoints contribute uncertainty, bounded in total by four seconds.
		// The durable floor ensures nonnegative wall elapsed time.
		tolerance := 2 * max(prev.Uncertainty, s.Uncertainty)
		delta := s.Wall.Sub(prev.Wall) - (s.Monotonic - prev.Monotonic)
		if delta < -tolerance {
			return zero, ErrClockRollback
		}
		jump = delta > tolerance
	}
	if s.Wall.After(m.floor) {
		if err := m.advance(s.Wall); err != nil {
			return zero, err
		}
	}
	m.baseline = s
	if jump {
		return zero, ErrClockJump
	}
	m.current = reading
	return reading, nil
}
