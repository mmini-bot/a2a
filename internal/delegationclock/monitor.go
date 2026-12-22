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
	mu               sync.Mutex
	path, cpPath     string
	priv             ed25519.PrivateKey
	floor, seen      time.Time
	seq              uint64
	raw, checkpoint  []byte
	baseline, anchor Sample
	current          TrustedTime
	closed           bool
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

// Observe compares full-precision wall times. Only the durable floor is truncated.
// A forward jump raises the high-water mark and starts a new drift interval
// without accepting the reading. Recovery requires a subsequent consistent sample.
func (m *Monitor) Observe(s Sample) (TrustedTime, error) { return m.observe(s) }

// Recheck applies the same high-water and drift checks immediately before commit.
func (m *Monitor) Recheck(s Sample) (TrustedTime, error) { return m.observe(s) }

func (m *Monitor) observe(s Sample) (TrustedTime, error) {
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
	s.Wall = reading.Now
	if s.Wall.Before(m.seen) {
		return zero, ErrClockRollback
	}
	jump := false
	if m.baseline.Synchronized {
		if s.Monotonic < m.baseline.Monotonic {
			return zero, ErrMonotonicRollback
		}
		// Check both intervals before changing state. Rollback takes precedence.
		for _, start := range [...]Sample{m.baseline, m.anchor} {
			tolerance := start.Uncertainty + s.Uncertainty
			delta := s.Wall.Sub(start.Wall) - (s.Monotonic - start.Monotonic)
			if delta < -tolerance {
				return zero, ErrClockRollback
			}
			jump = jump || delta > tolerance
		}
	}
	if floor := s.Wall.Truncate(time.Millisecond); floor.After(m.floor) {
		if err := m.advance(floor); err != nil {
			return zero, err
		}
	}
	m.seen = s.Wall
	if !m.anchor.Synchronized || jump {
		m.anchor = s
	}
	m.baseline = s
	if jump {
		return zero, ErrClockJump
	}
	m.current = reading
	return reading, nil
}
