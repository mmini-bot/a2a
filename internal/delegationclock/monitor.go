package delegationclock

import (
	"crypto/ed25519"
	"fmt"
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
	low, high        time.Duration
	pending          bool // Durable recovery state.
	warmup           bool // Every Open requires fresh evidence, even after a clean load.
	current          TrustedTime
	closed           bool
	broken           bool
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
	if m.broken {
		return TrustedTime{}, fmt.Errorf("%w: reopen clock monitor", ErrCorrupt)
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
	if m.broken {
		return zero, fmt.Errorf("%w: reopen clock monitor", ErrCorrupt)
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
	recovering := m.pending || m.warmup
	if recovering && m.anchor.Synchronized && s.Monotonic < m.anchor.Monotonic {
		return zero, ErrMonotonicRollback
	}
	// A later wall at the same monotonic instant raises the recovery origin
	// even when the uncertainty windows overlap. An exact retry proves nothing.
	repeated := recovering && m.anchor.Synchronized && s.Monotonic == m.anchor.Monotonic
	if repeated && s.Wall.Equal(m.anchor.Wall) {
		return zero, ErrClockJump
	}
	if m.baseline.Synchronized && s.Monotonic < m.baseline.Monotonic {
		return zero, ErrMonotonicRollback
	}

	// Keep the common offset interval across every sample since the anchor.
	// After every Open, the first sample establishes a new origin only.
	low, high := -s.Uncertainty, s.Uncertainty
	jump := repeated || (recovering && !m.anchor.Synchronized)
	if m.anchor.Synchronized && !jump {
		// Both monotonic readings are nonnegative and ordered.
		expected := m.anchor.Wall.Add(s.Monotonic - m.anchor.Monotonic)
		if expected.Before(m.anchor.Wall) || expected.Year() > 9999 {
			return zero, ErrInvalid
		}
		if s.Wall.Add(s.Uncertainty).Before(expected.Add(m.low)) {
			return zero, ErrClockRollback
		}
		jump = s.Wall.Add(-s.Uncertainty).After(expected.Add(m.high))
		if !jump {
			// Overlap bounds this difference by twice MaxUncertainty.
			rel := s.Wall.Sub(expected)
			low = max(m.low, rel-s.Uncertainty)
			high = min(m.high, rel+s.Uncertainty)
		}
	}
	if floor := s.Wall.Truncate(time.Millisecond); floor.After(m.floor) || jump != m.pending {
		if err := m.advance(floor, jump); err != nil {
			if jump {
				m.broken = true
			}
			return zero, err
		}
	}
	m.seen = s.Wall
	m.low, m.high = low, high
	if !m.anchor.Synchronized || jump {
		m.anchor = s
	}
	if jump {
		return zero, ErrClockJump
	}

	m.warmup = false
	m.baseline = s
	m.current = reading
	return reading, nil
}
