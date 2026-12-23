// Package delegationchallenge tracks outstanding receiver status challenges.
// Restart intentionally loses all entries. An old response cannot be claimed
// against an empty manager, and each new admission gets fresh random bytes.
package delegationchallenge

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"sync"
	"time"
)

const (
	capacity = 4096
	window   = 5 * time.Second
)

var (
	ErrInvalid  = errors.New("invalid challenge input")
	ErrUnknown  = errors.New("challenge not outstanding")
	ErrExpired  = errors.New("challenge outside exchange window")
	ErrBinding  = errors.New("challenge binding mismatch")
	ErrCapacity = errors.New("too many outstanding challenges")
)

type entry struct {
	created, deadline time.Time
	binding           string
}

// Manager is safe for concurrent use. Callers must preserve monotonic
// readings on all supplied times and Claim or Abandon every issued challenge.
type Manager struct {
	mu      sync.Mutex
	pending map[string]entry
}

func New() *Manager { return &Manager{pending: make(map[string]entry)} }

func validInput(now time.Time, binding string) bool {
	return !now.IsZero() && len(binding) > 0 && len(binding) <= 4096
}

func validChallenge(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// Issue follows local authorization checks. The caller binds the exact
// admission intent and remains responsible for verification and commit checks.
func (m *Manager) Issue(now time.Time, binding string) (string, error) {
	if !validInput(now, binding) {
		return "", ErrInvalid
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.prune(now)
	if len(m.pending) >= capacity {
		return "", ErrCapacity
	}
	for {
		var raw [32]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return "", err
		}
		challenge := hex.EncodeToString(raw[:])
		if _, exists := m.pending[challenge]; !exists {
			m.pending[challenge] = entry{now, now.Add(window), binding}
			return challenge, nil
		}
	}
}

// Claim consumes any matching challenge even on invalid time or binding.
// A time before issuance fails closed as expired. Malformed challenge
// strings identify no entry, so callers must abandon the original on failure.
func (m *Manager) Claim(challenge string, now time.Time, binding string) error {
	if !validChallenge(challenge) {
		return ErrInvalid
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.pending[challenge]
	delete(m.pending, challenge)
	if !validInput(now, binding) {
		return ErrInvalid
	}
	if !ok {
		return ErrUnknown
	}
	if now.Before(e.created) || !now.Before(e.deadline) {
		return ErrExpired
	}
	if subtle.ConstantTimeCompare([]byte(binding), []byte(e.binding)) != 1 {
		return ErrBinding
	}
	return nil
}

// Abandon retires a challenge when an exchange cannot complete.
func (m *Manager) Abandon(challenge string) error {
	if !validChallenge(challenge) {
		return ErrInvalid
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.pending[challenge]; !ok {
		return ErrUnknown
	}
	delete(m.pending, challenge)
	return nil
}

// Prune returns the number of expired challenges removed. Zero time is a no-op.
func (m *Manager) Prune(now time.Time) int {
	if now.IsZero() {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.prune(now)
}

func (m *Manager) prune(now time.Time) int {
	before := len(m.pending)
	for challenge, e := range m.pending {
		if !now.Before(e.deadline) {
			delete(m.pending, challenge)
		}
	}
	return before - len(m.pending)
}
