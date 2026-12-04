// Package quota is the per-sender request budget of the peer listener (SPEC 3).
//
// One token bucket per authenticated sender. A request that finds no token is
// refused, never queued: an attacker must not be able to make the receiver
// buffer. The bucket is keyed by the peer node id, which is only known after
// the request has been authenticated, so the budget can never be spent by a
// connection that has not proved who it is.
package quota

import (
	"sync"
	"time"
)

// Default limits (SPEC 3): 50 requests per second, burst 200.
const (
	DefaultRate  = 50
	DefaultBurst = 200
)

// Limits is one budget: Rate requests per second, with Burst requests that may
// be made at once.
type Limits struct {
	Rate  int
	Burst int
}

// Default is the budget a node uses when the signed configuration says nothing.
func Default() Limits { return Limits{Rate: DefaultRate, Burst: DefaultBurst} }

// Valid reports whether a limits block from a signed document is usable. A
// signed document that carries an unusable budget is refused whole (the roster
// verifier calls this), never clamped: a silently different budget would make
// the sender and the receiver disagree about what "slow down" means.
func (l Limits) Valid() bool {
	if l.Rate < 1 || l.Rate > 100000 {
		return false
	}
	if l.Burst < 1 || l.Burst > 1000000 {
		return false
	}
	return true
}

type bucket struct {
	tokens float64
	last   time.Time
}

// Limiter holds one bucket per sender. It is safe for concurrent use.
type Limiter struct {
	mu      sync.Mutex
	limits  Limits
	now     func() time.Time // the clock, replaceable in tests
	buckets map[string]*bucket
}

// New returns a limiter at the given budget. An unusable budget panics: a
// caller that got here has already validated it, and a limiter with no budget
// would either refuse everything or allow everything silently.
func New(l Limits) *Limiter {
	if !l.Valid() {
		panic("quota: invalid limits")
	}
	return &Limiter{limits: l, now: time.Now, buckets: map[string]*bucket{}}
}

// SetLimits replaces the budget. Existing buckets keep their tokens up to the
// new burst; the clamp happens here, under the same lock as Allow, so a budget
// that shrinks takes effect at once - even when the next request arrives at the
// same timestamp - and one that grows does not hand out a windfall.
func (l *Limiter) SetLimits(lm Limits) {
	if !lm.Valid() {
		return
	}
	l.mu.Lock()
	l.limits = lm
	burst := float64(lm.Burst)
	for _, b := range l.buckets {
		if b.tokens > burst {
			b.tokens = burst
		}
	}
	l.mu.Unlock()
}

// Limits returns the budget in force.
func (l *Limiter) Limits() Limits {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.limits
}

// Allow spends one token from sender's bucket. When the bucket is empty the
// request is refused and the answer says how long until a token is available,
// so the refusal can carry a Retry-After the sender can act on.
func (l *Limiter) Allow(sender string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	// The clock is read under the lock: SetLimits clamps buckets under the same
	// lock, so a reading taken outside could decide on a stale budget.
	now := l.now()
	b := l.buckets[sender]
	if b == nil {
		b = &bucket{tokens: float64(l.limits.Burst), last: now}
		l.buckets[sender] = b
	}
	burst := float64(l.limits.Burst)
	if elapsed := now.Sub(b.last); elapsed > 0 {
		b.tokens += elapsed.Seconds() * float64(l.limits.Rate)
		b.last = now
	}
	// Clamp on every request, whatever the elapsed time. A lowered burst must
	// not be spendable merely because the next request shares the timestamp.
	if b.tokens > burst {
		b.tokens = burst
	}
	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	wait := time.Duration((1 - b.tokens) / float64(l.limits.Rate) * float64(time.Second))
	if wait < time.Millisecond {
		wait = time.Millisecond
	}
	return false, wait
}

// Prune drops buckets that have been idle long enough to be full again: such a
// bucket is indistinguishable from a new one, so forgetting it changes nothing
// a sender can observe and keeps the map from growing with departed peers.
func (l *Limiter) Prune() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	full := time.Duration(float64(l.limits.Burst) / float64(l.limits.Rate) * float64(time.Second))
	removed := 0
	for k, b := range l.buckets {
		if now.Sub(b.last) >= full {
			delete(l.buckets, k)
			removed++
		}
	}
	return removed
}

// NewWithClock is New with the clock the buckets read. It exists so a test can
// make a burst happen at one instant instead of racing the wall clock; the
// daemon uses New.
func NewWithClock(l Limits, now func() time.Time) *Limiter {
	if !l.Valid() {
		panic("quota: invalid limits")
	}
	return &Limiter{limits: l, now: now, buckets: map[string]*bucket{}}
}
