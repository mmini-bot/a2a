package quota

import (
	"testing"
	"time"
)

// The budget the signed configuration carries when it says nothing: 50 per
// second, 200 at once.
func TestDefaultBudgetIsFiftyPerSecondBurstTwoHundred(t *testing.T) {
	d := Default()
	if d.Rate != 50 || d.Burst != 200 {
		t.Fatalf("default budget is %+v, want 50/s burst 200", d)
	}
	if !d.Valid() {
		t.Fatalf("the default budget is not valid")
	}
	for _, bad := range []Limits{{0, 200}, {50, 0}, {-1, 200}, {50, -1}, {1 << 20, 200}, {50, 1 << 21}} {
		if bad.Valid() {
			t.Fatalf("limits %+v were accepted; a signed document carrying them would install a budget nobody can read", bad)
		}
	}
}

// The 201st request in one burst is refused, and the refusal says when a token
// comes back rather than leaving the sender to guess.
func TestBurstOfTwoHundredAndTheTwoHundredFirstIsRefused(t *testing.T) {
	l := New(Default())
	clock := time.Unix(1_700_000_000, 0)
	l.now = func() time.Time { return clock }
	for i := 1; i <= DefaultBurst; i++ {
		ok, _ := l.Allow("b")
		if !ok {
			t.Fatalf("request %d of the burst was refused; the burst is %d", i, DefaultBurst)
		}
	}
	ok, wait := l.Allow("b")
	if ok {
		t.Fatalf("request %d was allowed; the burst is %d", DefaultBurst+1, DefaultBurst)
	}
	if wait <= 0 || wait > time.Second/time.Duration(DefaultRate)+time.Millisecond {
		t.Fatalf("refusal waits %v; at 50/s the next token is due in about 20ms", wait)
	}
	// One token refills in 20ms at 50/s: after that the same sender is served.
	clock = clock.Add(20 * time.Millisecond)
	if ok, _ := l.Allow("b"); !ok {
		t.Fatalf("still refused 20ms later, when a token must have refilled")
	}
}

// Tokens refill at the configured rate, and the bucket never holds more than
// the burst, however long the sender has been idle.
func TestRefillIsCappedAtTheBurst(t *testing.T) {
	l := New(Limits{Rate: 10, Burst: 5})
	clock := time.Unix(1_700_000_000, 0)
	l.now = func() time.Time { return clock }
	for i := 0; i < 5; i++ {
		if ok, _ := l.Allow("b"); !ok {
			t.Fatalf("request %d refused inside the burst", i+1)
		}
	}
	if ok, _ := l.Allow("b"); ok {
		t.Fatalf("a sixth request was allowed with a burst of five")
	}
	// Whatever the idle time, the bucket refills to the burst and no further.
	clock = clock.Add(time.Hour)
	n := 0
	for n < 100 {
		ok, _ := l.Allow("b")
		if !ok {
			break
		}
		n++
	}
	if n != 5 {
		t.Fatalf("after an hour idle a burst of 5 allowed %d requests, want 5", n)
	}
}

// One sender spending its budget does not touch another sender's: the buckets
// are per peer, not one bucket for the listener.
func TestOneSenderAtQuotaDoesNotAffectAnother(t *testing.T) {
	l := New(Default())
	clock := time.Unix(1_700_000_000, 0)
	l.now = func() time.Time { return clock }
	for i := 0; i < DefaultBurst; i++ {
		l.Allow("hammer")
	}
	if ok, _ := l.Allow("hammer"); ok {
		t.Fatalf("the hammering sender was served past its burst")
	}
	for i := 0; i < 100; i++ {
		if ok, _ := l.Allow("quiet"); !ok {
			t.Fatalf("a second sender was refused at request %d because another sender was at quota", i+1)
		}
	}
}

// A budget installed from a signed document takes effect for the next request,
// and a shrunken one is not overridden by tokens a bucket already held.
func TestSetLimitsTakesEffectAtOnce(t *testing.T) {
	l := New(Default())
	clock := time.Unix(1_700_000_000, 0)
	l.now = func() time.Time { return clock }
	l.SetLimits(Limits{Rate: 1, Burst: 2})
	if got := l.Limits(); got != (Limits{Rate: 1, Burst: 2}) {
		t.Fatalf("limits are %+v after SetLimits", got)
	}
	if ok, _ := l.Allow("b"); !ok {
		t.Fatalf("first request of a burst of two refused")
	}
	if ok, _ := l.Allow("b"); !ok {
		t.Fatalf("second request of a burst of two refused")
	}
	if ok, _ := l.Allow("b"); ok {
		t.Fatalf("third request allowed with a burst of two")
	}
	// An invalid budget is refused, not installed.
	l.SetLimits(Limits{Rate: 0, Burst: 0})
	if got := l.Limits(); got != (Limits{Rate: 1, Burst: 2}) {
		t.Fatalf("an invalid budget replaced the valid one: %+v", got)
	}
}

// A batch thirteen fix: a lowered burst is clamped at the same instant, not
// only when time has passed. A bucket holding a full old burst must not be
// spendable after the budget shrinks just because the next request shares the
// timestamp.
func TestLoweredBurstIsClampedAtTheSameInstant(t *testing.T) {
	l := New(Default()) // burst 200
	clock := time.Unix(1_700_000_000, 0)
	l.now = func() time.Time { return clock }
	// Create a bucket at the default burst and spend one token: 199 left.
	if ok, _ := l.Allow("b"); !ok {
		t.Fatalf("the first request was refused")
	}
	// Lower the burst to 3 without advancing the clock.
	l.SetLimits(Limits{Rate: 1, Burst: 3})
	allowed := 0
	for i := 0; i < 10; i++ {
		if ok, _ := l.Allow("b"); ok {
			allowed++
		}
	}
	if allowed != 3 {
		t.Fatalf("after lowering the burst to 3 at the same instant, %d request(s) were allowed; want exactly 3", allowed)
	}
	// A bucket created after the change starts at the new burst, never the old.
	if ok, _ := l.Allow("fresh"); !ok {
		t.Fatalf("a fresh sender was refused its first token")
	}
}

// Pruning drops only buckets that are full again, so it can never hand a
// sender a budget it had already spent.
func TestPruneDropsOnlyBucketsThatAreFullAgain(t *testing.T) {
	l := New(Limits{Rate: 10, Burst: 20})
	clock := time.Unix(1_700_000_000, 0)
	l.now = func() time.Time { return clock }
	l.Allow("spent")
	clock = clock.Add(time.Second) // 10 tokens back of 20: not full
	if n := l.Prune(); n != 0 {
		t.Fatalf("pruned %d bucket(s) that were not full again", n)
	}
	clock = clock.Add(10 * time.Second)
	if n := l.Prune(); n != 1 {
		t.Fatalf("pruned %d bucket(s), want the one full bucket", n)
	}
}
