package delegationchallenge

import (
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"
)

func issue(t *testing.T, m *Manager, now time.Time) string {
	t.Helper()
	c, err := m.Issue(now, "intent")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func check(t *testing.T, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestClaim(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		name    string
		at      time.Time
		binding string
		want    error
	}{
		{"last instant", now.Add(5*time.Second - 1), "intent", nil},
		{"deadline", now.Add(5 * time.Second), "intent", ErrExpired},
		{"late", now.Add(6 * time.Second), "intent", ErrExpired},
		{"rollback", now.Add(-1), "intent", ErrExpired},
		{"wrong", now, "Intent", ErrBinding},
		{"empty", now, "", ErrInvalid},
		{"oversized", now, strings.Repeat("x", 4097), ErrInvalid},
		{"zero", time.Time{}, "intent", ErrInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := New()
			if tc.want == ErrInvalid {
				_, err := m.Issue(tc.at, tc.binding)
				check(t, err, ErrInvalid)
			}
			c := issue(t, m, now)
			check(t, m.Claim(c, tc.at, tc.binding), tc.want)
			check(t, m.Claim(c, now, "intent"), ErrUnknown)
			check(t, m.Abandon(c), ErrUnknown)
		})
	}
}

func TestAbandonAndRestart(t *testing.T) {
	now := time.Now()
	m := New()
	c := issue(t, m, now)
	// Restart drops outstanding state, so even an otherwise valid reply fails.
	check(t, New().Claim(c, now, "intent"), ErrUnknown)
	for _, bad := range []string{"", c[:63], c + "0", "A" + c[1:], "g" + c[1:]} {
		check(t, m.Claim(bad, now, "intent"), ErrInvalid)
		check(t, m.Abandon(bad), ErrInvalid)
	}
	check(t, m.Abandon(c), nil)
	check(t, m.Abandon(c), ErrUnknown)
	check(t, m.Claim(c, now, "intent"), ErrUnknown)
}

func TestPrune(t *testing.T) {
	m := New()
	now := time.Now()
	first := issue(t, m, now)
	binding := strings.Repeat("x", 4096)
	second, err := m.Issue(now.Add(1), binding)
	check(t, err, nil)
	if n := m.Prune(time.Time{}); n != 0 {
		t.Fatalf("zero pruned %d", n)
	}
	end := now.Add(5 * time.Second)
	if n := m.Prune(end); n != 1 {
		t.Fatalf("pruned %d", n)
	}
	check(t, m.Claim(first, end, "intent"), ErrUnknown)
	check(t, m.Claim(second, end, binding), nil)
}

func TestConcurrentCapacity(t *testing.T) {
	m := New()
	now := time.Now()
	type result struct {
		c   string
		err error
	}
	results := make(chan result, 32)
	for range 32 {
		go func() {
			for range 129 {
				c, err := m.Issue(now, "intent")
				results <- result{c, err}
			}
		}()
	}
	format := regexp.MustCompile("^[0-9a-f]{64}$")
	seen := make(map[string]bool)
	var last string
	for range 32 * 129 {
		r := <-results
		if r.err != nil {
			check(t, r.err, ErrCapacity)
			continue
		}
		if !format.MatchString(r.c) || seen[r.c] {
			t.Errorf("invalid or duplicate challenge %q", r.c)
		}
		seen[r.c] = true
		last = r.c
	}
	if len(seen) != 4096 {
		t.Fatalf("issued %d", len(seen))
	}
	check(t, m.Claim(last, now, "intent"), nil)
	issue(t, m, now)
	end := now.Add(5 * time.Second)
	issue(t, m, end) // Issue must reclaim expired slots even at capacity.
	if n := m.Prune(end); n != 0 {
		t.Fatalf("Issue left %d expired entries", n)
	}
	if n := m.Prune(end.Add(5 * time.Second)); n != 1 {
		t.Fatalf("pruned %d", n)
	}
	issue(t, m, end.Add(5*time.Second))
}

func TestConcurrentClaim(t *testing.T) {
	m := New()
	now := time.Now()
	c := issue(t, m, now)
	results := make(chan error, 64)
	for range 64 {
		go func() { results <- m.Claim(c, now, "intent") }()
	}
	successes := 0
	for range 64 {
		if err := <-results; err == nil {
			successes++
		} else {
			check(t, err, ErrUnknown)
		}
	}
	if successes != 1 {
		t.Fatalf("%d successful claims", successes)
	}
}
