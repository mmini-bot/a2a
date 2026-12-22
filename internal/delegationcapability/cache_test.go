package delegationcapability

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	x "github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/ids"
)

func lookup(c *Cache, r QualifyRequest) *Acceptance {
	a, ok := c.Get(r.Query, r.ExpectedReceiver, r.ExpectedRequester, r.Requirement, r.Heads, r.Trusted)
	if ok != (a != nil) {
		panic("inconsistent cache result")
	}
	return a
}

func TestCacheScope(t *testing.T) {
	c := &Cache{}
	r := fixture(t, nil)
	a := accept(t, r)
	if err := c.Put(a, r.Trusted); err != nil {
		t.Fatal(err)
	}
	a.Domain = "edited"
	r.Query.Challenge = strings.Repeat("e", 64)
	hit := lookup(c, r)
	if hit == nil || hit.Domain != r.Query.Domain {
		t.Fatal(hit)
	}
	hit.Protection = "observe"
	if lookup(c, r).Protection != r.Requirement.Protection {
		t.Fatal("mutable cache entry")
	}
	for name, edit := range map[string]func(*QualifyRequest){
		"domain":        func(r *QualifyRequest) { r.Query.Domain = "other" },
		"receiver":      func(r *QualifyRequest) { r.Query.To = "other"; r.ExpectedReceiver = "other" },
		"requester":     func(r *QualifyRequest) { r.Query.From = "other"; r.ExpectedRequester = "other" },
		"expected":      func(r *QualifyRequest) { r.ExpectedReceiver = "other" },
		"subject":       func(r *QualifyRequest) { r.Query.SubjectAgent = "other" },
		"represented":   func(r *QualifyRequest) { r.Query.RepresentedAgent = "other" },
		"destination":   func(r *QualifyRequest) { r.Query.DestinationAgent = "other" },
		"operation":     func(r *QualifyRequest) { r.Query.Operation = "send.task"; r.Query.MessageKind = "msg.task" },
		"kind":          func(r *QualifyRequest) { r.Query.MessageKind = "msg.task" },
		"policy":        func(r *QualifyRequest) { r.Heads.PolicySeq++ },
		"roster":        func(r *QualifyRequest) { r.Heads.RosterSeq++ },
		"policy digest": func(r *QualifyRequest) { r.Heads.PolicyDigest = r.Heads.RosterDigest },
		"roster digest": func(r *QualifyRequest) { r.Heads.RosterDigest = r.Heads.PolicyDigest },
		"mode":          func(r *QualifyRequest) { r.Requirement.Protection = "required-bounded" },
		"freshness":     func(r *QualifyRequest) { r.Requirement.Freshness = "bounded" },
		"protocol":      func(r *QualifyRequest) { r.Requirement.ProtocolVersion++ },
		"credential":    func(r *QualifyRequest) { r.Requirement.CredentialVersion++ },
		"clock":         func(r *QualifyRequest) { r.Trusted.Uncertainty = 3 * time.Second },
		"zero created":  func(r *QualifyRequest) { r.Query.CreatedAt = ids.Format(time.Time{}) },
		"query":         func(r *QualifyRequest) { r.Query = nil },
	} {
		t.Run(name, func(t *testing.T) {
			changed := r
			q := *r.Query
			changed.Query = &q
			edit(&changed)
			if lookup(c, changed) != nil {
				t.Fatal("unexpected cache hit")
			}
		})
	}
	for _, bad := range []*Acceptance{nil, {}, a, hit, {CacheKey: hit.Key(), Requirement: r.Requirement, ExpiresAt: hit.ExpiresAt, NotAfter: hit.NotAfter, IssuedAt: hit.IssuedAt}} {
		if !errors.Is(c.Put(bad, r.Trusted), ErrInvalid) {
			t.Fatal("accepted invalid entry")
		}
	}
}

func TestCacheBounds(t *testing.T) {
	for _, offset := range []time.Duration{0, -2 * time.Second} {
		c := NewCache()
		r := fixture(t, nil)
		r.Trusted.Now = epoch.Add(offset)
		a := accept(t, r)
		if err := c.Put(a, r.Trusted); err != nil {
			t.Fatal(err)
		}
		r.Trusted.Now = epoch.Add(time.Second)
		if err := c.Put(a, r.Trusted); err != nil {
			t.Fatal(err)
		}
		r.Trusted.Now = a.ExpiresAt.Add(-r.Trusted.Uncertainty - 1)
		if lookup(c, r) == nil {
			t.Fatal("early expiration")
		}
		r.Trusted.Now = r.Trusted.Now.Add(1)
		if lookup(c, r) != nil || len(c.entries) != 0 || !errors.Is(c.Put(a, r.Trusted), ErrExpired) {
			t.Fatal("expiration boundary")
		}
	}
}

func TestCapacityAndInvalidation(t *testing.T) {
	c := NewCache()
	for i := range 256 {
		r := fixture(t, nil, fmt.Sprintf("domain-%d", i))
		if err := c.Put(accept(t, r), r.Trusted); err != nil {
			t.Fatal(err)
		}
	}
	r := fixture(t, nil)
	a := accept(t, r)
	if !errors.Is(c.Put(a, r.Trusted), ErrCacheFull) {
		t.Fatal("capacity")
	}
	other := fixture(t, nil, "domain-0")
	b := accept(t, other)
	if err := c.Put(b, r.Trusted); err != nil {
		t.Fatal(err)
	}
	c.Invalidate(b.Key())
	if lookup(c, other) != nil || len(c.entries) != 255 {
		t.Fatal("targeted invalidation")
	}
	if err := c.Put(a, r.Trusted); err != nil {
		t.Fatal(err)
	}
	// At the exact upper time bound all 256 old entries are expired.
	next := fixture(t, func(v *x.Capability) {
		v.IssuedAt = ids.Format(a.NotAfter)
		v.NotAfter = ids.Format(a.NotAfter.Add(time.Minute))
	}, "next")
	next.Trusted.Now = a.NotAfter.Add(-next.Trusted.Uncertainty)
	if err := c.Put(accept(t, next), next.Trusted); err != nil || len(c.entries) != 1 {
		t.Fatalf("reclaim expired entries: %v, size %d", err, len(c.entries))
	}
	for _, clearCache := range []func(){c.InvalidateHeads, c.InvalidateAll} {
		if err := c.Put(a, r.Trusted); err != nil {
			t.Fatal(err)
		}
		clearCache()
		if lookup(c, r) != nil || len(c.entries) != 0 {
			t.Fatal("clear")
		}
	}
}

func TestConcurrentCache(t *testing.T) {
	c := NewCache()
	r := fixture(t, nil)
	a := accept(t, r)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for i := range 50 {
				if err := c.Put(a, r.Trusted); err != nil {
					t.Error(err)
				}
				lookup(c, r)
				c.Invalidate(a.Key())
				if i%5 == 0 {
					c.InvalidateHeads()
				}
			}
		})
	}
	wg.Wait()
}
