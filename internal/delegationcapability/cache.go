package delegationcapability

import (
	"sync"

	"github.com/mmini-bot/a2a/internal/delegationclock"
	"github.com/mmini-bot/a2a/internal/delegationexchange"
	"github.com/mmini-bot/a2a/internal/ids"
)

const maxEntries = 256

type Cache struct {
	mu      sync.Mutex
	entries map[CacheKey]Acceptance
}

func NewCache() *Cache { return &Cache{entries: make(map[CacheKey]Acceptance)} }

func (c *Cache) Put(a *Acceptance, now delegationclock.TrustedTime) error {
	if a == nil || a.original == nil || !a.Requirement.validFor(a.Operation) {
		return ErrInvalid
	}
	copyA := *a
	copyA.original = nil
	if copyA != *a.original {
		return ErrInvalid
	}
	if err := a.checkTime(now); err != nil {
		return err
	}
	// A delayed insertion or reinsertion cannot renew qualification.
	copyA.ExpiresAt = expiry(now.Now, a.ExpiresAt)
	snapshot := copyA
	copyA.original = &snapshot
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entries == nil {
		c.entries = make(map[CacheKey]Acceptance)
	}
	if _, ok := c.entries[a.Key()]; !ok && len(c.entries) >= maxEntries {
		latest := now.Now.UTC().Add(now.Uncertainty)
		for k, v := range c.entries {
			if !latest.Before(v.ExpiresAt) {
				delete(c.entries, k)
			}
		}
		if len(c.entries) >= maxEntries {
			return ErrCacheFull
		}
	}
	c.entries[a.Key()] = copyA
	return nil
}

// Get reuses compatibility for the same action and heads across challenges.
// RequestDigest still identifies the original exchange.
func (c *Cache) Get(q *delegationexchange.CapabilityQuery, receiver, requester string, want Requirement, h Heads, now delegationclock.TrustedTime) (*Acceptance, bool) {
	if q == nil || q.To != receiver || q.From != requester || !want.validFor(q.Operation) {
		return nil, false
	}
	if _, err := q.Digest(); err != nil {
		return nil, false
	}
	created, _ := ids.Parse(q.CreatedAt)
	if created.IsZero() {
		return nil, false
	}
	k := key(q, h)
	c.mu.Lock()
	defer c.mu.Unlock()
	a, ok := c.entries[k]
	if !ok {
		return nil, false
	}
	if err := a.checkTime(now); err != nil {
		if err == ErrExpired {
			delete(c.entries, k)
		}
		return nil, false
	}
	if a.Requirement != want {
		return nil, false
	}
	return &a, true
}

func (c *Cache) Invalidate(k CacheKey) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.entries, k)
}

func (c *Cache) InvalidateAll() {
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.entries)
}

// InvalidateHeads conservatively clears all domains on any head change.
func (c *Cache) InvalidateHeads() { c.InvalidateAll() }
