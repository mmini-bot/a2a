package hub

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"encoding/json"
	"errors"
	"sort"
	"time"
)

const (
	// MaxPageEntries bounds records examined, including expired entries.
	MaxPageEntries = 16
	// MaxPageBytes bounds the raw bytes copied before base64 encoding.
	// A single admissible envelope must always fit.
	MaxPageBytes = 2 * MaxEnvelopeBytes
	// MaxCursorBytes bounds the opaque token on both sides of the wire.
	MaxCursorBytes = 512
)

var (
	ErrCursor           = errors.New("hub: invalid mailbox cursor")
	ErrCursorOwner      = errors.New("hub: cursor belongs to another recipient")
	ErrLimit            = errors.New("hub: page limit must be positive")
	errIndexUnavailable = errors.New("hub: mailbox index unavailable")
)

// Page advances by records examined, independently of what the recipient
// can verify. Even an empty page can have a continuation.
type Page struct {
	Envelopes  []json.RawMessage
	NextCursor string
}

type cursor struct {
	Recipient string
	Sequence  uint64
	LegacyKey string `json:",omitempty"`
}

func compareRecords(a, b record) int {
	return cmp.Or(cmp.Compare(a.Sequence, b.Sequence), cmp.Compare(a.legacyKey, b.legacyKey))
}

// List is the legacy, whole-mailbox read. It shares the per-owner index
// and uses the admission caps instead of the smaller page budgets.
func (m *Mailbox) List(recipient string, now time.Time) ([]json.RawMessage, error) {
	page, err := m.list(recipient, now, MaxEnvelopesPerRecipient, MaxBytesPerRecipient, "")
	return page.Envelopes, err
}

// ListPage resumes strictly after the last examined deposit. Acks and
// expiry can remove that deposit without moving the continuation point.
func (m *Mailbox) ListPage(recipient string, now time.Time, limit int, after string) (Page, error) {
	if limit <= 0 {
		return Page{}, ErrLimit
	}
	return m.list(recipient, now, min(limit, MaxPageEntries), MaxPageBytes, after)
}

func (m *Mailbox) list(recipient string, now time.Time, limit, budget int, after string) (Page, error) {
	if !safeID(recipient) {
		return Page{}, ErrBadEnvelope
	}
	var c cursor
	if after != "" {
		if len(after) > MaxCursorBytes {
			return Page{}, ErrCursor
		}
		b, err := base64.RawURLEncoding.DecodeString(after)
		// A position has exactly one of the new sequence or old file key.
		if err != nil || json.Unmarshal(b, &c) != nil || (c.Sequence != 0) == (c.LegacyKey != "") {
			return Page{}, ErrCursor
		}
		if c.Recipient != recipient {
			return Page{}, ErrCursorOwner
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.loaded {
		return Page{}, errIndexUnavailable
	}
	queue := m.recs[recipient]
	if after != "" {
		key := record{Sequence: c.Sequence, legacyKey: c.LegacyKey}
		start := sort.Search(len(queue), func(i int) bool { return compareRecords(queue[i], key) > 0 })
		queue = queue[start:]
	}
	var page Page
	i := 0
	for i < len(queue) && i < limit {
		r := &queue[i]
		if now.Before(r.Deadline) {
			if len(r.Envelope) > budget {
				break
			}
			page.Envelopes = append(page.Envelopes, bytes.Clone(r.Envelope))
			budget -= len(r.Envelope)
		}
		i++
	}
	if i < len(queue) {
		last := &queue[i-1]
		b, err := json.Marshal(cursor{recipient, last.Sequence, last.legacyKey})
		if err != nil {
			return Page{}, err
		}
		page.NextCursor = base64.RawURLEncoding.EncodeToString(b)
	}
	return page, nil
}
