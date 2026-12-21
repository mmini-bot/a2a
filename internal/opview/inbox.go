package opview

// The inbox is a view of the store, not the daemon's private opinion: the
// object `a2a inbox --json` prints and the rows the MCP adapter hands a model
// are built here once. A second projection would be a second answer to the
// same question, and "the model sees different fields than the operator" is
// exactly the silent break this file exists to prevent.

import (
	"time"

	"github.com/mmini-bot/a2a/internal/agenttok"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/store"
)

// InboxItem projects one stored message into the inbox object.
func InboxItem(r *store.InRecord) localapi.Message {
	m := localapi.Message{MsgID: r.MsgID, From: r.From, FromAgent: r.FromAgent, ToAgent: r.ToAgent, Kind: string(r.Kind),
		ContentType: r.ContentType, Text: string(r.Plaintext), State: string(r.State), CorrelationID: r.CorrelationID,
		InReplyTo: r.InReplyTo, CreatedAt: r.CreatedAt, Deadline: ids.Format(r.Deadline), DuplicateOf: r.DuplicateOf,
		AttemptsSeen: r.AttemptsSeen, BlobError: r.BlobError, BlobVerified: r.BlobVerifiedAt}
	for _, b := range r.BlobRefs {
		m.Blobs = append(m.Blobs, localapi.BlobRef{Hash: b.Hash, Size: b.Size, ContentType: b.ContentType, Name: b.Name})
	}
	return m
}

// InboxFilter is the inbox's own filter. The caller resolves the agent it
// reads for - the operator when it named none - and this decides which rows
// that agent may see. Receipts and rejected rows are never inbox rows.
func InboxFilter(agent string, all bool, now time.Time) func(*store.InRecord) bool {
	return func(m *store.InRecord) bool {
		if !envelope.OrdinaryStored(m.Envelope, m.Kind) || m.Kind == envelope.KindReceipt || m.Rejected {
			return false
		}
		if agent != "" && m.ToAgent != "" && m.ToAgent != agent {
			return false
		}
		return all || m.State == envelope.RxAvailable && now.Before(m.Deadline)
	}
}

// StaleRows is the `inbox --stale` answer: messages delivered and never read,
// older than the backlog threshold, oldest first. The operator sees every
// queue; a named agent sees its own rows plus the node-wide ones, the same
// scope rule the inbox itself applies.
func StaleRows(rows []*store.InRecord, agent string, threshold time.Duration, now time.Time) []localapi.Message {
	res := []localapi.Message{}
	for _, w := range WaitingRows(rows, now) {
		if w.Age < threshold {
			continue
		}
		m := w.Row
		if agent != "" && agent != agenttok.OperatorAgent && m.ToAgent != "" && m.ToAgent != agent {
			continue
		}
		item := InboxItem(m)
		item.ReadableAt = ids.Format(w.Readable)
		item.AgeS = int64(w.Age / time.Second)
		res = append(res, item)
	}
	return res
}
