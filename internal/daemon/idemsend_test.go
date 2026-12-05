package daemon

// Local send idempotency (review C19). A retry with the same key must not
// become a second outbox row. Receiver-side (from, idem) dedupe is not what
// these tests exercise.

import (
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/store"
)

func postSend(t *testing.T, n *reachNode, body string) (any, error) {
	t.Helper()
	return n.apiSend(httptest.NewRequest("POST", "/local/v1/send", strings.NewReader(body)))
}

func outboxWithKey(n *reachNode, key string) []*store.OutRecord {
	return n.st.ListOut(func(r *store.OutRecord) bool { return r.IdempotencyKey == key })
}

func TestLocalSendIdempotencyMergesTheRetry(t *testing.T) {
	pr := newSyncPair(t)
	a := pr.a

	first, err := postSend(t, a, `{"to":"b","text":"hello","idempotency_key":"k"}`)
	if err != nil {
		t.Fatalf("first send: %v", err)
	}
	got := first.(*localapi.SendResponse)
	if got.MsgID == "" || got.State == "" {
		t.Fatalf("first send returned %+v", got)
	}
	before, ok := a.st.GetOut(got.MsgID)
	if !ok {
		t.Fatal("first send left no outbox row")
	}

	// Same key, same body: the existing id and status, and still one row.
	second, err := postSend(t, a, `{"to":"b","text":"hello","idempotency_key":"k"}`)
	if err != nil {
		t.Fatalf("retry: %v", err)
	}
	again := second.(*localapi.SendResponse)
	if again.MsgID != got.MsgID || again.State != got.State {
		t.Fatalf("retry = %+v, want id %s state %s", again, got.MsgID, got.State)
	}
	if rows := outboxWithKey(a, "k"); len(rows) != 1 || rows[0].MsgID != got.MsgID {
		t.Fatalf("retry left %d row(s) for k, want the one original", len(rows))
	}

	// A different key is a different message, even with the same text.
	other, err := postSend(t, a, `{"to":"b","text":"hello","idempotency_key":"other"}`)
	if err != nil {
		t.Fatalf("different key: %v", err)
	}
	otherID := other.(*localapi.SendResponse).MsgID
	if otherID == "" || otherID == got.MsgID {
		t.Fatalf("different key returned %q, want a new id", otherID)
	}
	if rows := outboxWithKey(a, "other"); len(rows) != 1 {
		t.Fatalf("different key left %d rows, want 1", len(rows))
	}

	// No key: each send is new, including two identical bodies.
	empty1, err := postSend(t, a, `{"to":"b","text":"hello"}`)
	if err != nil {
		t.Fatalf("empty key: %v", err)
	}
	empty2, err := postSend(t, a, `{"to":"b","text":"hello"}`)
	if err != nil {
		t.Fatalf("second empty key: %v", err)
	}
	e1 := empty1.(*localapi.SendResponse).MsgID
	e2 := empty2.(*localapi.SendResponse).MsgID
	if e1 == "" || e2 == "" || e1 == e2 || e1 == got.MsgID || e2 == got.MsgID {
		t.Fatalf("empty keys returned %q and %q, want two new ids", e1, e2)
	}

	// Same key, different body: original id, a conflict, and the row untouched.
	_, err = postSend(t, a, `{"to":"b","text":"goodbye","idempotency_key":"k"}`)
	var le *localapi.Error
	if err == nil {
		t.Fatal("different body was accepted")
	}
	if !errors.As(err, &le) || le.Code != localapi.CodeConflict || le.MsgID != got.MsgID {
		t.Fatalf("different body: %v, want CONFLICT naming %s", err, got.MsgID)
	}
	if !strings.Contains(le.Message, got.MsgID) {
		t.Fatalf("conflict message %q does not name the original id", le.Message)
	}
	after, ok := a.st.GetOut(got.MsgID)
	if !ok {
		t.Fatal("original row disappeared")
	}
	if after.PayloadHash != before.PayloadHash || string(after.Envelope) != string(before.Envelope) || after.State != before.State {
		t.Fatalf("original row changed: hash %s→%s state %s→%s", before.PayloadHash, after.PayloadHash, before.State, after.State)
	}
	if rows := outboxWithKey(a, "k"); len(rows) != 1 {
		t.Fatalf("conflict left %d rows for k, want 1", len(rows))
	}
}
