package store

import (
	"os"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/ids"
)

func TestPurgeRemovesOldFinalOutboxRows(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	old := now.Add(-OutboxRetention - time.Minute)
	recent := now.Add(-OutboxRetention + time.Hour)
	put := func(id string, state envelope.SenderState, at time.Time) {
		r := &OutRecord{
			MsgID: id, Peer: "b", Kind: envelope.KindText,
			CreatedAt: ids.Format(at), Deadline: at.Add(time.Hour), PayloadHash: "p-" + id,
			State: state, History: []Transition{{At: ids.Format(at), State: string(state)}},
			Envelope: []byte(`"x"`),
		}
		if err := st.PutOut(r); err != nil {
			t.Fatalf("put %s: %v", id, err)
		}
	}
	put("old-done", envelope.Done, old)
	put("old-pending", envelope.Queued, old)
	put("recent-done", envelope.Done, recent)
	put("old-fallback", envelope.FailedUndelivered, old)
	if err := st.UpdateOut("old-fallback", func(r *OutRecord) error {
		r.History = nil
		r.OutcomeAt = ids.Format(old)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	res := st.Purge(now)
	if res.Outbox != 2 {
		t.Fatalf("outbox removed = %d, want 2", res.Outbox)
	}
	for _, id := range []string{"old-done", "old-fallback"} {
		if _, ok := st.GetOut(id); ok {
			t.Fatalf("%s still in memory after purge", id)
		}
		if _, err := os.Stat(st.outPath(id)); !os.IsNotExist(err) {
			t.Fatalf("%s file still present: %v", id, err)
		}
	}
	for _, id := range []string{"old-pending", "recent-done"} {
		if _, ok := st.GetOut(id); !ok {
			t.Fatalf("%s was removed, want kept", id)
		}
	}
	if res.Inbox != 0 || res.Idem != 0 {
		t.Fatalf("unexpected other removals: %+v", res)
	}
}

func TestProtectedOutboxPurgeFloors(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Truncate(time.Millisecond)
	// Separate the floors with deliberately distant expirations.
	for _, tc := range []struct {
		name                        string
		state                       envelope.SenderState
		deadline, credential, until time.Duration
	}{
		{"expired", envelope.Expired, 0, time.Minute, DedupWindow},
		{"refused", envelope.Rejected, time.Minute, time.Hour, DedupWindow},
		{"admitted", envelope.Accepted, time.Minute, time.Hour, DedupWindow},
		{"proof", envelope.Expired, DedupWindow + time.Hour, 0, DedupWindow + time.Hour + time.Minute},
		{"credential", envelope.FailedUndelivered, time.Minute, DedupWindow + time.Hour, DedupWindow + time.Hour + time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			row := &OutRecord{MsgID: ids.UUIDv7(), Kind: envelope.KindProtected, State: tc.state, CreatedAt: ids.Format(at.Add(-time.Minute)), Deadline: at.Add(tc.deadline),
				History: []Transition{{At: ids.Format(at), State: string(tc.state)}}, Protected: &ProtectedBinding{CredentialExpiry: at.Add(tc.credential)}}
			if err := st.PutOut(row); err != nil {
				t.Fatal(err)
			}
			if n := st.Purge(at.Add(tc.until)).Outbox; n != 0 {
				t.Fatal("removed at retention bound")
			}
			if n := st.Purge(at.Add(tc.until + time.Millisecond)).Outbox; n != 1 {
				t.Fatal("retained beyond all bounds")
			}
		})
	}
}
