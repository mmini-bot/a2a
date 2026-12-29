package delegationintents

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"

	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/store"
)

func TestS11EvidenceUnsyncedRetryAndDurableView(t *testing.T) {
	f := newS11Fixture(t)
	msgID := ids.UUIDv7()
	row := &store.OutRecord{MsgID: msgID, Peer: "r1", Kind: envelope.KindProtected,
		IdempotencyKey: ids.UUIDv7(), State: envelope.Accepted, Deadline: f.now}
	row.Receipts = []json.RawMessage{json.RawMessage(`{"v":1}`)}
	if err := f.mgr.Outbox().PutOut(row); err != nil {
		t.Fatal(err)
	}
	restore := fsutil.InjectDirSyncFailure(filepath.Join(f.dir, "state", "outbox"), errors.New("injected outbox dir sync failure"))
	cleared, err := f.mgr.UpdateProtectedRow(msgID, func(r *store.OutRecord) error {
		r.Evidence = append(r.Evidence, json.RawMessage(`{"v":2}`))
		return nil
	})
	if err != nil || cleared {
		t.Fatalf("UpdateProtectedRow during failure = cleared:%v err:%v", cleared, err)
	}
	if !f.mgr.HasUnsynced(msgID) {
		t.Fatal("ErrNotDurable did not register an evidenceUnsynced marker")
	}
	durable, ok := f.mgr.GetRow(msgID)
	if !ok || len(durable.Evidence) != 0 || len(durable.Receipts) != 1 {
		t.Fatalf("E-visible durable row exposed the unconfirmed receipt: %+v ok=%v", durable, ok)
	}
	// E reports outstanding while the marker exists and the retry still fails.
	if out, err := f.mgr.ReconcileEvidence(); err != nil || !out {
		t.Fatalf("E with unsynced marker = outstanding:%v err:%v", out, err)
	}
	restore()
	// Retry rewrites with SyncOut and clears the marker, then the durable view
	// includes the evidence.
	if clearedAny, err := f.mgr.RetryUnsynced(); err != nil || !clearedAny {
		t.Fatalf("RetryUnsynced = cleared:%v err:%v", clearedAny, err)
	}
	if f.mgr.HasUnsynced(msgID) {
		t.Fatal("marker remained after retry")
	}
	durable, _ = f.mgr.GetRow(msgID)
	if len(durable.Evidence) != 1 {
		t.Fatalf("durable row after retry evidence=%d", len(durable.Evidence))
	}
	// A later successful full-row write clears covered older markers.
	restore = fsutil.InjectDirSyncFailure(filepath.Join(f.dir, "state", "outbox"), errors.New("injected again"))
	_, _ = f.mgr.UpdateProtectedRow(msgID, func(r *store.OutRecord) error {
		r.Evidence = append(r.Evidence, json.RawMessage(`{"v":3}`))
		return nil
	})
	restore()
	if !f.mgr.HasUnsynced(msgID) {
		t.Fatal("second failure did not register marker")
	}
	if _, err := f.mgr.UpdateProtectedRow(msgID, func(r *store.OutRecord) error {
		r.Evidence = append(r.Evidence, json.RawMessage(`{"v":4}`))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if f.mgr.HasUnsynced(msgID) {
		t.Fatal("successful full-row write left covered marker")
	}
	if out, err := f.mgr.ReconcileEvidence(); err != nil || out {
		t.Fatalf("E after retry = outstanding:%v err:%v", out, err)
	}
}
