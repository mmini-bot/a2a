package daemon

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/exchange"
	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/store"
)

func TestPendingForSelectsBoundedFirstBatch(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for i := 0; i < 200; i++ {
		rec := &store.OutRecord{
			MsgID: fmt.Sprintf("m-%03d", i), Peer: "b", Kind: envelope.KindText,
			Deadline: now.Add(time.Hour), Envelope: fixtureEnvelope("a", "b", fmt.Sprintf("m-%03d", i), envelope.KindText),
		}
		rec.SetState(envelope.Queued, "test")
		if err := st.PutOut(rec); err != nil {
			t.Fatal(err)
		}
	}
	n := &Node{st: st, cfg: &config.Config{NodeID: "a"}, log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	first := n.pendingFor("b", true)
	if len(first) != exchange.FirstSyncMaxEnvelopes {
		t.Fatalf("first batch has %d rows, want %d", len(first), exchange.FirstSyncMaxEnvelopes)
	}
	for i, o := range first {
		if want := fmt.Sprintf("m-%03d", i); o.MsgID != want {
			t.Fatalf("first batch row %d is %s, want %s", i, o.MsgID, want)
		}
	}
}

func TestWakeSkipsRowsThatAreAlreadyDue(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Unix(1_700_000_000, 0).UTC()
	row := &store.OutRecord{
		MsgID: "m-due", Peer: "b", Kind: envelope.KindText,
		Deadline: base.Add(3 * time.Hour),
	}
	row.SetState(envelope.Queued, "test")
	if err := st.PutOut(row); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	n := &Node{
		cfg: &config.Config{NodeID: "a"}, st: st,
		log: slog.New(slog.NewTextHandler(&logs, nil)), peers: map[string]*peer{},
	}
	restore := fsutil.InjectDirSyncFailure(filepath.Join(dir, "state", "out"), errors.New("simulated"))
	defer restore()
	n.retryUnexpiredAfterWake(base.Add(2 * time.Hour))
	if logs.Len() > 0 {
		t.Fatalf("wake rewrote an already-due row: %s", logs.String())
	}
	got, ok := st.GetOut("m-due")
	if !ok || !got.NextAttempt.IsZero() {
		t.Fatalf("already-due row changed: %+v", got)
	}
}
