//go:build !windows

// Directory syncs are only made (and can only fail) where a directory can be
// synced; see internal/fsutil/syncdir_windows.go.

package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/fsutil"
)

func testRow(id string) *OutRecord {
	o := &OutRecord{MsgID: id, Peer: "b", Kind: envelope.KindText, CreatedAt: "2026-11-28T00:00:00.000Z",
		Deadline: time.Now().Add(time.Hour), Envelope: json.RawMessage(`{}`)}
	o.SetState(envelope.Queued, "test")
	return o
}

var errSimulated = errors.New("simulated: the directory sync failed after the rename")

// An outbox row whose rename landed but whose directory sync failed is in
// place: PutOut says so with ErrNotDurable, the running store holds it, and a
// store opened fresh from the same directory loads it.
//
// Expected to fail on the code before the fix: PutOut returned the plain
// write error and left the row out of memory, although its file was on disk.
func TestPutOutReportsNotDurableWhenTheRenameLanded(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	restore := fsutil.InjectDirSyncFailure(filepath.Join(dir, "state", "outbox"), errSimulated)
	err = st.PutOut(testRow("m1"))
	restore()
	if !errors.Is(err, ErrNotDurable) || !errors.Is(err, errSimulated) {
		t.Fatalf("PutOut = %v; want ErrNotDurable carrying the sync failure", err)
	}
	if _, ok := st.GetOut("m1"); !ok {
		t.Errorf("the running store does not hold a row whose file is on disk")
	}
	fresh, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := fresh.GetOut("m1"); !ok {
		t.Errorf("a store opened fresh from the same directory does not load the row")
	}
}

// The same for UpdateOut: the new state is on disk, in memory, and loaded by
// a fresh store.
//
// Expected to fail on the code before the fix, for the same reason.
func TestUpdateOutReportsNotDurableWhenTheRenameLanded(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.PutOut(testRow("m1")); err != nil {
		t.Fatal(err)
	}
	restore := fsutil.InjectDirSyncFailure(filepath.Join(dir, "state", "outbox"), errSimulated)
	err = st.UpdateOut("m1", func(r *OutRecord) error { r.SetState(envelope.Accepted, "test"); return nil })
	restore()
	if !errors.Is(err, ErrNotDurable) {
		t.Fatalf("UpdateOut = %v; want ErrNotDurable", err)
	}
	if o, _ := st.GetOut("m1"); o.State != envelope.Accepted {
		t.Errorf("the running store shows %s, want the state that is on disk, ACCEPTED", o.State)
	}
	fresh, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if o, _ := fresh.GetOut("m1"); o == nil || o.State != envelope.Accepted {
		t.Errorf("a fresh store loads %+v, want the row in state ACCEPTED", o)
	}
}

// A write that fails before its rename leaves nothing: the error is the plain
// one, not ErrNotDurable, and no row exists in memory or on disk.
//
// Expected to PASS on the code before the fix, and must keep passing.
func TestPutOutThatFailsBeforeTheRenameIsAPlainError(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	restore := fsutil.InjectFileSyncFailure(filepath.Join(dir, "state", "outbox"), errSimulated)
	err = st.PutOut(testRow("m1"))
	restore()
	if err == nil || errors.Is(err, ErrNotDurable) {
		t.Fatalf("PutOut = %v; want a plain error", err)
	}
	if _, ok := st.GetOut("m1"); ok {
		t.Errorf("a row whose write failed before the rename is in the running store")
	}
	if _, err := os.Stat(filepath.Join(dir, "state", "outbox", "m1.json")); err == nil {
		t.Errorf("a row whose write failed before the rename is on disk")
	}
}
