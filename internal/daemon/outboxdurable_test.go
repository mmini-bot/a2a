//go:build !windows

// Directory syncs are only made (and can only fail) where a directory can be
// synced; see internal/fsutil/syncdir_windows.go.

package daemon

import (
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/store"
)

func sendRequest(text string) *http.Request {
	return httptest.NewRequest(http.MethodPost, "/v1/send", strings.NewReader(`{"to":"b","text":"`+text+`"}`))
}

// The outbox row's rename lands, then its directory sync fails. The message is
// queued - a restart will load it and send it - so the caller must get the
// answer a successful send gets, not disk_low, which would tell it nothing was
// queued; and the daemon says once, at WARN, that the row is not proven
// durable.
//
// Expected to fail on the code before the fix: apiSend answered disk_low
// ("outbox commit failed") while the row was on disk.
func TestSendWhoseOutboxRowLandedButIsNotProvenDurableIsQueued(t *testing.T) {
	pr := newSyncPair(t)
	a := pr.a
	logs := &lockedBuffer{}
	a.log = slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))

	restore := fsutil.InjectDirSyncFailure(filepath.Join(a.dataDir, "state", "outbox"),
		errors.New("simulated: the directory sync failed after the rename"))
	out, err := a.apiSend(sendRequest("queued but not proven durable"))
	restore()

	// (a) the answer of a successful send
	if err != nil {
		t.Fatalf("apiSend answered %v; the row is on disk, so the message is queued", err)
	}
	resp, ok := out.(*localapi.SendResponse)
	if !ok || resp.MsgID == "" || resp.State != "QUEUED" {
		t.Fatalf("apiSend answered %+v; want a queued message with its id", out)
	}
	// (b) a restart loads the row
	fresh, err := store.ReadOnly(a.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := fresh.GetOut(resp.MsgID); !ok {
		t.Errorf("a store opened fresh from the data directory does not hold message %s", resp.MsgID)
	}
	if _, ok := a.st.GetOut(resp.MsgID); !ok {
		t.Errorf("the running store does not hold message %s", resp.MsgID)
	}
	// (c) one WARN naming the message and the durability failure
	var warns []string
	for _, l := range strings.Split(logs.String(), "\n") {
		if strings.Contains(l, "level=WARN") && strings.Contains(l, resp.MsgID) && strings.Contains(l, "durab") {
			warns = append(warns, l)
		}
	}
	if len(warns) != 1 {
		t.Errorf("want one WARN naming %s and the durability failure, got %d:\n%s", resp.MsgID, len(warns), logs.String())
	} else {
		t.Logf("WARN: %s", warns[0])
	}
}

// A genuine write failure, before the rename: nothing is queued, the answer is
// still disk_low, and no row exists in memory or on disk.
//
// Expected to PASS on the code before the fix, and must keep passing.
func TestSendWhoseOutboxWriteFailedBeforeTheRenameIsDiskLow(t *testing.T) {
	pr := newSyncPair(t)
	a := pr.a
	restore := fsutil.InjectFileSyncFailure(filepath.Join(a.dataDir, "state", "outbox"),
		errors.New("simulated: the disk did not take the row"))
	_, err := a.apiSend(sendRequest("never queued"))
	restore()
	var le *localapi.Error
	if !errors.As(err, &le) || le.Code != localapi.CodeDiskLow {
		t.Fatalf("apiSend answered %v; want disk_low", err)
	}
	if rows := a.st.ListOut(nil); len(rows) != 0 {
		t.Errorf("the running store holds %d row(s) after a failed send", len(rows))
	}
	fresh, err := store.ReadOnly(a.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if rows := fresh.ListOut(nil); len(rows) != 0 {
		t.Errorf("a fresh store loads %d row(s) after a failed send", len(rows))
	}
}
