//go:build !windows

// Directory syncs are only made (and can only fail) where a directory can be
// synced; see internal/fsutil/syncdir_windows.go.

package daemon

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"a2a/internal/fsutil"
)

// The inbox row's file is renamed into place, then the sync of its directory
// fails, so the write reports an error although the row is on disk. The
// receiver must answer retry-later and expose nothing to agents, and the data
// directory must never hold a runnable task without its claim: a restart
// would load the row, and without the claim a retry under a new message ID
// would become a second task.
//
// Expected to fail on the code before the fix: acceptInboundChecked took the
// claim back (tx.DeleteIdem) when the row write failed, so the row stayed on
// disk with no claim behind it.
func TestIdempotencyRowOnDiskButNotDurableKeepsItsClaim(t *testing.T) {
	pr := newSyncPair(t)
	a, b := pr.a, pr.b
	const key = "report-after-rename"
	m1 := sendKeyed(t, a, "b", "the task", key)
	inboxDir := filepath.Join(b.dataDir, "state", "inbox", "a")

	restore := fsutil.InjectDirSyncFailure(inboxDir, errors.New("simulated: the directory sync failed after the rename"))
	ans := b.acceptInbound("a", wrapFor(t, a, m1), pathPushedByPeer)
	restore()

	// The window under test was reached: the row's file is on disk.
	rows, _ := filepath.Glob(filepath.Join(inboxDir, "*.json"))
	if len(rows) != 1 {
		t.Fatalf("setup: want the row's file renamed into place, found %d file(s) in %s", len(rows), inboxDir)
	}
	if ans.Status == "accepted" || !answerIsRetryable(ans) {
		t.Errorf("the sender was answered %q (%s); a commit that is not durable must be a retry-later answer", ans.Status, ans.Reason)
	}
	if n := agentVisible(t, b); n != 0 {
		t.Errorf("the local API offers %d message(s) to agents before the commit is complete", n)
	}
	if got := runnableFrom(b, "a"); len(got) != 0 {
		t.Errorf("the running receiver holds %d runnable record(s) before the commit is complete", len(got))
	}
	assertNoRunnableRowWithoutClaim(t, b.dataDir)

	// Once writes are durable again the sender's retry of the same message is
	// accepted, and it is the one task, with its claim.
	ans = b.acceptInbound("a", wrapFor(t, a, m1), pathPushedByPeer)
	if ans.Status != "accepted" {
		t.Fatalf("the retry was answered %q (%s), want accepted", ans.Status, ans.Reason)
	}
	if got := runnableFrom(b, "a"); len(got) != 1 || got[0].MsgID != m1 {
		t.Errorf("want exactly one runnable task (%s) after the retry, got %d", m1, len(got))
	}
	if ir, ok := claimOf(b, "a", key); !ok || ir.MsgID != m1 {
		t.Errorf("the claim should belong to %s, got %+v (present: %v)", m1, ir, ok)
	}
	assertNoRunnableRowWithoutClaim(t, b.dataDir)
	if _, err := os.Stat(filepath.Join(b.dataDir, "state", "idem", "a")); err != nil {
		t.Errorf("the claim directory is missing: %v", err)
	}
}
