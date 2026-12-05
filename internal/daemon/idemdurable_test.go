//go:build !windows

// Directory syncs are only made (and can only fail) where a directory can be
// synced; see internal/fsutil/syncdir_windows.go.

package daemon

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/mmini-bot/a2a/internal/fsutil"
	"github.com/mmini-bot/a2a/internal/store"
)

// The inbox row's file is renamed into place, then the sync of its directory
// fails, so the write reports an error although the row is on disk. The
// receiver must answer retry-later, and the data directory must never let the
// same piece of work become two tasks: the row and its claim are one file, so
// a retry under a new message ID finds the claim and produces a duplicate, not
// a second runnable task.
//
// The row is visible to agents from the moment its file exists, because that
// is what a restart would load; hiding it in memory while it is on disk is what
// let a retry under a new message ID take the claim over. What the commit
// buys instead is that the row is never acknowledged until the write is
// durable, and that one piece of work stays one task.
//
// Expected to fail on the code before the fix: the row's file was on disk with
// its claim in a second file, memory held neither, and the claim looked
// orphaned.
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
	// One piece of work is one task, in memory and after a restart.
	if got := runnableFrom(b, "a"); len(got) != 1 {
		t.Errorf("the running receiver holds %d runnable record(s), want 1", len(got))
	}
	if claim, ok := rowOnDisk(t, b.dataDir, "a", m1)["claim"]; !ok || claim == nil {
		t.Errorf("the row on disk carries no claim; a retry under a new message ID would become a second task")
	}
	assertNoRunnableRowWithoutClaim(t, b.dataDir)

	// The sender retries the same message: it is accepted, and it is the one
	// task, with its claim.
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
	if _, err := os.Stat(filepath.Join(b.dataDir, "state", "inbox", "a")); err != nil {
		t.Errorf("the inbox directory is missing: %v", err)
	}

	// And a later message with the same key, different work, is a duplicate,
	// not a second task.
	m2 := mintOutbound(t, a, "b", "different work", key)
	if ans = b.acceptInbound("a", wrapFor(t, a, m2), pathPushedByPeer); ans.Status != "accepted" {
		t.Errorf("the duplicate was answered %q (%s), want a final accepted answer", ans.Status, ans.Reason)
	}
	if got := runnableFrom(b, "a"); len(got) != 1 || got[0].MsgID != m1 {
		t.Errorf("after a message reusing the key, %d runnable task(s), want the original %s", len(got), m1)
	}
	fresh, err := store.ReadOnly(b.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	if got := fresh.ListIn(isRunnable); len(got) != 1 {
		t.Errorf("a restart loads %d runnable task(s), want 1", len(got))
	}
}
