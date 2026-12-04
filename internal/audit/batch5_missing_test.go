package audit

// Batch 5, item 3 (round one 18, round two 5): the offline verifier must notice
// a row it cannot find. The audit log records an enqueue for every outbox row,
// so a row that is gone from the store but enqueued in the log is reported
// rather than skipped.
//
// Expected to fail on the code before the fix: Verify walked the rows that were
// there and said nothing about the row that was not.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditReportsAnEnqueuedRowThatIsGone(t *testing.T) {
	b := newBench(t)
	k := b.peerKey()
	b.publish(k)
	id := b.sent(k)

	// The row vanishes from disk, as a bad restore or a deletion would leave it.
	path := filepath.Join(b.dir, "state", "outbox", id+".json")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}

	rep, err := Verify(b.dir)
	if err != nil {
		t.Fatalf("the audit failed instead of reporting: %v", err)
	}
	var row *Row
	for i := range rep.Rows {
		if rep.Rows[i].MsgID == id {
			row = &rep.Rows[i]
		}
	}
	if row == nil {
		t.Fatalf("the audit did not report the vanished row %s at all", id)
	}
	if len(row.Problems) == 0 {
		t.Errorf("the vanished row was reported as a row with no problem")
	} else if !strings.Contains(strings.Join(row.Problems, " "), "audit log") {
		t.Errorf("the problem does not say the row is missing: %v", row.Problems)
	}
	if rep.Failures == 0 {
		t.Errorf("a vanished outbox row did not count as a failure")
	}
}
