package doctor

// Batch twenty-four, item B: delivered but never read is invisible today. A
// message that sits unacknowledged past the backlog threshold is a warning
// that names it, and it never closes the deployment gate: a legal overnight
// queue must not turn a healthy node into a failed deployment.

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/store"
)

func putInboxRow(t *testing.T, dir, id, from string, firstSeen time.Time, state envelope.ReceiverState) {
	t.Helper()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	r := &store.InRecord{From: from, MsgID: id, Kind: envelope.KindText,
		CreatedAt: firstSeen.UTC().Format("2006-01-02T15:04:05.000Z"),
		Deadline:  firstSeen.Add(24 * time.Hour),
		FirstSeen: firstSeen.UTC().Format("2006-01-02T15:04:05.000Z"),
		LastSeen:  firstSeen.UTC().Format("2006-01-02T15:04:05.000Z"),
		Path:      "push", Answer: store.Answer{MsgID: id, Status: store.AnswerAccepted}}
	r.Envelope, _ = json.Marshal(envelope.Envelope{From: from, To: "local", MsgID: id, Kind: r.Kind})
	r.SetState(state, "test")
	if err := st.WithInbox(func(tx *store.InboxTx) error { return tx.Put(r) }); err != nil {
		t.Fatal(err)
	}
}

// A message older than half its lifetime is a warning that names it, and the
// report still has no failures.
func TestInboxBacklogWarnsAndNeverFailsTheGate(t *testing.T) {
	dir := t.TempDir()
	readable := time.Now().Add(-20 * time.Hour)
	putInboxRow(t, dir, "01JBACKLOG", "node-b", readable, envelope.RxAvailable)

	rep := &Report{}
	checkInboxBacklog(rep, dir, nil)
	if len(rep.Checks) != 1 {
		t.Fatalf("want one check, got %+v", rep.Checks)
	}
	c := rep.Checks[0]
	if c.Name != "inbox_backlog" {
		t.Fatalf("check is named %q, want inbox_backlog", c.Name)
	}
	if c.Status != Warn {
		t.Fatalf("a 20h-old unacknowledged message is %q, want %q: %s", c.Status, Warn, c.Detail)
	}
	for _, want := range []string{"01JBACKLOG", "node-b", readable.UTC().Format("2006-01-02T15:04:05")} {
		if !strings.Contains(c.Detail, want) {
			t.Fatalf("the warning does not name %q: %s", want, c.Detail)
		}
	}
	if rep.Fail != 0 {
		t.Fatalf("a backlog closed the deployment gate: %d failure(s)", rep.Fail)
	}
}

// A queue that is younger than the threshold is legal and says so: a check
// that fires on legal states is one people learn to ignore.
func TestInboxBacklogPassesAQueueInsideTheThreshold(t *testing.T) {
	dir := t.TempDir()
	putInboxRow(t, dir, "01JFRESH", "node-b", time.Now().Add(-2*time.Hour), envelope.RxAvailable)

	rep := &Report{}
	checkInboxBacklog(rep, dir, nil)
	if rep.Fail != 0 {
		t.Fatalf("a fresh queue failed the gate: %+v", rep.Checks)
	}
	if len(rep.Checks) != 1 || rep.Checks[0].Status != Pass {
		t.Fatalf("a fresh queue is %+v, want a pass", rep.Checks)
	}
}

// A taken message is acknowledged: it is not backlog however old it is.
func TestInboxBacklogIgnoresAcknowledgedMessages(t *testing.T) {
	dir := t.TempDir()
	putInboxRow(t, dir, "01JTAKEN", "node-b", time.Now().Add(-40*time.Hour), envelope.RxTaken)

	rep := &Report{}
	checkInboxBacklog(rep, dir, nil)
	if len(rep.Checks) != 1 || rep.Checks[0].Status != Pass {
		t.Fatalf("an acknowledged message counts as backlog: %+v", rep.Checks)
	}
}

// The threshold is per node: a node that is asked continuously configures a
// short one, and the same message that is legal at the default is backlog there.
func TestInboxBacklogUsesTheConfiguredThreshold(t *testing.T) {
	dir := t.TempDir()
	putInboxRow(t, dir, "01JTHREEH", "node-b", time.Now().Add(-3*time.Hour), envelope.RxAvailable)

	rep := &Report{}
	checkInboxBacklog(rep, dir, nil)
	if len(rep.Checks) != 1 || rep.Checks[0].Status != Pass {
		t.Fatalf("at the 12h default a 3h wait is %+v, want a pass", rep.Checks)
	}

	rep = &Report{}
	checkInboxBacklog(rep, dir, &config.Config{InboxBacklogWarn: "2h"})
	if len(rep.Checks) != 1 || rep.Checks[0].Status != Warn {
		t.Fatalf("with inbox_backlog_warn 2h a 3h wait is %+v, want a warning", rep.Checks)
	}
	if rep.Fail != 0 {
		t.Fatalf("the configured threshold closed the gate: %d failure(s)", rep.Fail)
	}
}
