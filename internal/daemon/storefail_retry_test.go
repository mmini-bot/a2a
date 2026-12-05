package daemon

// More tests for review finding 3: the sender retries more than once, a retry
// answer never ends a message, the retry time stays inside the message's
// lifetime, and a later duplicate delivery leaves exactly one record.

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/ids"
)

// The receiver stays unable to write for several attempts. After each one the
// message must still be open and the retry count must grow; once writes work
// it is delivered, and a duplicate delivery adds nothing.
func TestStoreFailureRetriesRepeatAndNeverEndTheMessage(t *testing.T) {
	pr := newSyncPair(t)
	a, b := pr.a, pr.b
	const text = "needs three tries"
	id := sendText(t, a, "b", text)
	restore := obstruct(t, filepath.Join(b.dataDir, "state", "inbox", "a"))
	ctx, cancel := syncCtx()
	defer cancel()

	for attempt := 1; attempt <= 3; attempt++ {
		advanceRetry(a, pr.pb)
		if err := a.syncOnce(ctx, pr.pb); err != nil {
			t.Logf("attempt %d returned: %v", attempt, err)
		}
		o, _ := a.st.GetOut(id)
		if o.State.Final() {
			t.Fatalf("attempt %d: a retry answer moved the record to the final state %s", attempt, o.State)
		}
		if o.RetryCount != attempt {
			t.Errorf("attempt %d: retry count is %d, want %d", attempt, o.RetryCount, attempt)
		}
		if o.Attempts != attempt {
			t.Errorf("attempt %d: the record counts %d attempts", attempt, o.Attempts)
		}
	}

	restore()
	advanceRetry(a, pr.pb)
	if err := a.syncOnce(ctx, pr.pb); err != nil {
		t.Fatalf("the sync after recovery failed: %v", err)
	}
	o, _ := a.st.GetOut(id)
	if o.State != envelope.Accepted {
		t.Fatalf("after recovery the record is %s, want ACCEPTED", o.State)
	}
	if o.Reason != "" {
		t.Errorf("the retry reason %q was not cleared once the message was accepted", o.Reason)
	}

	// The same envelope arrives again (a lost response, say): one record only.
	for i := 0; i < 2; i++ {
		ans := b.acceptInbound("a", envelope.Wrapper{Attempt: 50 + i, SentAt: ids.Now(), Envelope: o.Envelope}, pathPushedByPeer)
		if ans.Status != "accepted" {
			t.Errorf("duplicate delivery %d was answered %q, want the first answer again (accepted)", i+1, ans.Status)
		}
	}
	rows := inboxFrom(b, "a", false)
	if len(rows) != 1 || rows[0].State != envelope.RxAvailable || string(rows[0].Plaintext) != text {
		t.Errorf("the receiver should hold exactly one AVAILABLE record with the text, got %d row(s)", len(rows))
	}
}

// The retry time is derived from exchange.Backoff, is never later than one
// second before the deadline (so the message is still tried until its
// deadline), never before now, and never more than the 300 s backoff cap
// away.
func TestStoreFailureRetryTimeStaysInsideTheMessageLifetime(t *testing.T) {
	now := time.Now()
	deadline := now.Add(90 * time.Second)
	for failures := 0; failures < 12; failures++ {
		for i := 0; i < 50; i++ {
			got := nextRetryAt(failures, now, deadline)
			if got.Before(now) || got.After(deadline.Add(-time.Second)) {
				t.Fatalf("retry %d: next attempt %s is outside [now, deadline-1s]", failures, got.Sub(now))
			}
		}
	}
	// A deadline that is about to pass still gets one more attempt, now.
	soon := now.Add(500 * time.Millisecond)
	if got := nextRetryAt(8, now, soon); !got.Equal(now) {
		t.Errorf("with the deadline %s away the next attempt should be now, got %s later", soon.Sub(now), got.Sub(now))
	}
	// A far deadline does not stretch the backoff past its cap.
	for i := 0; i < 200; i++ {
		if got := nextRetryAt(30, now, now.Add(24*time.Hour)); got.After(now.Add(300 * time.Second)) {
			t.Fatalf("backoff %s exceeds the 300 s cap", got.Sub(now))
		}
	}
}
