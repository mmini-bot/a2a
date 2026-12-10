package daemon

import (
	"testing"

	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/store"
)

// A signed wrapper is authenticated before it reaches the local API. Once a
// peer has been accepted, replaying the same wrapper bytes at the ingress must
// keep producing the first answer and must never create a second inbound row,
// a second runnable task, or a second write. This is the daemon half of the
// A4b replay case; the responder half is A11 case 16.
func TestIngressReplaySameWrapper(t *testing.T) {
	pr := newSyncPair(t)
	a, b := pr.a, pr.b
	const key = "ingress-replay"
	m := sendKeyed(t, a, "b", "replayed three times", key)
	w := wrapFor(t, a, m)

	first := b.acceptInbound("a", w, pathPushedByPeer)
	if first.Status != store.AnswerAccepted {
		t.Fatalf("first delivery answered %q (%s), want accepted", first.Status, first.Reason)
	}

	for i := 0; i < 2; i++ {
		again := b.acceptInbound("a", w, pathPushedByPeer)
		if again.Status != store.AnswerAccepted {
			t.Fatalf("replay %d answered %q (%s), want the first answer again (accepted)",
				i+1, again.Status, again.Reason)
		}
	}

	var rows []*store.InRecord
	for _, r := range b.st.ListIn(func(*store.InRecord) bool { return true }) {
		if r.MsgID == m {
			rows = append(rows, r)
		}
	}
	if len(rows) != 1 {
		t.Fatalf("replaying the same wrapper created %d row(s) for %s, want 1", len(rows), m)
	}
	if rows[0].State != envelope.RxAvailable {
		t.Errorf("the one row is in state %s, want AVAILABLE", rows[0].State)
	}
	if got := len(runnableFrom(b, "a")); got != 1 {
		t.Errorf("the receiver exposes %d runnable task(s), want 1", got)
	}

	// A restart must load the same single task, not one row per replay.
	fresh, err := store.ReadOnly(b.dataDir)
	if err != nil {
		t.Fatalf("the data directory cannot be loaded as a restart would load it: %v", err)
	}
	if got := len(fresh.ListIn(isRunnable)); got != 1 {
		t.Errorf("a restart loads %d runnable task(s), want 1", got)
	}
}
