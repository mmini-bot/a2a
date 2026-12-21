package daemon

import (
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/config"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/store"
)

func TestWallClockStripsMonotonicAndWakeSkipsAWallExpiredRow(t *testing.T) {
	now := time.Now()
	if hasMonotonic(now) && hasMonotonic(wallClock(now)) {
		t.Fatal("wallClock kept a monotonic reading")
	}
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	row := &store.OutRecord{
		MsgID: "m-exp", Peer: "b", Kind: envelope.KindText,
		Deadline: wallClock(now.Add(-time.Minute)), NextAttempt: now.Add(time.Hour),
	}
	row.SetState(envelope.Queued, "test")
	if err := st.PutOut(row); err != nil {
		t.Fatal(err)
	}
	n := &Node{st: st, log: slog.New(slog.NewTextHandler(io.Discard, nil)), peers: map[string]*peer{}}
	n.retryUnexpiredAfterWake(now)
	got, _ := st.GetOut("m-exp")
	if got.NextAttempt.IsZero() {
		t.Fatal("a wall-expired message was retried after wake")
	}
}

func TestWallAheadIgnoresARunningClock(t *testing.T) {
	prev := time.Unix(1_700_000_000, 0)
	if gap := wallAhead(prev, prev.Add(time.Second)); gap != 0 {
		t.Fatalf("a one second wall gap woke the node: %s", gap)
	}
	if gap := wallAhead(prev, prev.Add(2*time.Hour)); gap < wakeThreshold {
		t.Fatalf("a wall-only jump of two hours was not a wake: %s", gap)
	}
	live := time.Now()
	if gap := wallAhead(live, live.Add(time.Minute)); gap != 0 {
		t.Fatalf("advancing a live monotonic clock looked like sleep: %s", gap)
	}
	if gap := wallAhead(time.Time{}, time.Now()); gap != 0 {
		t.Fatal("the first tick must not be a wake")
	}
}

// The process is the same Node the whole time. Restart requeues IN_FLIGHT;
// this test checks the other gap: a wake while the process never stopped
// retries unexpired outbox rows that were waiting out a backoff.
func TestWakeFromSleepRetriesWithoutRestart(t *testing.T) {
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	base := time.Unix(1_700_000_000, 0).UTC()
	waiting := &store.OutRecord{
		MsgID: "m-wait", Envelope: fixtureEnvelope("a", "b", "m-wait", envelope.KindText), Peer: "b", Kind: envelope.KindText, State: envelope.Queued,
		Deadline: base.Add(3 * time.Hour), NextAttempt: base.Add(90 * time.Minute),
	}
	waiting.SetState(envelope.Queued, "test")
	if err := st.PutOut(waiting); err != nil {
		t.Fatal(err)
	}
	expired := &store.OutRecord{
		MsgID: "m-old", Peer: "b", Kind: envelope.KindText,
		Deadline: base.Add(30 * time.Minute), NextAttempt: base.Add(time.Hour),
	}
	expired.SetState(envelope.WaitingPath, "test")
	if err := st.PutOut(expired); err != nil {
		t.Fatal(err)
	}
	inflight := &store.OutRecord{
		MsgID: "m-fly", Peer: "b", Kind: envelope.KindText,
		Deadline: base.Add(3 * time.Hour), NextAttempt: base.Add(time.Hour),
	}
	inflight.SetState(envelope.InFlight, "test")
	if err := st.PutOut(inflight); err != nil {
		t.Fatal(err)
	}
	wake := make(chan struct{}, 1)
	n := &Node{
		cfg: &config.Config{NodeID: "a"},
		st:  st,
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		peers: map[string]*peer{
			"b": {id: "b", wake: wake, notBefore: base.Add(3 * time.Hour), eps: map[string]*endpointState{
				"https://b": {notBefore: base.Add(3 * time.Hour)},
			}},
		},
	}
	if n.noteSweeper(base) {
		t.Fatal("the first tick was a wake")
	}
	wokeAt := base.Add(2 * time.Hour)
	if !n.noteSweeper(wokeAt) {
		t.Fatal("a two hour wall gap while the process kept running was not a wake")
	}
	got, ok := st.GetOut("m-wait")
	if !ok || !got.NextAttempt.IsZero() {
		t.Fatalf("waiting message next attempt = %s, want immediate", got.NextAttempt)
	}
	old, ok := st.GetOut("m-old")
	if !ok || old.NextAttempt.IsZero() {
		t.Fatal("an expired message was retried")
	}
	fly, ok := st.GetOut("m-fly")
	if !ok || fly.State != envelope.InFlight || fly.NextAttempt.IsZero() {
		t.Fatalf("in-flight message changed on wake: state %s next %s", fly.State, fly.NextAttempt)
	}
	n.mu.Lock()
	nb := n.peers["b"].notBefore
	ep := n.peers["b"].eps["https://b"].notBefore
	n.mu.Unlock()
	if !nb.IsZero() || !ep.IsZero() {
		t.Fatalf("backoff survived the wake: peer %s endpoint %s", nb, ep)
	}
	select {
	case <-wake:
	default:
		t.Fatal("the peer was not woken")
	}
	if n.dueCount("b", wokeAt) < 1 {
		t.Fatal("the unexpired message is not due after the wake")
	}
}
