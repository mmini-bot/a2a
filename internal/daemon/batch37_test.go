package daemon

// Batch thirty-seven: the inbox long poll. GET /local/v1/inbox?wait=<seconds>
// blocks until a matching message exists or the wait elapses, and the wake is
// the inbound commit itself - not a timer saying "look again". The tests below
// drive the real local API over loopback and commit through acceptInbound, the
// function the sync handler calls, so the signal under test is the one
// production sends.
//
// The two rules that are easy to get wrong, and are asserted here: a message
// for another agent must not end the wait, and every concurrent waiter must see
// one arrival.

import (
	"context"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/mmini-bot/a2a/internal/agenttok"
	"github.com/mmini-bot/a2a/internal/envelope"
	"github.com/mmini-bot/a2a/internal/ids"
	"github.com/mmini-bot/a2a/internal/localapi"
	"github.com/mmini-bot/a2a/internal/store"
)

// inboxWaitFixture is one node with a served local API, the pair it receives
// from, and the client the CLI holds.
type inboxWaitFixture struct {
	pair *syncPair
	node *Node
	cl   *localapi.Client
	tok  string
	addr string
}

func newInboxWaitFixture(t *testing.T) *inboxWaitFixture {
	t.Helper()
	pair := newSyncPair(t)
	b := pair.b
	st, err := agenttok.Open(b.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	b.agents = st
	srv, err := b.startLocalAPI()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	cl, err := localapi.NewClient(b.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	// Longer than any wait in these tests: the point of the long poll is that
	// the daemon holds the connection, and the client must not cut it first.
	cl.HTTP.Timeout = 20 * time.Second
	return &inboxWaitFixture{pair: pair, node: b.Node, cl: cl, tok: cl.Token, addr: cl.Addr}
}

// commitMessage queues one message from the pair's sender to its peer and hands
// it to the receiver's real inbound path, which is what a wait must be woken
// by. It returns the message id.
func (f *inboxWaitFixture) commitMessage(t *testing.T, toAgent, text string) string {
	t.Helper()
	src := f.pair.a
	dl := time.Now().Add(time.Hour)
	e, raw, err := src.makeEnvelope("b", envelope.KindText, []byte(text), "text/plain; charset=utf-8",
		envOpts{ToAgent: toAgent, Deadline: dl})
	if err != nil {
		t.Fatalf("mint envelope: %v", err)
	}
	o := &store.OutRecord{MsgID: e.MsgID, Peer: "b", Kind: envelope.KindText, ToAgent: toAgent,
		PayloadHash: e.PayloadHash, CreatedAt: e.CreatedAt, Deadline: dl, Envelope: raw}
	o.SetState(src.initialState("b"), "test: a message for a wait to be woken by")
	if err := src.st.PutOut(o); err != nil && !errors.Is(err, store.ErrNotDurable) {
		t.Fatalf("queue outbound: %v", err)
	}
	ans := f.pair.b.acceptInbound("a", envelope.Wrapper{Attempt: 1, SentAt: ids.Now(), Envelope: raw}, pathPushedByPeer)
	if ans.Status != store.AnswerAccepted {
		t.Fatalf("the receiver did not accept the message: %s (%s)", ans.Status, ans.Reason)
	}
	return e.MsgID
}

type waitAnswer struct {
	wr   localapi.InboxWaitResponse
	err  error
	took time.Duration
}

// waitAsync starts one long poll and returns when it answers.
func (f *inboxWaitFixture) waitAsync(q string) <-chan waitAnswer {
	ch := make(chan waitAnswer, 1)
	go func() {
		var wr localapi.InboxWaitResponse
		start := time.Now()
		err := f.cl.Do("GET", "/local/v1/inbox?"+q, nil, &wr)
		ch <- waitAnswer{wr: wr, err: err, took: time.Since(start)}
	}()
	return ch
}

// waitSync runs one long poll to completion.
func (f *inboxWaitFixture) waitSync(t *testing.T, q string) waitAnswer {
	t.Helper()
	var wr localapi.InboxWaitResponse
	start := time.Now()
	if err := f.cl.Do("GET", "/local/v1/inbox?"+q, nil, &wr); err != nil {
		t.Fatalf("GET /local/v1/inbox?%s: %v", q, err)
	}
	return waitAnswer{wr: wr, took: time.Since(start)}
}

// raw sends one request with a context of the caller's choosing, for the tests
// that need the wire body or a disconnect.
func (f *inboxWaitFixture) raw(ctx context.Context, q string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+f.addr+"/local/v1/inbox?"+q, nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+f.tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, body, nil
}

// A wait on an empty inbox returns at its timeout, and says so: the mark is
// what tells an adapter "nothing arrived" from "nothing matched".
func TestInboxWaitTimesOutAndMarksIt(t *testing.T) {
	f := newInboxWaitFixture(t)
	ans := f.waitSync(t, "wait=1")
	if ans.err != nil {
		t.Fatal(ans.err)
	}
	if !ans.wr.TimedOut {
		t.Fatalf("a wait on an empty inbox did not mark the timeout: %+v", ans.wr)
	}
	if len(ans.wr.Messages) != 0 {
		t.Fatalf("a wait on an empty inbox listed %d message(s)", len(ans.wr.Messages))
	}
	if ans.took < 900*time.Millisecond || ans.took > 5*time.Second {
		t.Fatalf("wait=1 returned after %v; want about one second", ans.took)
	}
}

// With a message already there the wait is not a sleep: it must return at once,
// which is the whole reason a caller can use it in the common case.
func TestInboxWaitReturnsAtOnceWhenAMessageIsPresent(t *testing.T) {
	f := newInboxWaitFixture(t)
	id := f.commitMessage(t, "", "already here")
	ans := f.waitSync(t, "wait=5")
	if ans.err != nil {
		t.Fatal(ans.err)
	}
	if ans.wr.TimedOut {
		t.Fatal("a wait with a message present reported a timeout")
	}
	if len(ans.wr.Messages) != 1 || ans.wr.Messages[0].MsgID != id {
		t.Fatalf("wait listed %+v, want the one message %s", ans.wr.Messages, id)
	}
	if ans.took > time.Second {
		t.Fatalf("a wait with a message present took %v; a long poll must not add latency", ans.took)
	}
}

// A wait ends when a message is committed, and the message is in the answer:
// the wake happens after the commit, so the row the waiter reads is there.
func TestInboxWaitWakesOnCommitWithTheMessage(t *testing.T) {
	f := newInboxWaitFixture(t)
	ch := f.waitAsync("wait=10")
	time.Sleep(150 * time.Millisecond)
	id := f.commitMessage(t, "", "wake up")
	select {
	case ans := <-ch:
		if ans.err != nil {
			t.Fatal(ans.err)
		}
		if ans.wr.TimedOut {
			t.Fatal("the wait returned on its clock after a message was committed")
		}
		if len(ans.wr.Messages) != 1 || ans.wr.Messages[0].MsgID != id {
			t.Fatalf("the woken wait listed %+v, want %s", ans.wr.Messages, id)
		}
		if ans.took > 5*time.Second {
			t.Fatalf("the wait took %v to see a commit made 150ms in", ans.took)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("a committed message did not end the wait")
	}
}

// Another agent's message is not this wait's business: it must not end it, and
// the answer, when it comes, holds only the filtered rows.
func TestInboxWaitIgnoresAnotherAgentsMessage(t *testing.T) {
	f := newInboxWaitFixture(t)
	ch := f.waitAsync("wait=10&agent=alice")
	time.Sleep(150 * time.Millisecond)
	f.commitMessage(t, "bob", "for bob")
	select {
	case ans := <-ch:
		t.Fatalf("a message for bob ended a wait for alice: %+v (err %v)", ans.wr, ans.err)
	case <-time.After(700 * time.Millisecond):
		// Still waiting, as it must be.
	}
	alice := f.commitMessage(t, "alice", "for alice")
	select {
	case ans := <-ch:
		if ans.err != nil {
			t.Fatal(ans.err)
		}
		if len(ans.wr.Messages) != 1 || ans.wr.Messages[0].MsgID != alice {
			t.Fatalf("the wait for alice listed %+v, want only %s", ans.wr.Messages, alice)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("a message for the waited-for agent did not end the wait")
	}
}

// The cap is 60 seconds and the wire accepts a larger number without refusing
// it: the endpoint takes wait=600 and blocks (a clamped wait), and the shared
// helper - the one both the daemon and the CLI use - answers 60.
func TestInboxWaitClampsTheCap(t *testing.T) {
	if got := localapi.ClampInboxWaitS(600); got != localapi.MaxInboxWaitS {
		t.Fatalf("ClampInboxWaitS(600) = %d, want the %d s cap", got, localapi.MaxInboxWaitS)
	}
	if got := localapi.ClampInboxWaitS(-1); got != 0 {
		t.Fatalf("ClampInboxWaitS(-1) = %d, want no wait", got)
	}
	f := newInboxWaitFixture(t)
	// A client that leaves after a moment. A wait=600 that were refused rather
	// than clamped would answer at once with a bad request; a clamped one
	// holds the connection until the client leaves, which is what this reads.
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	start := time.Now()
	code, body, err := f.raw(ctx, "wait=600")
	took := time.Since(start)
	if err != nil && !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("wait=600: %v", err)
	}
	if took < 150*time.Millisecond {
		t.Fatalf("wait=600 answered %d in %v (%s); it was refused, not clamped", code, took, body)
	}
	if took > 3*time.Second {
		t.Fatalf("wait=600 took %v to notice the client had gone", took)
	}
}

// One arrival wakes every waiter, and all of them see it.
func TestTwoInboxWaitersBothSeeOneArrival(t *testing.T) {
	f := newInboxWaitFixture(t)
	one := f.waitAsync("wait=10")
	two := f.waitAsync("wait=10")
	time.Sleep(150 * time.Millisecond)
	id := f.commitMessage(t, "", "one for both")
	for i, ch := range []<-chan waitAnswer{one, two} {
		select {
		case ans := <-ch:
			if ans.err != nil {
				t.Fatalf("waiter %d: %v", i+1, ans.err)
			}
			if len(ans.wr.Messages) != 1 || ans.wr.Messages[0].MsgID != id {
				t.Fatalf("waiter %d listed %+v, want %s", i+1, ans.wr.Messages, id)
			}
		case <-time.After(6 * time.Second):
			t.Fatalf("waiter %d was not woken by the arrival", i+1)
		}
	}
}

// A read without wait answers the bare list, exactly as before: the wait's
// object is the only shape that changed, and only for a caller that asked.
func TestInboxWithoutWaitKeepsTheBareList(t *testing.T) {
	f := newInboxWaitFixture(t)
	id := f.commitMessage(t, "", "plain")
	var res []localapi.Message
	if err := f.cl.Do("GET", "/local/v1/inbox", nil, &res); err != nil {
		t.Fatal(err)
	}
	if len(res) != 1 || res[0].MsgID != id {
		t.Fatalf("plain inbox = %+v, want the one message %s", res, id)
	}
}
