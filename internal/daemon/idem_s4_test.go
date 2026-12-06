package daemon

// An idempotency key names one message on one thread. Reusing it for the same
// body to the same peer but a different thread must conflict, not return the
// earlier message.

import (
	"testing"

	"github.com/mmini-bot/a2a/internal/localapi"
)

func TestIdempotencyKeyBindsThread(t *testing.T) {
	a, _ := l3Cluster(t)
	req := localapi.SendRequest{To: "b", Kind: "msg.text", Text: "same body", CorrelationID: "c-1", IdempotencyKey: "idem-thread"}
	first, err := sendL3(t, a, req)
	if err != nil {
		t.Fatalf("first send: %v", err)
	}
	again, err := sendL3(t, a, req)
	if err != nil || again.MsgID != first.MsgID {
		t.Fatalf("retry on the same thread = (%v, %v), want the first id %s", again, err, first.MsgID)
	}
	req.CorrelationID = "c-2"
	_, err = sendL3(t, a, req)
	wantRefusal(t, err, localapi.CodeConflict)
}
